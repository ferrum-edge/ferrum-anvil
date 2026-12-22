//! How large a gRPC peer's protobuf data may become once it is decoded.
//!
//! The wire form says little about the decoded form: an empty nested message
//! is two bytes on the wire and about a kilobyte as a [`DynamicMessage`]. So
//! the decoded size is worked out from the wire form first, with the
//! decoder's own rules, and data over [`MAX_DECODED_BYTES`] is not decoded:
//! * a received message is then shown as hex, with a note;
//! * a schema (the files of a server reflection answer, or of a
//!   `FileDescriptorSet`) is refused.
//!
//! The JSON form of a message is written up to [`MAX_JSON_BYTES`]; the
//! transcript shows much less of it.

use prost::encoding::{DecodeContext, WireType, check_wire_type, decode_key, decode_varint, skip_field};
use prost::{DecodeError, Message as _};
use prost_reflect::prost_types::{self, DescriptorProto, EnumDescriptorProto, FieldDescriptorProto, FileDescriptorProto};
use prost_reflect::{DescriptorPool, DynamicMessage, ExtensionDescriptor, FieldDescriptor, Kind, MessageDescriptor, ReflectMessage, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;

/// The most memory the decoded form of one received message, or of all the
/// descriptor files of one schema, may take: about 200,000 nested messages
/// or 2 million numbers.
const MAX_DECODED_BYTES: usize = 256 * 1024 * 1024;

/// How deep messages may nest, the payloads of `google.protobuf.Any` values
/// included. Protobuf's own limit, which starts again in each payload.
const MAX_DEPTH: usize = 100;

/// Descriptor files one schema may have.
const MAX_SCHEMA_FILES: usize = 5_000;

/// How much of a message's JSON form is written.
const MAX_JSON_BYTES: usize = 1024 * 1024;

/// A decoded message: its field map has room for 11 fields from the first
/// one on.
const MESSAGE: usize = 1024;

/// A decoded value, with the spare room of the list or map it is in.
const VALUE: usize = 128;

/// A look at one field of a type. It keeps nothing, but counting it bounds
/// the time too, not only the memory.
const STEP: usize = 4;

const ANY: &str = "google.protobuf.Any";

/// The types with a JSON form of their own. The JSON writer reads such a
/// message again as the standard type.
const WELL_KNOWN: [&str; 18] = [
    ANY,
    "google.protobuf.BoolValue",
    "google.protobuf.BytesValue",
    "google.protobuf.DoubleValue",
    "google.protobuf.Duration",
    "google.protobuf.Empty",
    "google.protobuf.FieldMask",
    "google.protobuf.FloatValue",
    "google.protobuf.Int32Value",
    "google.protobuf.Int64Value",
    "google.protobuf.ListValue",
    "google.protobuf.StringValue",
    "google.protobuf.Struct",
    "google.protobuf.Struct.FieldsEntry",
    "google.protobuf.Timestamp",
    "google.protobuf.UInt32Value",
    "google.protobuf.UInt64Value",
    "google.protobuf.Value",
];

/// Why the count stopped early.
enum Stop {
    /// The decoder stops here too, with the error that says why.
    Malformed,
    TooLarge(String),
}

impl From<String> for Stop {
    fn from(why: String) -> Self {
        Stop::TooLarge(why)
    }
}

impl From<DecodeError> for Stop {
    fn from(_: DecodeError) -> Self {
        Stop::Malformed
    }
}

/// What the count needs to know of a field or an extension.
struct Field {
    kind: Kind,
    list: bool,
    map: bool,
    group: bool,
    /// Fields of its oneof: setting one clears the others.
    oneof: usize,
    /// Length of its default text, which the decoder starts the value with.
    default: usize,
}

impl From<FieldDescriptor> for Field {
    fn from(f: FieldDescriptor) -> Self {
        Field {
            kind: f.kind(),
            list: f.is_list(),
            map: f.is_map(),
            group: f.is_group(),
            oneof: f.containing_oneof().map_or(0, |o| o.fields().len()),
            default: f.field_descriptor_proto().default_value().len(),
        }
    }
}

impl From<ExtensionDescriptor> for Field {
    fn from(x: ExtensionDescriptor) -> Self {
        Field {
            kind: x.kind(),
            list: x.is_list(),
            map: x.is_map(),
            group: x.is_group(),
            oneof: 0,
            default: x.field_descriptor_proto().default_value().len(),
        }
    }
}

/// A running total of what decoding some protobuf data takes.
struct DecodedSize {
    used: usize,
    max: usize,
}

impl DecodedSize {
    fn new(max: usize) -> Self {
        DecodedSize { used: 0, max }
    }

    fn charge(&mut self, bytes: usize) -> Result<(), String> {
        self.used = self.used.saturating_add(bytes);
        if self.used > self.max {
            return Err(format!("the decoded form is larger than the local limit of {} bytes", self.max));
        }
        Ok(())
    }

    /// Count `wire`, a message of type `desc` nested `depth` levels deep.
    /// Data that is not valid counts up to where the decoder gives up on it.
    fn message(&mut self, desc: &MessageDescriptor, wire: &[u8], depth: usize) -> Result<(), String> {
        self.open(Some(desc), depth)?;
        let mut buf = wire;
        while !buf.is_empty() {
            match self.field(desc, &mut buf, depth) {
                Ok(()) => {}
                Err(Stop::Malformed) => break,
                Err(Stop::TooLarge(why)) => return Err(why),
            }
        }
        Ok(())
    }

    /// A message (or, with no type, an unknown group) that starts here.
    fn open(&mut self, desc: Option<&MessageDescriptor>, depth: usize) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err(format!("messages are nested more than {MAX_DEPTH} levels deep"));
        }
        self.charge(match desc {
            Some(d) => MESSAGE + d.fields().len() * STEP,
            None => 2 * VALUE,
        })
    }

    fn field(&mut self, desc: &MessageDescriptor, buf: &mut &[u8], depth: usize) -> Result<(), Stop> {
        let (number, wire_type) = decode_key(buf)?;
        self.value(Some(desc), number, wire_type, buf, depth)
    }

    fn value(
        &mut self,
        desc: Option<&MessageDescriptor>,
        number: u32,
        wire_type: WireType,
        buf: &mut &[u8],
        depth: usize,
    ) -> Result<(), Stop> {
        self.charge(VALUE)?;
        let known = match desc {
            Some(d) => match d.get_field(number) {
                Some(f) => Some(Field::from(f)),
                None => {
                    self.charge(d.extensions().len() * STEP)?;
                    d.get_extension(number).map(Field::from)
                }
            },
            None => None,
        };
        let Some(field) = known else {
            return match wire_type {
                WireType::StartGroup => self.group(None, number, buf, depth + 1),
                _ => self.scalar(wire_type, buf),
            };
        };
        self.charge(field.oneof * STEP)?;
        match &field.kind {
            // The decoder reads a map entry whatever its wire type is.
            Kind::Message(entry) if field.map => {
                self.charge(VALUE)?;
                self.delimited(entry, buf, depth)
            }
            Kind::Message(m) if field.group => {
                check_wire_type(WireType::StartGroup, wire_type)?;
                self.group(Some(m), number, buf, depth + 1)
            }
            Kind::Message(m) => {
                check_wire_type(WireType::LengthDelimited, wire_type)?;
                self.open(Some(m), depth + 1)?;
                self.delimited(m, buf, depth + 1)
            }
            kind if field.list && wire_type == WireType::LengthDelimited && !matches!(kind, Kind::String | Kind::Bytes) => {
                self.packed(kind.wire_type(), buf)
            }
            kind => {
                check_wire_type(kind.wire_type(), wire_type)?;
                self.charge(field.default)?;
                self.scalar(wire_type, buf)
            }
        }
    }

    fn delimited(&mut self, desc: &MessageDescriptor, buf: &mut &[u8], depth: usize) -> Result<(), Stop> {
        let rest = rest_after(buf)?;
        while buf.len() > rest {
            self.field(desc, buf, depth)?;
        }
        if buf.len() == rest { Ok(()) } else { Err(Stop::Malformed) }
    }

    fn packed(&mut self, wire_type: WireType, buf: &mut &[u8]) -> Result<(), Stop> {
        let rest = rest_after(buf)?;
        while buf.len() > rest {
            self.charge(VALUE)?;
            self.scalar(wire_type, buf)?;
        }
        if buf.len() == rest { Ok(()) } else { Err(Stop::Malformed) }
    }

    fn group(&mut self, desc: Option<&MessageDescriptor>, number: u32, buf: &mut &[u8], depth: usize) -> Result<(), Stop> {
        self.open(desc, depth)?;
        loop {
            let (inner, wire_type) = decode_key(buf)?;
            if wire_type == WireType::EndGroup {
                return if inner == number { Ok(()) } else { Err(Stop::Malformed) };
            }
            self.value(desc, inner, wire_type, buf, depth)?;
        }
    }

    /// Step over one value. Text and bytes are copied, so their length counts.
    fn scalar(&mut self, wire_type: WireType, buf: &mut &[u8]) -> Result<(), Stop> {
        let len = match wire_type {
            WireType::Varint => {
                decode_varint(buf)?;
                0
            }
            WireType::ThirtyTwoBit => 4,
            WireType::SixtyFourBit => 8,
            WireType::LengthDelimited => {
                let rest = rest_after(buf)?;
                self.charge(buf.len() - rest)?;
                buf.len() - rest
            }
            WireType::StartGroup | WireType::EndGroup => return Err(Stop::Malformed),
        };
        *buf = buf.get(len..).ok_or(Stop::Malformed)?;
        Ok(())
    }

    /// Count the payloads of the `google.protobuf.Any` values in `msg`, which
    /// its JSON form decodes too.
    fn any_payloads(&mut self, msg: &DynamicMessage, depth: usize) -> Result<(), String> {
        let desc = msg.descriptor();
        if desc.full_name() != ANY {
            return msg
                .fields()
                .map(|(_, v)| v)
                .chain(msg.extensions().map(|(_, v)| v))
                .try_for_each(|value| self.any_payloads_in(value, depth + 1));
        }
        // Anything that cannot be read here is the JSON writer's error.
        let Ok(any) = msg.transcode_to::<prost_types::Any>() else { return Ok(()) };
        let name = any.type_url.rsplit_once('/').map_or("", |(_, name)| name);
        let Some(payload) = desc.parent_pool().get_message_by_name(name) else { return Ok(()) };
        // The JSON writer copies the payload to decode it.
        self.charge(2 * any.value.len())?;
        self.message(&payload, &any.value, depth + 1)?;
        match DynamicMessage::decode(payload, any.value.as_slice()) {
            Ok(payload) => self.any_payloads(&payload, depth + 1),
            Err(_) => Ok(()),
        }
    }

    fn any_payloads_in(&mut self, value: &Value, depth: usize) -> Result<(), String> {
        match value {
            Value::Message(m) => self.any_payloads(m, depth),
            Value::List(values) => values.iter().try_for_each(|v| self.any_payloads_in(v, depth)),
            Value::Map(entries) => entries.values().try_for_each(|v| self.any_payloads_in(v, depth)),
            _ => Ok(()),
        }
    }
}

/// Read the length `buf` starts with, and return how much of `buf` is left
/// after the value of that length. The decoder checks a length only against
/// all the data there is, so a value may run past the end of the message it
/// is in; that is refused, but only once the value is decoded.
fn rest_after(buf: &mut &[u8]) -> Result<usize, Stop> {
    let len = usize::try_from(decode_varint(buf)?).map_err(|_| Stop::Malformed)?;
    buf.len().checked_sub(len).ok_or(Stop::Malformed)
}

/// The JSON form of a received message (its first [`MAX_JSON_BYTES`]).
pub(crate) fn decode_to_json(desc: &MessageDescriptor, bytes: &[u8]) -> Result<String, String> {
    let mut size = DecodedSize::new(MAX_DECODED_BYTES);
    size.message(desc, bytes, 0)?;
    let msg = DynamicMessage::decode(desc.clone(), bytes).map_err(|e| e.to_string())?;
    if desc.parent_pool().get_message_by_name(ANY).is_some() {
        size.any_payloads(&msg, 0)?;
    }
    let mut json = Head(Vec::new());
    match serde_json::to_writer(&mut json, &msg) {
        // Only the limit makes the writer itself fail.
        Err(e) if !e.is_io() => Err(e.to_string()),
        _ => Ok(json.into_text()),
    }
}

/// Keeps the first [`MAX_JSON_BYTES`] written to it, then fails.
struct Head(Vec<u8>);

impl Write for Head {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let taken = data.len().min(MAX_JSON_BYTES - self.0.len());
        if taken == 0 && !data.is_empty() {
            return Err(std::io::Error::other("enough was written"));
        }
        self.0.extend_from_slice(&data[..taken]);
        Ok(taken)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Head {
    /// What was kept, without a character the limit cut in two.
    fn into_text(self) -> String {
        String::from_utf8(self.0).unwrap_or_else(|e| {
            let whole = e.utf8_error().valid_up_to();
            String::from_utf8_lossy(&e.as_bytes()[..whole]).into_owned()
        })
    }
}

/// Why descriptor files were refused.
#[derive(Debug)]
pub(crate) enum SchemaError {
    TooLarge(String),
    Malformed(DecodeError),
}

impl From<DecodeError> for SchemaError {
    fn from(e: DecodeError) -> Self {
        SchemaError::Malformed(e)
    }
}

impl From<String> for SchemaError {
    fn from(why: String) -> Self {
        SchemaError::TooLarge(why)
    }
}

impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SchemaError::TooLarge(why) => write!(f, "the schema is too large: {why}"),
            SchemaError::Malformed(e) => write!(f, "{e}"),
        }
    }
}

/// The descriptor files of one schema, counted together as they are read.
pub(crate) struct SchemaFiles {
    size: DecodedSize,
    count: usize,
}

impl SchemaFiles {
    pub(crate) fn new() -> Self {
        SchemaFiles { size: DecodedSize::new(MAX_DECODED_BYTES), count: 0 }
    }

    /// The files in `set`: a `FileDescriptorSet` or a reflection
    /// `FileDescriptorResponse`, which both hold them in field 1.
    pub(crate) fn read(&mut self, set: &[u8]) -> Result<Vec<Result<FileDescriptorProto, DecodeError>>, SchemaError> {
        let mut files = Vec::new();
        let mut buf = set;
        while !buf.is_empty() {
            let (number, wire_type) = decode_key(&mut buf)?;
            let value = buf;
            skip_field(wire_type, number, &mut buf, DecodeContext::default())?;
            if number != 1 {
                continue;
            }
            check_wire_type(WireType::LengthDelimited, wire_type)?;
            self.count += 1;
            if self.count > MAX_SCHEMA_FILES {
                return Err(format!("it has more than {MAX_SCHEMA_FILES} files").into());
            }
            let mut file = &value[..value.len() - buf.len()];
            decode_varint(&mut file)?;
            files.push(self.file(file)?);
        }
        Ok(files)
    }

    fn file(&mut self, raw: &[u8]) -> Result<Result<FileDescriptorProto, DecodeError>, SchemaError> {
        let raw = match without_source_info(raw) {
            Ok(raw) => raw,
            Err(e) => return Ok(Err(e)),
        };
        if let Some(desc) = DescriptorPool::global().get_message_by_name("google.protobuf.FileDescriptorProto") {
            self.size.message(&desc, &raw, 0)?;
        }
        let file = match FileDescriptorProto::decode(raw.as_slice()) {
            Ok(file) => file,
            Err(e) => return Ok(Err(e)),
        };
        // A pool keeps each full name twice, and once more while it is built.
        self.size.charge(full_names(&file).saturating_mul(3))?;
        Ok(Ok(file))
    }

    /// The pool the files make.
    pub(crate) fn pool(mut self, mut files: Vec<FileDescriptorProto>) -> Result<DescriptorPool, String> {
        self.resolve_public_imports(&mut files).map_err(|why| SchemaError::from(why).to_string())?;
        let mut pool = DescriptorPool::new();
        pool.add_file_descriptor_protos(files).map_err(|e| e.to_string())?;
        standard_well_known_types(&pool)?;
        Ok(pool)
    }

    /// Give each file a plain import of everything its imports import
    /// publicly, however many steps away, in place of the public imports:
    /// the pool itself follows only one step.
    fn resolve_public_imports(&mut self, files: &mut [FileDescriptorProto]) -> Result<(), String> {
        let names: HashSet<String> = files.iter().map(|f| f.name().to_string()).collect();
        let mut public: HashMap<String, BTreeSet<String>> = HashMap::new();
        for f in files.iter() {
            let imports = f.public_dependency.iter().filter_map(|&i| f.dependency.get(usize::try_from(i).ok()?));
            public.entry(f.name().to_string()).or_default().extend(imports.filter(|name| names.contains(*name)).cloned());
        }
        for f in files.iter_mut() {
            f.public_dependency.clear();
            let mut imported: HashSet<String> = f.dependency.iter().cloned().collect();
            let mut queue: Vec<String> = imported.iter().cloned().collect();
            while let Some(name) = queue.pop() {
                for next in public.get(&name).into_iter().flatten() {
                    self.size.charge(STEP)?;
                    if imported.insert(next.clone()) {
                        self.size.charge(3 * (VALUE + next.len()))?;
                        queue.push(next.clone());
                        f.dependency.push(next.clone());
                    }
                }
            }
        }
        Ok(())
    }
}

/// `file` without its source info: the comments and positions of every
/// element, which a call does not use and which can outweigh the rest.
fn without_source_info(file: &[u8]) -> Result<Vec<u8>, DecodeError> {
    const SOURCE_CODE_INFO: u32 = 9;
    let mut kept = Vec::with_capacity(file.len());
    let mut buf = file;
    while !buf.is_empty() {
        let field = buf;
        let (number, wire_type) = decode_key(&mut buf)?;
        skip_field(wire_type, number, &mut buf, DecodeContext::default())?;
        if number != SOURCE_CODE_INFO {
            kept.extend_from_slice(&field[..field.len() - buf.len()]);
        }
    }
    Ok(kept)
}

/// Total length of the full names a pool keeps for `file`: each definition
/// under the package, the messages it is nested in and its own name, and
/// each parent of the package.
fn full_names(file: &FileDescriptorProto) -> usize {
    let package = file.package();
    let parents: usize = package.match_indices('.').map(|(at, _)| at).sum();
    let scope = package.len();
    let services = file.service.iter().map(|s| {
        let own = scope + 1 + s.name().len();
        own + s.method.iter().map(|m| own + 1 + m.name().len()).sum::<usize>()
    });
    parents
        + scope
        + services.sum::<usize>()
        + file.message_type.iter().map(|m| message_names(m, scope)).sum::<usize>()
        + file.enum_type.iter().map(|e| enum_names(e, scope)).sum::<usize>()
        + field_names(&file.extension, scope)
}

fn message_names(message: &DescriptorProto, scope: usize) -> usize {
    let own = scope + 1 + message.name().len();
    own + field_names(&message.field, own)
        + field_names(&message.extension, own)
        + message.oneof_decl.iter().map(|o| own + 1 + o.name().len()).sum::<usize>()
        + message.nested_type.iter().map(|m| message_names(m, own)).sum::<usize>()
        + message.enum_type.iter().map(|e| enum_names(e, own)).sum::<usize>()
}

/// An enum's values are named beside it, not in it.
fn enum_names(e: &EnumDescriptorProto, scope: usize) -> usize {
    scope + 1 + e.name().len() + e.value.iter().map(|v| scope + 1 + v.name().len()).sum::<usize>()
}

fn field_names(fields: &[FieldDescriptorProto], scope: usize) -> usize {
    fields.iter().map(|f| scope + 1 + f.name().len()).sum()
}

/// Refuse a pool that defines a well-known type unlike the standard one: its
/// JSON form would be read from data that was counted as something else.
fn standard_well_known_types(pool: &DescriptorPool) -> Result<(), String> {
    let standard = DescriptorPool::global();
    let fields = |m: MessageDescriptor| {
        m.fields()
            .map(|f| {
                let f = f.field_descriptor_proto();
                (f.number(), f.label(), f.r#type(), f.type_name().trim_start_matches('.').to_string())
            })
            .collect::<Vec<_>>()
    };
    for name in WELL_KNOWN {
        if let (Some(defined), Some(standard)) = (pool.get_message_by_name(name), standard.get_message_by_name(name))
            && fields(defined) != fields(standard)
        {
            return Err(format!("it defines {name} differently from the standard type"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grpc::{pool_from_descriptor_set, pool_from_proto_sources};
    use prost::encoding::{encode_key, encode_varint};

    const PROTO: &str = r#"syntax = "proto3"; package t;
        import "google/protobuf/any.proto";
        import "google/protobuf/struct.proto";
        import "google/protobuf/timestamp.proto";
        message Item { bool on = 1; }
        message Tree { repeated Tree child = 1; }
        message M {
            repeated Item items = 1;
            repeated int32 numbers = 2;
            map<string, Item> by_name = 3;
            string text = 4;
            google.protobuf.Any any = 5;
            google.protobuf.Struct open = 6;
            google.protobuf.Timestamp at = 7;
        }"#;

    fn pool() -> DescriptorPool {
        pool_from_proto_sources(&[("t.proto".into(), PROTO.into())]).unwrap()
    }

    fn typed(name: &str) -> MessageDescriptor {
        pool().get_message_by_name(name).unwrap()
    }

    /// One length-delimited field.
    fn field(number: u32, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_key(number, WireType::LengthDelimited, &mut out);
        encode_varint(value.len() as u64, &mut out);
        out.extend_from_slice(value);
        out
    }

    fn any(name: &str, value: &[u8]) -> Vec<u8> {
        [field(1, format!("type.googleapis.com/{name}").as_bytes()), field(2, value)].concat()
    }

    /// What the wire data counts for, past its own opening message.
    fn counted(desc: &MessageDescriptor, wire: &[u8]) -> usize {
        let mut size = DecodedSize::new(usize::MAX);
        size.message(desc, wire, 0).unwrap();
        size.used - (MESSAGE + desc.fields().len() * STEP)
    }

    #[test]
    fn every_nested_message_and_every_packed_number_counts() {
        let m = typed("t.M");
        assert_eq!(counted(&m, &[]), 0);
        // Two bytes each: an empty item.
        assert_eq!(counted(&m, &field(1, &[]).repeat(10)), 10 * (VALUE + MESSAGE + STEP));
        // The item's own field is one value more.
        assert_eq!(counted(&m, &field(1, &[0x08, 0x01])), 2 * VALUE + MESSAGE + STEP);
        // Packed numbers are one field on the wire and many values.
        assert_eq!(counted(&m, &field(2, &[1; 50])), 51 * VALUE);
        assert_eq!(counted(&m, &[0x10, 0x01].repeat(50)), 50 * VALUE, "the same numbers, not packed");
        // A map entry with its key and its message.
        let entry = field(3, &[field(1, b"key"), field(2, &[])].concat());
        assert_eq!(counted(&m, &entry), 4 * VALUE + 3 + MESSAGE + STEP);
        assert_eq!(counted(&m, &field(4, b"hello")), VALUE + 5);
        // Fields the type does not have are kept too.
        assert_eq!(counted(&m, &field(99, b"hello")), VALUE + 5);
        let mut group = Vec::new();
        encode_key(98, WireType::StartGroup, &mut group);
        group.extend_from_slice(&[0x08, 0x01]);
        encode_key(98, WireType::EndGroup, &mut group);
        assert_eq!(counted(&m, &group), 4 * VALUE);
    }

    #[test]
    fn the_limit_itself_is_allowed_and_one_byte_less_is_not() {
        let m = typed("t.M");
        let wire = field(1, &[]).repeat(10);
        let mut exact = DecodedSize::new(usize::MAX);
        exact.message(&m, &wire, 0).unwrap();
        assert!(DecodedSize::new(exact.used).message(&m, &wire, 0).is_ok());
        let refused = DecodedSize::new(exact.used - 1).message(&m, &wire, 0).unwrap_err();
        assert!(refused.contains("local limit"), "{refused}");
    }

    /// The decoder checks a length against all the data left, so numbers
    /// past the end of the message they are in are decoded before that is
    /// an error. They count.
    #[test]
    fn a_value_that_runs_past_its_message_still_counts() {
        let m = typed("t.M");
        // An item of one byte: the key of a packed field whose length and
        // numbers follow the item.
        let numbers = field(2, &[1; 50]);
        let wire = [&[0x1a, 0x01][..], &numbers].concat();
        let list = pool_from_proto_sources(&[(
            "l.proto".into(),
            r#"syntax = "proto3"; message L { repeated int32 numbers = 2; } message Outer { L l = 3; }"#.into(),
        )])
        .unwrap();
        let outer = list.get_message_by_name("Outer").unwrap();
        assert!(counted(&outer, &wire) >= 50 * VALUE);
        assert!(DynamicMessage::decode(outer, wire.as_slice()).is_err());
        // Cut off anywhere, it counts without an error of its own.
        for end in 0..wire.len() {
            counted(&m, &wire[..end]);
        }
    }

    #[test]
    fn a_default_text_counts_for_each_message_that_starts_with_it() {
        let text = "x".repeat(1_000);
        let src = format!(
            r#"syntax = "proto2"; message Item {{ optional string s = 1 [default = "{text}"]; }} message M {{ repeated Item items = 1; }}"#
        );
        let m = pool_from_proto_sources(&[("d.proto".into(), src)]).unwrap().get_message_by_name("M").unwrap();
        assert!(counted(&m, &field(1, &field(1, b"")).repeat(20)) >= 20 * 1_000);
    }

    #[test]
    fn ordinary_messages_decode_to_json() {
        let m = typed("t.M");
        let wire = [
            field(1, &[0x08, 0x01]),
            field(2, &[1, 2, 3]),
            field(3, &[field(1, b"k"), field(2, &[0x08, 0x01])].concat()),
            field(4, "h\u{e9}llo".as_bytes()),
            field(5, &any("t.Item", &[0x08, 0x01])),
            field(7, &[0x08, 0x01]),
        ]
        .concat();
        let json: serde_json::Value = serde_json::from_str(&decode_to_json(&m, &wire).unwrap()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "items": [{"on": true}],
                "numbers": [1, 2, 3],
                "byName": {"k": {"on": true}},
                "text": "h\u{e9}llo",
                "any": {"@type": "type.googleapis.com/t.Item", "on": true},
                "at": "1970-01-01T00:00:01Z",
            })
        );
        // Lists of the size real responses have stay well inside the limit.
        let rows = field(1, &[0x08, 0x01]).repeat(20_000);
        assert!(decode_to_json(&m, &rows).unwrap().starts_with(r#"{"items":[{"on":true},"#));
        assert!(decode_to_json(&m, &[0x0a, 0x05, 0x08]).is_err(), "cut off");
    }

    #[test]
    fn a_message_that_decodes_to_too_much_is_refused() {
        let m = typed("t.M");
        let items = field(1, &[]).repeat(300_000);
        assert!(items.len() < 1024 * 1024);
        let refused = decode_to_json(&m, &items).unwrap_err();
        assert!(refused.contains(&MAX_DECODED_BYTES.to_string()), "{refused}");
        // Nor inside an `Any`, whose payload only the JSON form decodes.
        let refused = decode_to_json(&m, &field(5, &any("t.M", &items))).unwrap_err();
        assert!(refused.contains(&MAX_DECODED_BYTES.to_string()), "{refused}");
        // Far fewer are fine in both places together.
        let some = field(1, &[]).repeat(20_000);
        decode_to_json(&m, &[some.clone(), field(5, &any("t.M", &some))].concat()).unwrap();
    }

    #[test]
    fn nesting_is_limited_across_any_payloads() {
        let m = typed("google.protobuf.Any");
        let nested = |levels: usize| (0..levels).fold(any("t.Item", &[]), |inner, _| any(ANY, &inner));
        assert!(decode_to_json(&m, &nested(20)).unwrap().contains("t.Item"));
        let refused = decode_to_json(&m, &nested(2_000)).unwrap_err();
        assert!(refused.contains("100 levels"), "{refused}");
        // Ordinary nesting has the decoder's limit.
        let tree = typed("t.Tree");
        let nested = |levels: usize| (0..levels).fold(Vec::new(), |inner, _| field(1, &inner));
        assert!(decode_to_json(&tree, &nested(100)).is_ok());
        assert!(decode_to_json(&tree, &nested(101)).unwrap_err().contains("100 levels"));
    }

    #[test]
    fn long_json_is_cut_between_characters() {
        let m = typed("t.M");
        for shift in 0..2 {
            let text = format!("{}{}", "a".repeat(shift), "\u{e9}".repeat(MAX_JSON_BYTES));
            let json = decode_to_json(&m, &field(4, text.as_bytes())).unwrap();
            assert!(json.len() <= MAX_JSON_BYTES && json.len() >= MAX_JSON_BYTES - 1, "{}", json.len());
            assert!(json.starts_with(r#"{"text":""#) && json.ends_with('\u{e9}'));
        }
    }

    /// A descriptor set with one file per name, each importing `imports`
    /// publicly.
    fn set(files: &[(&str, &[&str])]) -> Vec<u8> {
        let files = files.iter().map(|(name, imports)| FileDescriptorProto {
            name: Some(name.to_string()),
            dependency: imports.iter().map(|s| s.to_string()).collect(),
            public_dependency: (0..imports.len() as i32).collect(),
            ..Default::default()
        });
        prost_types::FileDescriptorSet { file: files.collect() }.encode_to_vec()
    }

    #[test]
    fn a_compiled_schema_loads_without_its_source_info() {
        let mut compiled = pool().encode_to_vec();
        let info = prost_types::SourceCodeInfo {
            location: vec![prost_types::source_code_info::Location { span: vec![1, 2, 3], ..Default::default() }; 200_000],
        };
        let file = FileDescriptorProto { name: Some("noted.proto".into()), source_code_info: Some(info), ..Default::default() };
        compiled.extend(prost_types::FileDescriptorSet { file: vec![file] }.encode_to_vec());
        let loaded = pool_from_descriptor_set(&compiled).unwrap();
        assert!(loaded.get_message_by_name("t.M").is_some());
        let noted = loaded.get_file_by_name("noted.proto").unwrap();
        assert!(noted.file_descriptor_proto().source_code_info.is_none());
    }

    #[test]
    fn a_schema_that_decodes_to_too_much_is_refused() {
        // Two bytes per empty message definition.
        let big = field(1, &field(4, &[]).repeat(300_000));
        let refused = pool_from_descriptor_set(&big).unwrap_err();
        assert!(refused.contains("too large") && refused.contains("local limit"), "{refused}");
        // Two bytes per empty file.
        let refused = pool_from_descriptor_set(&field(1, &[]).repeat(MAX_SCHEMA_FILES + 1)).unwrap_err();
        assert!(refused.contains("5000 files"), "{refused}");
        // Each parent of a package is a name of its own.
        let package = vec!["a"; 20_000].join(".");
        let refused = pool_from_descriptor_set(&field(1, &field(2, package.as_bytes()))).unwrap_err();
        assert!(refused.contains("local limit"), "{refused}");
        // The files of several reflection answers count together.
        let mut schema = SchemaFiles::new();
        let half = field(1, &field(4, &[]).repeat(150_000));
        assert!(schema.read(&half).is_ok());
        assert!(matches!(schema.read(&half), Err(SchemaError::TooLarge(_))));
    }

    #[test]
    fn full_names_are_measured_with_their_scopes() {
        let src = r#"syntax = "proto3"; package ab.cd;
            message M { int32 f = 1; message N { int32 g = 1; } oneof o { int32 h = 2; } }
            enum E { Z = 0; }
            service S { rpc R(M) returns (M); }"#;
        let pool = pool_from_proto_sources(&[("n.proto".into(), src.into())]).unwrap();
        let file = pool.get_file_by_name("n.proto").unwrap();
        let names = [
            "ab",
            "ab.cd",
            "ab.cd.M",
            "ab.cd.M.f",
            "ab.cd.M.N",
            "ab.cd.M.N.g",
            "ab.cd.M.o",
            "ab.cd.M.h",
            "ab.cd.E",
            "ab.cd.Z",
            "ab.cd.S",
            "ab.cd.S.R",
        ];
        assert_eq!(full_names(file.file_descriptor_proto()), names.iter().map(|n| n.len()).sum::<usize>());
    }

    #[test]
    fn public_imports_are_followed_all_the_way_and_only_once() {
        // `a` uses a type of `d`, three public imports away.
        let mut files =
            prost_types::FileDescriptorSet::decode(set(&[("a", &["b"]), ("b", &["c"]), ("c", &["d"]), ("d", &[])]).as_slice()).unwrap();
        let used = |name: &str| FieldDescriptorProto {
            name: Some("x".into()),
            number: Some(1),
            label: Some(1),
            r#type: Some(11),
            type_name: Some(name.into()),
            ..Default::default()
        };
        files.file[0].message_type.push(DescriptorProto { name: Some("A".into()), field: vec![used(".D")], ..Default::default() });
        files.file[3].message_type.push(DescriptorProto { name: Some("D".into()), ..Default::default() });
        let pool = pool_from_descriptor_set(&files.encode_to_vec()).unwrap();
        assert!(pool.get_message_by_name("A").is_some());

        // Files that import each other, or themselves, still load.
        pool_from_descriptor_set(&set(&[("a", &["a"])])).unwrap();
        pool_from_descriptor_set(&set(&[("a", &["b"]), ("b", &["a", "b"])])).unwrap();
        // Many paths to the same file are no more work than one.
        let names: Vec<String> = (0..60).map(|i| format!("f{i}")).collect();
        let imports: Vec<Vec<&str>> = (0..60).map(|i| names[i + 1..].iter().map(String::as_str).collect()).collect();
        let files: Vec<(&str, &[&str])> = names.iter().zip(&imports).map(|(n, i)| (n.as_str(), i.as_slice())).collect();
        pool_from_descriptor_set(&set(&files)).unwrap();
    }

    #[test]
    fn a_well_known_type_must_be_the_standard_one() {
        let file = |field_type: i32| FileDescriptorProto {
            name: Some("other.proto".into()),
            package: Some("google.protobuf".into()),
            message_type: vec![DescriptorProto {
                name: Some("Any".into()),
                field: [(1, "type_url", 9), (2, "value", field_type)]
                    .map(|(number, name, kind)| FieldDescriptorProto {
                        name: Some(name.into()),
                        number: Some(number),
                        label: Some(1),
                        r#type: Some(kind),
                        ..Default::default()
                    })
                    .to_vec(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let load = |f| pool_from_descriptor_set(&prost_types::FileDescriptorSet { file: vec![f] }.encode_to_vec());
        load(file(12)).unwrap();
        let refused = load(file(9)).unwrap_err();
        assert!(refused.contains("google.protobuf.Any differently"), "{refused}");
    }
}
