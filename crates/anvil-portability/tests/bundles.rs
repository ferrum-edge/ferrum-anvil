//! DATA-001..DATA-008 bundle scenarios.

use anvil_domain::Id;
use anvil_domain::auth::{AuthConfig, KeyLocation};
use anvil_domain::execution::ExecutionRecord;
use anvil_domain::request::{
    AttachmentRef, Body, GrpcMode, GrpcSchemaSource, GrpcSpec, GrpcWire, ImportSource, KeyValue, MultipartContent, MultipartPart, Protocol,
    RequestSpec,
};
use anvil_domain::secret::{SecretRef, SensitiveValue};
use anvil_domain::tls::TlsProfile;
use anvil_domain::workspace::*;
use anvil_portability::bundle::{self, BundleError, BundleKind, ExportMode, ExportOptions};
use anvil_portability::plan::{self, ConflictPolicy, Existing, ExistingWorkspace};
use anvil_portability::validate::{self, UncarriedAttachment};
use anvil_portability::{PortableGraph, SecretValue};
use anvil_storage::KdfParams;
use std::collections::HashSet;
use std::io::Write;

fn sample() -> PortableGraph {
    let ws = Workspace {
        meta: Meta::new(),
        name: "Payments".into(),
        description: "".into(),
        settings: Default::default(),
        variables: vec![Variable::plain("baseUrl", "https://api.example.com")],
        auth: AuthConfig::Inherit,
        active_environment_id: None,
    };
    let f1 = Folder {
        meta: Meta::new(),
        workspace_id: ws.meta.id,
        parent_id: None,
        name: "Orders".into(),
        description: "".into(),
        sort_key: 1.0,
        settings: Default::default(),
        variables: vec![],
        auth: AuthConfig::Inherit,
        tags: vec![],
        import_root: false,
        import_environment_ids: vec![],
        use_workspace_scope: false,
    };
    let f2 = Folder { meta: Meta::new(), parent_id: Some(f1.meta.id), name: "Refunds".into(), sort_key: 2.0, ..f1.clone() };
    let secret_id = Id::new();
    let mut spec = RequestSpec::http("POST", "{{baseUrl}}/orders");
    spec.headers.push(KeyValue::new("X-API-Key", "LITERAL-KEY-12345"));
    spec.headers.push(KeyValue { enabled: false, ..KeyValue::new("X-Disabled", "keep-me") });
    spec.body = Body::Json { text: r#"{"amount": 10}"#.into() };
    spec.auth = AuthConfig::Basic { username: "svc".into(), password: SensitiveValue::template("basic-password-xyz") };
    let r1 = RequestDefinition {
        meta: Meta::new(),
        workspace_id: ws.meta.id,
        folder_id: Some(f2.meta.id),
        name: "Create order".into(),
        description: "".into(),
        tags: vec!["smoke".into()],
        favorite: true,
        sort_key: 1.0,
        spec,
        revision_id: None,
    };
    let mut spec2 = RequestSpec::http("GET", "{{baseUrl}}/orders");
    spec2.auth = AuthConfig::ApiKey {
        name: "api_key".into(),
        value: SensitiveValue::Secret { secret: SecretRef { id: secret_id, label: "orders key".into() } },
        location: KeyLocation::Query,
    };
    let r2 = RequestDefinition {
        meta: Meta::new(),
        name: "List".into(),
        folder_id: Some(f1.meta.id),
        spec: spec2,
        sort_key: 2.0,
        favorite: false,
        ..r1.clone()
    };
    let env = Environment {
        meta: Meta::new(),
        workspace_id: ws.meta.id,
        name: "prod".into(),
        variables: vec![Variable {
            name: "token".into(),
            value: SensitiveValue::template("env-secret-token"),
            secret: true,
            enabled: true,
            description: "".into(),
        }],
    };
    let tls = TlsProfile {
        id: Id::new(),
        workspace_id: ws.meta.id,
        name: "lab".into(),
        verify: false,
        use_system_roots: false,
        extra_roots_pem: vec!["-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into()],
        client_identity: None,
        bindings: vec![],
        min_version: Default::default(),
        server_name_override: None,
        server_spiffe: None,
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    };
    let mut g = PortableGraph {
        workspaces: vec![ws.clone()],
        folders: vec![f1, f2],
        requests: vec![r1, r2],
        environments: vec![env],
        tls_profiles: vec![tls],
        ..Default::default()
    };
    g.secrets.insert(
        secret_id.to_string(),
        SecretValue { label: "orders key".into(), value: "VAULT-SECRET-999".into(), workspace_id: Some(ws.meta.id.to_string()) },
    );
    g.attachments.insert(hex_sha(b"attachment bytes"), b"attachment bytes".to_vec());
    g
}

fn hex_sha(b: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(b))
}

fn opts(mode: ExportMode, pass: Option<&str>) -> ExportOptions<'_> {
    ExportOptions {
        kind: BundleKind::Workspace,
        mode,
        passphrase: pass,
        include_history: false,
        kdf: KdfParams::testing(),
        app_version: "test",
    }
}

fn text_of(bytes: &[u8]) -> String {
    // Decompress every entry and concatenate (to search for leaks).
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    let mut s = String::new();
    for i in 0..z.len() {
        let mut f = z.by_index(i).unwrap();
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut b).unwrap();
        s.push_str(&String::from_utf8_lossy(&b));
    }
    s
}

/// Free text is not extracted in either bundle mode, so its warning must not
/// suggest that encrypted transfer protects it.
#[test]
fn free_text_credential_warning_matches_what_each_mode_encrypts() {
    let mut g = sample();
    g.requests[0].spec.body = Body::Json { text: r#"{"password":"audit-dummy-password"}"#.into() };
    for (mode, pass) in [(ExportMode::ShareSafely, None), (ExportMode::EncryptedTransfer, Some("transfer pass"))] {
        let (bytes, preview) = bundle::write_redacting(&g, &opts(mode, pass), &[]).unwrap();
        let warning = preview
            .manifest
            .content_warnings
            .iter()
            .find(|w| w.pointer.ends_with("/body/text"))
            .unwrap_or_else(|| panic!("{mode:?}: {:?}", preview.manifest.content_warnings));
        assert!(!warning.reason.contains("use encrypted transfer"), "{mode:?}: {}", warning.reason);
        assert!(warning.reason.contains("stays readable in share-safely and encrypted-transfer"), "{mode:?}: {}", warning.reason);
        // What the warning says: the literal is in the readable objects file.
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(&bytes[..])).unwrap();
        let mut objects = String::new();
        std::io::Read::read_to_string(&mut z.by_name("workspace/objects.json").unwrap(), &mut objects).unwrap();
        assert!(objects.contains("audit-dummy-password"), "{mode:?}");
    }
}

#[test]
fn data_001_share_safely_roundtrip_preserves_structure_and_excludes_secrets() {
    let g = sample();
    let (bytes, preview) = bundle::write_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    let all = text_of(&bytes);
    for leaked in ["LITERAL-KEY-12345", "basic-password-xyz", "env-secret-token", "VAULT-SECRET-999"] {
        assert!(!all.contains(leaked), "{leaked} leaked into a share-safely bundle");
    }
    assert!(preview.manifest.excluded.iter().any(|e| e.contains("orders key")));
    let opened = bundle::open(&bytes, None).unwrap();
    let og = opened.graph;
    assert_eq!(og.folders.len(), 2);
    assert_eq!(og.requests.len(), 2);
    let create = og.requests.iter().find(|r| r.name == "Create order").unwrap();
    assert_eq!(create.folder_id, g.requests[0].folder_id, "nested folder placement preserved");
    assert!(create.favorite && create.tags == vec!["smoke".to_string()]);
    assert!(create.spec.headers.iter().any(|h| h.name == "X-Disabled" && !h.enabled && h.value == "keep-me"), "disabled headers preserved");
    assert!(
        create.spec.headers.iter().any(|h| h.name == "X-API-Key" && h.value.starts_with("{{")),
        "literal key replaced by a placeholder"
    );
    assert_eq!(og.attachments.len(), 1);
    assert!(og.secrets.is_empty());
}

#[test]
fn data_003_encrypted_transfer_restores_exact_values() {
    let g = sample();
    let (bytes, _) = bundle::write_redacting(&g, &opts(ExportMode::EncryptedTransfer, Some("correct horse battery")), &[]).unwrap();
    let all = text_of(&bytes);
    for leaked in ["LITERAL-KEY-12345", "basic-password-xyz", "env-secret-token", "VAULT-SECRET-999"] {
        assert!(!all.contains(leaked), "{leaked} visible in an encrypted bundle");
    }
    let opened = bundle::open(&bytes, Some("correct horse battery")).unwrap();
    assert!(opened.secrets_restored);
    let mut expected = g.clone();
    let _ = anvil_portability::validate::validate_and_normalize(&mut expected).unwrap();
    assert_eq!(opened.graph.requests, expected.requests, "requests restored byte-for-byte");
    assert_eq!(opened.graph.environments, expected.environments);
    assert_eq!(opened.graph.secrets, g.secrets);
}

/// The readable `workspace/objects.json` of a bundle.
fn objects_of(bytes: &[u8]) -> String {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    let mut objects = String::new();
    std::io::Read::read_to_string(&mut z.by_name("workspace/objects.json").unwrap(), &mut objects).unwrap();
    objects
}

/// GHSA-8fmc-h49v-mh7f: literals under header and parameter names the engine
/// or the importer treats as credentials, and under the user's extra
/// redaction names, never reach the readable objects in either bundle mode,
/// and encrypted transfer restores them.
#[test]
fn credential_named_literals_never_reach_the_readable_objects() {
    let mut g = sample();
    let literals = [
        ("Ocp-Apim-Subscription-Key", "apim-literal-0001"),
        ("X-Master-Key", "master-literal-0002"),
        ("DD-Application-Key", "dd-literal-0003"),
        ("X-Customer-Ssn", "extra-literal-0004"),
    ];
    let spec = &mut g.requests[0].spec;
    for (n, v) in literals {
        spec.headers.push(KeyValue::new(n, v));
    }
    spec.params.push(KeyValue::new("key", "query-key-literal-0005"));
    spec.params.push(KeyValue::new("sig", "query-sig-literal-0006"));
    spec.params.push(KeyValue::new("page", "2"));
    // A name that resolves to a credential name, and literal text after a
    // reference, are literals too.
    spec.headers.push(KeyValue::new("{{header_name}}", "templated-name-literal-0007"));
    spec.headers.push(KeyValue::new("X-Functions-Key", "{{tenant}}-mixed-literal-0008}}"));
    let extra = vec!["x-customer-ssn".to_string()];
    let leaked = |objects: &str| {
        literals
            .iter()
            .map(|(_, v)| *v)
            .chain(["query-key-literal-0005", "query-sig-literal-0006", "templated-name-literal-0007", "mixed-literal-0008"])
            .filter(|v| objects.contains(v))
            .collect::<Vec<_>>()
    };

    let (bytes, preview) = bundle::write_redacting(&g, &opts(ExportMode::ShareSafely, None), &extra).unwrap();
    assert!(leaked(&text_of(&bytes)).is_empty(), "share safely: {:?}", leaked(&text_of(&bytes)));
    for (n, _) in literals {
        let placeholder = format!("{{{{secret_{}}}}}", n.to_ascii_lowercase().replace('-', "_"));
        assert!(objects_of(&bytes).contains(&placeholder), "{n}: no {placeholder}");
    }
    assert!(preview.manifest.excluded.iter().any(|e| e.contains("secret_ocp_apim_subscription_key")), "{:?}", preview.manifest.excluded);
    let opened = bundle::open(&bytes, None).unwrap();
    let create = opened.graph.requests.iter().find(|r| r.name == "Create order").unwrap();
    assert!(create.spec.params.iter().any(|q| q.name == "page" && q.value == "2"), "an ordinary parameter stays");

    let pass = "correct horse battery";
    let (bytes, _) = bundle::write_redacting(&g, &opts(ExportMode::EncryptedTransfer, Some(pass)), &extra).unwrap();
    assert!(leaked(&objects_of(&bytes)).is_empty(), "encrypted transfer: {:?}", leaked(&objects_of(&bytes)));
    let opened = bundle::open(&bytes, Some(pass)).unwrap();
    let mut expected = g.clone();
    let _ = validate::validate_and_normalize(&mut expected).unwrap();
    assert_eq!(opened.graph.requests, expected.requests, "encrypted transfer restores every literal");
}

/// A literal under a credential-named query parameter typed into a URL field
/// (`anvil add --url '…?api_key=…'` keeps the query in the URL) never
/// reaches the readable objects: the URL is extracted whole, with a preview
/// warning naming the parameters, and encrypted transfer restores it.
#[test]
fn credential_named_query_parameters_in_a_url_never_reach_the_readable_objects() {
    let mut g = sample();
    let url = "https://api.example.com/v1/items?access_token=PLAINQUERYSECRET1&page=2&api_key=PLAINQUERYSECRET2";
    g.requests[0].spec.url = url.into();
    // Encoded names are decoded before the check, and a fragment is part of
    // the exported text too. Userinfo and credential-named parameters: the
    // warning names both.
    g.requests[1].spec.url =
        "https://user:PLAINQUERYSECRET6@api.example.com/cb?client_secret=PLAINQUERYSECRET7&state=s1#id%5Ftoken=PLAINQUERYSECRET3".into();
    // A saved revision keeps its own URL: escaped braces are literal text to
    // the resolver, and a value is checked whole, past a `?` in it.
    let mut rev = with_revision(&mut g);
    rev.spec.url = "https://api.example.com/v0/items?api_key=%7B%7BPLAINQUERYSECRET4%7D%7D&token={{t}}?PLAINQUERYSECRET5".into();
    // The digest the app records: of the spec, credential included.
    let digest = |spec: &RequestSpec| hex::encode(<sha2::Sha256 as sha2::Digest>::digest(serde_json::to_vec(spec).unwrap()));
    rev.spec_sha256 = digest(&rev.spec);
    g.revisions[0] = rev.clone();
    // An untouched revision keeps its digest.
    let mut plain = with_revision(&mut g);
    plain.spec.url = "https://api.example.com/v1/list?page=2".into();
    plain.spec.headers.clear();
    plain.spec.auth = Default::default();
    plain.spec_sha256 = digest(&plain.spec);
    *g.revisions.last_mut().unwrap() = plain.clone();
    // A name holding the credential it carries is not shown either, and a
    // gateway's console link is read as a URL parser reads it (a tab in the
    // name is dropped, so `pass\tword` is `password`).
    g.requests[1].spec.url.push_str("&apikey_PLAINQUERYSECRET8=PLAINQUERYSECRET8");
    let mut gateway = integration(g.workspaces[0].meta.id);
    let anvil_domain::integration::IntegrationKind::FerrumGateway { console_url, .. } = &mut gateway.kind;
    *console_url = Some("https://console.example/ui?pass\tword=PLAINQUERYSECRET9".into());
    g.integrations.push(gateway);
    // A gateway's diagnostic reference lookup is extracted too, and the
    // warning says an import removes it.
    let mut looked_up = integration(g.workspaces[0].meta.id);
    looked_up.name = "lookup gateway".into();
    let anvil_domain::integration::IntegrationKind::FerrumGateway { detail, .. } = &mut looked_up.kind;
    *detail = Some(anvil_domain::integration::DiagnosticDetailAccess {
        base_url: "https://admin.example/x?api_key=PLAINQUERYSECRET32".into(),
        credential: SensitiveValue::Template { value: "{{admin_token}}".into() },
        namespace: None,
    });
    g.integrations.push(looked_up);
    // A template whose value may hold a `?`, `#`, `&` or `=` (any of its
    // definitions in the bundle, through its aliases) can supply the query's
    // start, a parameter or a value: the literal text after it is withheld.
    let mut templated = g.requests[0].clone();
    templated.meta = Meta::new();
    templated.name = "templated base".into();
    templated.spec.url = "{{base}}&pwd=PLAINQUERYSECRET10".into();
    g.requests.push(templated);
    // A `?` after a template-supplied boundary is part of the value, and a
    // template inside the query can supply a separator.
    let mut combined = g.requests[0].clone();
    combined.meta = Meta::new();
    combined.name = "templated base and token".into();
    combined.spec.url = "{{base}}&token={{t}}?PLAINQUERYSECRET12".into();
    g.requests.push(combined);
    let mut in_query = g.requests[0].clone();
    in_query.meta = Meta::new();
    in_query.name = "template in the query".into();
    in_query.spec.url = "https://api.example.com/x?page={{p}}api_key=PLAINQUERYSECRET13".into();
    g.requests.push(in_query);
    // A template can supply the fragment's start too, so a literal `#` is
    // part of a whole value, and once it has begun the query a `?` is part
    // of a name.
    for (name, url) in [
        ("template-supplied fragment", "{{base}}&api_key={{k}}#PLAINQUERYSECRET14"),
        ("name with a `?`", "{{base}}&access_token?x=PLAINQUERYSECRET15"),
        // Right after a template, which may have begun the query or the
        // fragment, a `?` or `#` can be part of the name.
        ("template-led name with a `?`", "{{base}}api_key?v=PLAINQUERYSECRET16"),
        ("template-led name with a `#`", "{{base}}api_key#v=PLAINQUERYSECRET17"),
        // In a query literal text began, a template in a value may supply
        // the next `&`: a `/` in the name after it does not make it a path.
        ("template-led name with a `/` in a query", "https://api.example.com/x?q={{v}}api_key/x?y=PLAINQUERYSECRET18"),
        // A template where a name may begin there may supply it and its `=`.
        ("template-supplied name and `=`", "https://api.example.com/x?page=1&{{auth}}PLAINQUERYSECRET19"),
        // So may a variable the bundle gives a value ending in one, anywhere.
        ("variable-supplied name and `=`", "{{token_prefix}}PLAINQUERYSECRET20"),
        // Through six levels of aliases.
        ("alias chain", "{{alias1}}PLAINQUERYSECRET21"),
        ("variable-supplied name with a `?`", "{{query_mark}}PLAINQUERYSECRET22"),
        // Any definition counts: the folder's and each of twenty
        // environments'.
        ("folder definition over environments", "{{env_prefix}}PLAINQUERYSECRET23"),
        // A value the variable begins and the URL's literal text continues.
        ("value begun by a variable", "{{partial}}PLAINQUERYSECRET24"),
        // A vault secret's value is not read: it may hold anything.
        ("vault-backed prefix", "{{vaulted}}PLAINQUERYSECRET25"),
        // A definition whose name is stored padded does not hide the plain one.
        ("padded and plain definitions", "{{padded}}PLAINQUERYSECRET26"),
        // A `$randomFrom` choice is sent as written: one holding a whole
        // assignment is a credential wherever the helper is.
        ("random choice assignment", "https://api.example.com/x?q=1&{{$randomFrom x|access_token=PLAINQUERYSECRET27}}"),
        // After a variable that may supply a name and its `=`, a choice with
        // no URL syntax of its own may be the value.
        ("random choice after a variable", "{{token_prefix}}{{$randomFrom PLAINQUERYSECRET28|PLAINQUERYSECRET28}}"),
        // A reference is looked up by the name as written: `c=d` is not the
        // variable `c-d` the bundle defines.
        ("masked spelling of another name", "https://api.example.com/x?api_key={{ c=d }}"),
        // A parser drops a tab only after the resolver has read the braces
        // it splits as literal text: no reference, and a credential name.
        ("braces split by a tab", "https://api.example.com/x?pass\tword={\t{PLAINQUERYSECRET30}}"),
        ("userinfo braces split by a tab", "https:/\t/{\t{PLAINQUERYSECRET31}}@api.example.com/x"),
    ] {
        let mut r = g.requests[0].clone();
        r.meta = Meta::new();
        r.name = name.into();
        r.spec.url = url.into();
        g.requests.push(r);
    }
    // A fixed path's `&` and `=` begin no parameter, and a template with no
    // definition fails to resolve when sent: that URL stays readable.
    let readable = "https://api.example.test/items&token=summary?page={{page}}";
    let mut fixed_path = g.requests[0].clone();
    fixed_path.meta = Meta::new();
    fixed_path.name = "fixed path".into();
    fixed_path.spec.url = readable.into();
    g.requests.push(fixed_path);
    // A credential parameter whose value is one reference to a variable the
    // bundle defines, whatever its name, carries no literal.
    let hyphenated = "https://api.example.com/x?api_key={{api-key}}";
    let mut defined_reference = g.requests[0].clone();
    defined_reference.meta = Meta::new();
    defined_reference.name = "defined reference".into();
    defined_reference.spec.url = hyphenated.into();
    g.requests.push(defined_reference);
    // Nor one to a defined name that holds URL syntax, looked up and
    // decoded as written.
    let equals_name = "https://api.example.com/x?api_key={{a=b}}&token={{a&b}}&pwd={{a?b}}&password={{a+b}}&client_secret={{part%20name}}&secret={{tenant\t-key}}#access_token={{a#b}}";
    let mut equals_reference = g.requests[0].clone();
    equals_reference.meta = Meta::new();
    equals_reference.name = "defined name with an `=`".into();
    equals_reference.spec.url = equals_name.into();
    g.requests.push(equals_reference);
    // Nor does a templated host's path, whose `host` holds no URL syntax.
    let readable_path = "{{host}}/oauth/token?grant_type=client_credentials";
    let mut templated_path = g.requests[0].clone();
    templated_path.meta = Meta::new();
    templated_path.name = "templated path".into();
    templated_path.spec.url = readable_path.into();
    g.requests.push(templated_path);
    // So can one in a saved revision's URL.
    let mut base_rev = with_revision(&mut g);
    base_rev.spec.url = "{{base}}&api_key=PLAINQUERYSECRET11".into();
    *g.revisions.last_mut().unwrap() = base_rev;
    // And a choice after a variable that may supply a name and its `=`.
    let mut choice_rev = with_revision(&mut g);
    choice_rev.spec.url = "https://api.example.com/x?q=1&{{auth}}{{$randomFrom PLAINQUERYSECRET29|PLAINQUERYSECRET29}}".into();
    *g.revisions.last_mut().unwrap() = choice_rev.clone();
    g.workspaces[0].variables.push(Variable::plain("token_prefix", "https://api.example.com/x?access_token="));
    for (name, value) in [
        ("base", "https://api.example.com/x?v=1"),
        ("p", "1&"),
        ("v", "x&"),
        ("auth", "api_key="),
        ("partial", "https://api.example.com/x?access_token=AB"),
        (" padded ", "https://api.example.com"),
        ("padded", "https://api.example.com/x?access_token="),
        ("host", "https://api.example.com"),
        ("a=b", "plain"),
        ("a&b", "plain"),
        ("a?b", "plain"),
        ("a#b", "plain"),
        ("a+b", "plain"),
        ("part%20name", "plain"),
        ("tenant\t-key", "plain"),
        ("c-d", "plain"),
    ] {
        g.workspaces[0].variables.push(Variable::plain(name, value));
    }
    let secret = g
        .requests
        .iter()
        .find_map(|r| match &r.spec.auth {
            AuthConfig::ApiKey { value: SensitiveValue::Secret { secret }, .. } => Some(secret.clone()),
            _ => None,
        })
        .unwrap();
    for name in ["vaulted", "api-key"] {
        g.workspaces[0].variables.push(Variable {
            name: name.into(),
            value: SensitiveValue::Secret { secret: secret.clone() },
            secret: true,
            enabled: true,
            description: String::new(),
        });
    }
    for level in 1..6 {
        g.workspaces[0].variables.push(Variable::plain(&format!("alias{level}"), &format!("{{{{alias{}}}}}", level + 1)));
    }
    g.workspaces[0].variables.push(Variable::plain("alias6", "https://api.example.com/x?api_key="));
    g.workspaces[0].variables.push(Variable::plain("query_mark", "https://api.example.com/x?q=1&access_token?x="));
    let template_env = g.environments[0].clone();
    for i in 0..20 {
        let mut env = template_env.clone();
        env.meta = Meta::new();
        env.name = format!("stage {i}");
        env.variables = vec![Variable::plain("env_prefix", &format!("https://e{i}.example/x?page="))];
        g.environments.push(env);
    }
    let folder = g.folders.iter_mut().find(|f| f.meta.id == g.requests[0].folder_id.unwrap()).unwrap();
    folder.variables.push(Variable::plain("env_prefix", "https://api.example.com/x?access_token="));
    let secrets = (1..=32).map(|i| format!("PLAINQUERYSECRET{i}")).collect::<Vec<_>>();
    let leaked = |text: &str| secrets.iter().filter(|v| text.contains(v.as_str())).count();

    let (bytes, preview) = bundle::write_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    assert_eq!(leaked(&text_of(&bytes)), 0, "share safely");
    let warning = preview
        .manifest
        .content_warnings
        .iter()
        .find(|w| w.pointer.ends_with("/spec/url") && w.reason.contains("'access_token', 'api_key'"))
        .unwrap_or_else(|| panic!("{:?}", preview.manifest.content_warnings));
    assert!(warning.reason.contains("the whole URL is exported as {{secret_url}}"), "{}", warning.reason);
    assert!(preview.manifest.excluded.iter().any(|e| e.contains("secret_url")), "{:?}", preview.manifest.excluded);
    assert!(preview.manifest.content_warnings.iter().any(|w| w.reason.contains("'id_token'")), "{:?}", preview.manifest.content_warnings);
    let both = preview
        .manifest
        .content_warnings
        .iter()
        .find(|w| w.reason.contains("password in the URL"))
        .unwrap_or_else(|| panic!("{:?}", preview.manifest.content_warnings));
    assert!(
        both.reason.contains(
            "and carries a literal value in the credential-named query parameters 'client_secret', 'id_token', \
             (another credential-named parameter, name not shown)"
        ),
        "{}",
        both.reason
    );
    assert!(
        preview.manifest.content_warnings.iter().any(|w| w.pointer.ends_with("/console_url") && w.reason.contains("'password'")),
        "{:?}",
        preview.manifest.content_warnings
    );
    let lookup = preview
        .manifest
        .content_warnings
        .iter()
        .find(|w| w.pointer.ends_with("/detail/base_url"))
        .unwrap_or_else(|| panic!("{:?}", preview.manifest.content_warnings));
    assert!(lookup.reason.contains("an import removes the gateway profile's diagnostic reference lookup"), "{}", lookup.reason);
    assert!(!lookup.reason.contains("restored"), "{}", lookup.reason);
    assert_eq!(leaked(&serde_json::to_string(&preview).unwrap()), 0, "nor does the preview");
    assert_eq!(opened_console(&bytes, None), "{{secret_console_url}}");
    let opened = bundle::open(&bytes, None).unwrap();
    let (kept, withheld): (Vec<_>, Vec<_>) = opened
        .graph
        .requests
        .iter()
        .partition(|r| ["fixed path", "templated path", "defined reference", "defined name with an `=`"].contains(&r.name.as_str()));
    assert!(withheld.iter().all(|r| r.spec.url.starts_with("{{secret_url")), "{:?}", opened.graph.requests);
    assert_eq!(kept.iter().map(|r| r.spec.url.as_str()).collect::<Vec<_>>(), [readable, hyphenated, equals_name, readable_path]);
    let opened_rev = |id| opened.graph.revisions.iter().find(|r| r.id == id).unwrap();
    assert!(opened_rev(rev.id).spec.url.starts_with("{{secret_url"), "{:?}", opened.graph.revisions);
    assert!(opened_rev(choice_rev.id).spec.url.starts_with("{{secret_url"), "{:?}", opened.graph.revisions);
    // The redacted revision's digest of the original spec is not carried.
    assert!(!text_of(&bytes).contains(&rev.spec_sha256));
    assert_eq!(opened_rev(rev.id).spec_sha256, "0".repeat(64));
    assert_eq!(opened_rev(plain.id).spec_sha256, plain.spec_sha256, "{:?}", opened_rev(plain.id).spec);

    let pass = "correct horse battery";
    let (bytes, _) = bundle::write_redacting(&g, &opts(ExportMode::EncryptedTransfer, Some(pass)), &[]).unwrap();
    // Every entry but the sealed vault is readable: none holds a value.
    assert_eq!(leaked(&text_of(&bytes)), 0, "encrypted transfer");
    assert_eq!(opened_console(&bytes, Some(pass)), "https://console.example/ui?pass\tword=PLAINQUERYSECRET9");
    let opened = bundle::open(&bytes, Some(pass)).unwrap();
    let mut expected = g.clone();
    let _ = validate::validate_and_normalize(&mut expected).unwrap();
    assert_eq!(opened.graph.requests, expected.requests, "encrypted transfer restores the URLs");
    for (got, want) in opened.graph.revisions.iter().zip(&expected.revisions) {
        assert_eq!(got.spec, want.spec, "and the revisions'");
    }
    // The restored revision's digest is computed again from its spec.
    assert_eq!(opened_rev_digest(&opened, rev.id), digest(&rev.spec));
    assert_eq!(opened_rev_digest(&opened, rev.id), rev.spec_sha256);
    assert!(!objects_of(&bytes).contains(&rev.spec_sha256), "nor its digest");
}

/// The digest of revision `id` as opened.
fn opened_rev_digest(opened: &anvil_portability::Opened, id: Id) -> String {
    opened.graph.revisions.iter().find(|r| r.id == id).unwrap().spec_sha256.clone()
}

/// The hash in an import link stays readable only where it is the hash of the
/// request the bundle carries: not where the export took a value out, nor
/// where the request was edited since its import. A share-safe import then has
/// a zero digest there, and an encrypted transfer restores it, with the
/// digest of a revision, which covers it.
#[test]
fn an_import_link_keeps_its_hash_only_where_it_is_the_exported_requests() {
    let digest = |spec: &RequestSpec| hex_sha(&serde_json::to_vec(spec).unwrap());
    let imported = |headers: &[(&str, &str)]| {
        let mut spec = RequestSpec::http("GET", "https://api.example.com/v1/list?page=2");
        spec.headers = headers.iter().map(|(n, v)| KeyValue::new(*n, *v)).collect();
        let generated_hash = anvil_import::spec_hash(&spec);
        spec.source = Some(ImportSource { import_id: Id::new(), operation_key: "listItems".into(), generated_hash });
        spec
    };
    // Still as imported, with a value the export takes out.
    let withheld = imported(&[("X-Master-Key", "master-literal-0009")]);
    // The same request, its value moved to a variable since: the export takes
    // nothing out of it, but the hash is still that of the value.
    let mut edited = withheld.clone();
    edited.headers[0].value = "{{master_key}}".into();
    // As imported, with nothing to take out.
    let plain = imported(&[("Accept", "application/json")]);

    let mut g = sample();
    let mut ids = Vec::new();
    for spec in [&withheld, &edited, &plain] {
        let mut r = g.requests[0].clone();
        r.meta = Meta::new();
        r.spec = spec.clone();
        let rev = RequestRevision {
            id: Id::new(),
            request_id: r.meta.id,
            created_at: anvil_domain::Timestamp::now(),
            spec_sha256: digest(spec),
            spec: spec.clone(),
        };
        r.revision_id = Some(rev.id);
        ids.push((r.meta.id, rev.id));
        g.requests.push(r);
        g.revisions.push(rev);
    }
    let hash = |spec: &RequestSpec| spec.source.as_ref().unwrap().generated_hash.clone();
    let of = |g: &PortableGraph, (request, revision): (Id, Id)| {
        let r = g.requests.iter().find(|r| r.meta.id == request).unwrap().spec.clone();
        let rev = g.revisions.iter().find(|r| r.id == revision).unwrap().clone();
        (r, rev.spec, rev.spec_sha256)
    };
    let zero = "0".repeat(64);

    let (bytes, _) = bundle::write_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    let text = text_of(&bytes);
    for d in [hash(&withheld), digest(&withheld), digest(&edited)] {
        assert!(!text.contains(&d), "{d} is readable");
    }
    let opened = bundle::open(&bytes, None).unwrap().graph;
    for ids in &ids[..2] {
        let (request, revision, spec_sha256) = of(&opened, *ids);
        assert_eq!((hash(&request), hash(&revision), spec_sha256), (zero.clone(), zero.clone(), zero.clone()));
    }
    assert_eq!(of(&opened, ids[2]), (plain.clone(), plain.clone(), digest(&plain)), "a link that matches is kept");
    // Shared again, the zero digest stays one.
    let (again, _) = bundle::write_redacting(&opened, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    assert_eq!(hash(&of(&bundle::open(&again, None).unwrap().graph, ids[1]).0), zero);

    let pass = Some("correct horse battery");
    let (bytes, _) = bundle::write_redacting(&g, &opts(ExportMode::EncryptedTransfer, pass), &[]).unwrap();
    let text = text_of(&bytes);
    for d in [hash(&withheld), digest(&withheld), digest(&edited)] {
        assert!(!text.contains(&d), "{d} is readable");
    }
    let opened = bundle::open(&bytes, pass).unwrap().graph;
    for (ids, spec) in ids.iter().zip([&withheld, &edited, &plain]) {
        assert_eq!(of(&opened, *ids), (spec.clone(), spec.clone(), digest(spec)), "restored as it was");
    }
}

/// A history record travels without the digest of the body its request sent:
/// the bundle does not carry that body.
#[test]
fn history_records_travel_without_the_digest_of_the_body_sent() {
    let mut g = sample();
    let mut record = execution_record(Some(g.workspaces[0].meta.id));
    let sent = hex_sha(b"name=value&note=form-literal-0010");
    record.prepared.body_bytes = 33;
    record.prepared.body_sha256 = Some(sent.clone());
    g.history.push(serde_json::to_value(&record).unwrap());
    record.prepared.body_sha256 = None;
    for (mode, pass) in [(ExportMode::ShareSafely, None), (ExportMode::EncryptedTransfer, Some("correct horse battery"))] {
        let (bytes, _) = bundle::write_redacting(&g, &ExportOptions { include_history: true, ..opts(mode, pass) }, &[]).unwrap();
        assert!(!text_of(&bytes).contains(&sent), "{mode:?}");
        let opened = bundle::open(&bytes, pass).unwrap();
        assert_eq!(opened.graph.history, [serde_json::to_value(&record).unwrap()], "{mode:?}: nothing else changes");
    }
}

/// Included history carries no URL with a credential by the export's rule
/// (a name only the importer's rule knows, such as `pwd`, too), in either
/// mode, in any readable entry: a structured URL field is judged whole (an
/// absolute URL, one stored as written by a local preparation failure,
/// scheme-less or templated, and a proxy URL), and a URL in prose up to
/// whitespace (an apostrophe does not end it). A response header that is or
/// holds a URL reference, relative ones included (`Location`, `Link`,
/// `Refresh`), is judged too. Other URLs stay, and the preview and the
/// written bundle list the same exclusions. A URL field kept as written by a
/// request that failed before it was sent, still holding a template, is
/// withheld whatever its variables now say.
#[test]
fn history_urls_with_a_credential_never_reach_the_bundle() {
    let mut g = sample();
    let ws = Some(g.workspaces[0].meta.id);
    g.workspaces[0].variables.push(Variable::plain("history_prefix", "https://api.example.com/x?access_token="));
    let top = g.folders.iter_mut().find(|f| f.parent_id.is_none()).unwrap();
    top.variables.push(Variable::plain("folder_prefix", "https://api.example.com/y?api_key="));
    let nested = g.requests.iter().find(|r| r.folder_id.is_some_and(|f| f != top.meta.id)).unwrap().meta.id;
    let record = |url: &str, proxy: Option<&str>, summary: &str| {
        let mut rec = execution_record(ws);
        rec.prepared.url = url.into();
        rec.prepared.proxy = proxy.map(Into::into);
        rec.outcome.summary = summary.into();
        serde_json::to_value(&rec).unwrap()
    };
    let with_headers = |mut v: serde_json::Value, headers: &[(&str, &str)]| {
        use anvil_domain::execution::{BodyCapture, BodyCompleteness, HeaderEntry, ResponseRecord};
        let response = ResponseRecord {
            status: 302,
            reason: None,
            http_version: "HTTP/1.1".into(),
            headers: headers.iter().map(|(name, value)| HeaderEntry { name: (*name).into(), value: (*value).into() }).collect(),
            trailers: vec![],
            trailers_received: false,
            body: BodyCapture {
                completeness: BodyCompleteness::Complete,
                wire_bytes: 0,
                declared_length: Some(0),
                captured_bytes: 0,
                display_truncated: false,
                content_type: None,
                content_encoding: None,
                decoded_bytes: None,
                decoding: None,
                decoding_detail: None,
                blob_sha256: None,
            },
        };
        v["response"] = serde_json::to_value(response).unwrap();
        v
    };
    g.history = vec![
        with_headers(
            record(
                "https://api.example.com/v1/items?pwd=PLAINHISTORYSECRET1&page=2",
                None,
                "redirected to https://api.example.com/v2/items?page=2",
            ),
            &[
                ("Location", "/login?pwd=PLAINHISTORYSECRET6"),
                ("link", "</next?page=2>; rel=next, </prev?pwd=PLAINHISTORYSECRET7>; rel=prev"),
                ("Refresh", "0; url=/r?pwd=PLAINHISTORYSECRET8"),
                ("Content-Location", "/v2/items?page=2"),
            ],
        ),
        record("api.example.com/v1/items?pwd=PLAINHISTORYSECRET2", Some("http://u:PLAINHISTORYSECRET3@proxy.example:3128"), "not sent"),
        record(
            "{{base}}&token={{t}}?PLAINHISTORYSECRET4",
            None,
            // A later URL joined to an earlier one without a space is read
            // from its own start.
            "see https://api.example.com/it's?pwd=PLAINHISTORYSECRET5 and https://api.example.com/ok?q=1,https://api.example.com/next?token=PLAINHISTORYSECRET22",
        ),
        // A `Link`'s `anchor` is a URL reference too, and each matching
        // target counts; a `Refresh` URL runs past an apostrophe, unquoted
        // or in double quotes.
        with_headers(
            record("https://api.example.com/v1/ok", None, "ok"),
            &[
                ("Link", r#"</a?page=1>; rel=x; anchor="/doc?pwd=PLAINHISTORYSECRET9""#),
                ("Link", "</b?pwd=PLAINHISTORYSECRET10>; rel=y, </c?token=PLAINHISTORYSECRET11>; rel=z"),
                ("Refresh", r#"5; url="/it's?pwd=PLAINHISTORYSECRET12""#),
                ("Refresh", "5;URL=/o'k?pwd=PLAINHISTORYSECRET13"),
                ("Link", r#"</a?page=1>; rel=x; anchor="/doc?page=2""#),
                // A quoted anchor is read as it means: unescaped.
                ("Link", r#"</a>; rel=x; anchor="/doc?p\wd=PLAINHISTORYSECRET14""#),
                // A quoted parameter that holds `;anchor=` never takes the
                // start of the real anchor after it.
                ("Link", r#"</a>; title="see ;anchor=", </b>; anchor="/doc?pwd=PLAINHISTORYSECRET21""#),
                // A relative reference with an `@` in its path has no
                // authority; a scheme-relative one begins with its own.
                ("Referer", "people@example.test/settings"),
                ("Location", "//u:PLAINHISTORYSECRET23@c.example/next"),
                // The redirect handler's parser skips extra slashes and
                // backslashes before an http or https authority.
                ("Location", "https:///u:PLAINHISTORYSECRET24@c.example/next"),
                ("Content-Location", r"\\u:PLAINHISTORYSECRET25@c.example/"),
            ],
        ),
        // A finding's URL evidence (a problem report's relative instance)
        // is judged whole, and its copy in the remediation with it.
        {
            use anvil_domain::diagnostics::*;
            let mut v = record("https://api.example.com/v1/orders", None, "409");
            let instance = "/orders/7?pwd=PLAINHISTORYSECRET15";
            let evidence = |key: &str, value: &str| Evidence {
                source: EvidenceSource::BodyContent,
                key: key.into(),
                value: value.into(),
                attempt: None,
            };
            v["findings"] = serde_json::to_value(vec![DiagnosticFinding {
                code: "http.problem_details".into(),
                rule_id: "http.status".into(),
                rule_version: 1,
                title: "The API reported a problem".into(),
                explanation: "The response carries a problem report.".into(),
                scope: SourceScope::LocalClient,
                confidence: Confidence::Likely,
                severity: Severity::Warning,
                evidence: vec![evidence("body.problem.instance", instance), evidence("body.problem.type", "/problems/conflict")],
                alternatives: vec![],
                does_not_prove: vec![],
                remediation: vec![Remediation {
                    text: format!("quote the problem report's instance \"{instance}\""),
                    owner: Owner::Caller,
                }],
                owner: Owner::ApiOwner,
                confirm_with: vec![],
            }])
            .unwrap();
            v
        },
        // A preparation failure keeps the URL as written, in the summary
        // and its one attempt.
        {
            use anvil_domain::execution::{AttemptObservation, AttemptReason, ByteCounts, DispatchState};
            let url = "{{folder_prefix}}PLAINHISTORYSECRET16";
            let mut rec = execution_record(ws);
            rec.request_id = Some(nested);
            rec.prepared.url = url.into();
            rec.attempts = vec![AttemptObservation {
                index: 0,
                reason: AttemptReason::Initial,
                method: "GET".into(),
                url: url.into(),
                started_at: rec.started_at,
                connection: None,
                phases: vec![],
                dispatch: DispatchState::NotDispatched,
                bytes: ByteCounts::default(),
                response_status: None,
                failure: None,
                duration_us: 0,
                early_data: None,
            }];
            serde_json::to_value(&rec).unwrap()
        },
        record("{{history_prefix}}PLAINHISTORYSECRET17", None, "not prepared"),
        // What a template resolved to when the record was kept is not
        // known (the variable may have been edited, disabled or removed
        // since): a URL field that still holds one is withheld whatever it
        // reads as now.
        record("{{gone_prefix}}PLAINHISTORYSECRET20", None, "not prepared"),
        record("{{baseUrl}}/orders", None, "not prepared"),
        // A problem report's `type` that begins its `instance`: both are
        // withheld from the remediation that quotes them, whole.
        {
            use anvil_domain::diagnostics::*;
            let mut v = record("https://api.example.com/v1/orders", None, "409");
            let (kind, instance) = ("/p?pwd=PLAINHISTORYSECRET18", "/p?pwd=PLAINHISTORYSECRET18&id=PLAINHISTORYSECRET19");
            let evidence = |key: &str, value: &str| Evidence {
                source: EvidenceSource::BodyContent,
                key: key.into(),
                value: value.into(),
                attempt: None,
            };
            v["findings"] = serde_json::to_value(vec![DiagnosticFinding {
                code: "http.problem_details".into(),
                rule_id: "http.status".into(),
                rule_version: 1,
                title: "The API reported a problem".into(),
                explanation: "The response carries a problem report.".into(),
                scope: SourceScope::LocalClient,
                confidence: Confidence::Likely,
                severity: Severity::Warning,
                evidence: vec![evidence("body.problem.type", kind), evidence("body.problem.instance", instance)],
                alternatives: vec![],
                does_not_prove: vec![],
                remediation: vec![Remediation {
                    text: format!("see the problem type \"{kind}\" and quote its instance \"{instance}\""),
                    owner: Owner::Caller,
                }],
                owner: Owner::ApiOwner,
                confirm_with: vec![],
            }])
            .unwrap();
            v
        },
    ];
    let secrets = (1..=25).map(|i| format!("PLAINHISTORYSECRET{i}")).collect::<Vec<_>>();
    for (mode, pass) in [(ExportMode::ShareSafely, None), (ExportMode::EncryptedTransfer, Some("correct horse battery"))] {
        let opts = ExportOptions { include_history: true, ..opts(mode, pass) };
        let dry = bundle::preview_redacting(&g, &opts, &[]).unwrap();
        let (bytes, preview) = bundle::write_redacting(&g, &opts, &[]).unwrap();
        let text = text_of(&bytes);
        assert!(secrets.iter().all(|v| !text.contains(v.as_str())), "{mode:?}");
        assert_eq!(dry.manifest.excluded, preview.manifest.excluded, "{mode:?}: the preview lists what the bundle leaves out");
        assert!(
            preview.manifest.excluded.iter().any(|e| e.starts_with("27 URLs withheld from history records")),
            "{:?}",
            preview.manifest.excluded
        );
        let opened = bundle::open(&bytes, pass).unwrap();
        let h = &opened.graph.history;
        assert_eq!(h[0]["prepared"]["url"], anvil_domain::secret::REDACTED, "{mode:?}");
        assert_eq!(h[0]["outcome"]["summary"], "redirected to https://api.example.com/v2/items?page=2");
        let headers: Vec<(&str, &str)> = h[0]["response"]["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e["name"].as_str().unwrap(), e["value"].as_str().unwrap()))
            .collect();
        let r = anvil_domain::secret::REDACTED;
        assert_eq!(headers, [("Location", r), ("link", r), ("Refresh", r), ("Content-Location", "/v2/items?page=2")], "{mode:?}");
        assert_eq!(h[1]["prepared"]["url"], anvil_domain::secret::REDACTED);
        assert_eq!(h[1]["prepared"]["proxy"], anvil_domain::secret::REDACTED);
        assert_eq!(h[2]["prepared"]["url"], anvil_domain::secret::REDACTED);
        assert_eq!(h[2]["outcome"]["summary"], format!("see {r} and https://api.example.com/ok?q=1,{r}"), "{mode:?}");
        let values: Vec<&str> = h[3]["response"]["headers"].as_array().unwrap().iter().map(|e| e["value"].as_str().unwrap()).collect();
        assert_eq!(
            values,
            [r, r, r, r, r#"</a?page=1>; rel=x; anchor="/doc?page=2""#, r, r, "people@example.test/settings", r, r, r],
            "{mode:?}"
        );
        assert_eq!(h[3]["prepared"]["url"], "https://api.example.com/v1/ok");
        let finding = &h[4]["findings"][0];
        assert_eq!(finding["evidence"][0]["value"], r, "{mode:?}");
        assert_eq!(finding["evidence"][1]["value"], "/problems/conflict");
        assert_eq!(finding["remediation"][0]["text"], format!("quote the problem report's instance \"{r}\""));
        assert_eq!(h[5]["prepared"]["url"], r, "{mode:?}");
        assert_eq!(h[5]["attempts"][0]["url"], r, "{mode:?}");
        assert_eq!(h[6]["prepared"]["url"], r, "{mode:?}");
        assert_eq!(h[7]["prepared"]["url"], r, "{mode:?}");
        assert_eq!(h[8]["prepared"]["url"], r, "{mode:?}");
        let finding = &h[9]["findings"][0];
        assert_eq!(finding["remediation"][0]["text"], format!("see the problem type \"{r}\" and quote its instance \"{r}\""));
    }
}

/// The console link of the bundle's one gateway profile, as opened.
fn opened_console(bytes: &[u8], pass: Option<&str>) -> String {
    let opened = bundle::open(bytes, pass).unwrap();
    let anvil_domain::integration::IntegrationKind::FerrumGateway { console_url, .. } = &opened.graph.integrations[0].kind;
    console_url.clone().unwrap_or_default()
}

#[test]
fn data_004_wrong_passphrase_fails_safely() {
    let g = sample();
    let (bytes, _) = bundle::write_redacting(&g, &opts(ExportMode::EncryptedTransfer, Some("correct horse battery")), &[]).unwrap();
    assert!(matches!(bundle::open(&bytes, Some("wrong passphrase!")), Err(BundleError::WrongPassphrase)));
    assert!(matches!(bundle::open(&bytes, None), Err(BundleError::PassphraseRequired)));
}

/// The export passphrase's minimum length counts characters, as its message
/// says, not bytes (#536).
#[test]
fn encrypted_exports_count_passphrase_characters() {
    let g = sample();
    let short = bundle::write_redacting(&g, &opts(ExportMode::EncryptedTransfer, Some("éééé")), &[]);
    assert!(matches!(&short, Err(BundleError::Invalid(m)) if m.contains("at least 8 characters")), "four characters, eight bytes");
    assert!(bundle::write_redacting(&g, &opts(ExportMode::EncryptedTransfer, Some("éééééééé")), &[]).is_ok());
}

#[test]
fn data_005_corrupt_or_truncated_bundles_are_rejected() {
    let (bytes, _) = bundle::write_redacting(&sample(), &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    assert!(bundle::open(&bytes[..bytes.len() / 2], None).is_err(), "truncated");
    // Modify one entry but keep a valid zip: rewrite objects.json.
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(&bytes[..])).unwrap();
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for i in 0..z.len() {
        let mut f = z.by_index(i).unwrap();
        let name = f.name().unwrap().into_owned();
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut b).unwrap();
        if name == "workspace/objects.json" {
            b = String::from_utf8(b).unwrap().replace("Payments", "Tampered").into_bytes();
        }
        w.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(&b).unwrap();
    }
    let tampered = w.finish().unwrap().into_inner();
    assert!(matches!(bundle::open(&tampered, None), Err(BundleError::Checksum(_))));
}

fn zip_with(entries: &[(&str, &[u8])], symlink: Option<&str>) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (n, b) in entries {
        w.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(b).unwrap();
    }
    if let Some(s) = symlink {
        w.add_symlink(s, "/etc/passwd", zip::write::SimpleFileOptions::default()).unwrap();
    }
    w.finish().unwrap().into_inner()
}

#[test]
fn data_007_traversal_symlink_and_bomb_are_rejected() {
    let traversal = zip_with(&[("manifest.json", b"{}"), ("../../evil.sh", b"x")], None);
    assert!(matches!(bundle::open(&traversal, None), Err(BundleError::Unsafe(..))));
    let absolute = zip_with(&[("/etc/cron.d/x", b"x")], None);
    assert!(matches!(bundle::open(&absolute, None), Err(BundleError::Unsafe(..))));
    let link = zip_with(&[("manifest.json", b"{}")], Some("attachments/0000000000000000000000000000000000000000000000000000000000000000"));
    assert!(matches!(bundle::open(&link, None), Err(BundleError::Unsafe(..))));
    // One MiB is enough to exceed the production compression-ratio limit.
    let big = vec![0u8; 1024 * 1024];
    let name = format!("attachments/{}", "a".repeat(64));
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    w.start_file(name, zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated)).unwrap();
    w.write_all(&big).unwrap();
    let bomb = w.finish().unwrap().into_inner();
    assert!(bomb.len() < 2 * 1024 * 1024);
    assert!(matches!(bundle::open(&bomb, None), Err(BundleError::Limits(_))));
}

#[test]
fn data_008_imports_never_activate_bypass_or_trust() {
    let mut g = sample();
    g.scenarios.push(Scenario {
        meta: Meta::new(),
        workspace_id: g.workspaces[0].meta.id,
        name: "s".into(),
        description: "".into(),
        steps: vec![],
        dataset_id: None,
        iterations: 1,
        stop_on_failure: false,
        trusted: true,
    });
    g.integrations.push(anvil_domain::integration::IntegrationProfile {
        id: Id::new(),
        workspace_id: g.workspaces[0].meta.id,
        name: "lab gateway".into(),
        kind: anvil_domain::integration::IntegrationKind::FerrumGateway {
            hosts: vec![anvil_domain::tls::HostBinding { host: "api.example.com".into(), port: None }],
            compatibility_id: "ferrum-edge-1.0.1".into(),
            require_verified_tls: false,
            detail: None,
            console_url: None,
        },
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    });
    g.requests[0].spec.settings.redirects =
        Some(anvil_domain::settings::RedirectPolicy { follow: true, max: 5, forward_credentials_cross_origin: true });
    g.workspaces[0].settings.early_data =
        Some(anvil_domain::settings::EarlyDataPolicy { enabled: true, extra_methods: vec!["PUT".into()] });
    let (bytes, _) = bundle::write_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    let opened = bundle::open(&bytes, None).unwrap();
    assert!(opened.graph.tls_profiles.iter().all(|t| t.verify), "verification bypass is not imported as active");
    assert!(opened.graph.scenarios.iter().all(|s| !s.trusted));
    assert!(opened.warnings.iter().any(|w| w.contains("re-enabled")));
    let anvil_domain::integration::IntegrationKind::FerrumGateway { require_verified_tls, .. } = &opened.graph.integrations[0].kind;
    assert!(*require_verified_tls, "plain-HTTP marker trust is not imported as active");
    assert!(
        opened.graph.requests.iter().all(|r| r.spec.settings.redirects.as_ref().is_none_or(|p| !p.forward_credentials_cross_origin)),
        "cross-origin credential forwarding is not imported as active"
    );
    assert!(opened.warnings.iter().any(|w| w.contains("other origins")));
    assert!(
        opened.graph.workspaces.iter().all(|w| w.settings.early_data.as_ref().is_none_or(|e| !e.enabled)),
        "replayable 0-RTT early data is not imported as active"
    );
    assert!(opened.warnings.iter().any(|w| w.contains("0-RTT early data")));
}

/// App settings travel only in a full backup, whose restore runs the same
/// normalisation: they are the lowest settings layer of every workspace's
/// requests, so they are normalised like workspace, folder and request
/// settings.
#[test]
fn data_008_app_settings_are_normalised_like_other_settings() {
    use anvil_domain::settings::{AppSettings, EarlyDataPolicy, RedirectPolicy, SettingsOverrides};
    let mut g = sample();
    let defaults = SettingsOverrides {
        redirects: Some(RedirectPolicy { follow: true, max: 5, forward_credentials_cross_origin: true }),
        early_data: Some(EarlyDataPolicy { enabled: true, extra_methods: vec![] }),
        ..Default::default()
    };
    g.app_settings = Some(AppSettings { defaults, ..Default::default() });
    let warnings = validate::validate_and_normalize(&mut g).unwrap();
    let defaults = g.app_settings.unwrap().defaults;
    assert!(defaults.redirects.is_some_and(|r| !r.forward_credentials_cross_origin), "{:?}", defaults.redirects);
    assert!(defaults.early_data.as_ref().is_some_and(|e| !e.enabled), "{:?}", defaults.early_data);
    assert!(warnings.iter().any(|w| w.contains("other origins")), "{warnings:?}");
    assert!(warnings.iter().any(|w| w.contains("0-RTT early data")), "{warnings:?}");
}

/// SPIFFE Workload API sources need no secret, so an import draws on the
/// importing machine's identity: "send a failing JWT-SVID" is never
/// imported, and the profiles that use the identity are named. A JWT-SVID
/// held as a value is a secret like any other (placeholder when shared).
#[test]
fn data_008_workload_api_sources_are_flagged_and_send_anyway_is_not_imported() {
    use anvil_domain::workload::{JwtSvidConfig, JwtSvidSource};
    let mut g = sample();
    let jwt = |source: JwtSvidSource| JwtSvidConfig {
        source,
        audiences: vec!["spiffe://example.org/api".into()],
        endpoint: "unix:///run/spire/sockets/agent.sock".into(),
        spiffe_id: None,
        verify_with_bundles: true,
        send_despite_failed_checks: true,
        header_name: "Authorization".into(),
        prefix: "Bearer".into(),
    };
    g.requests[0].spec.auth = AuthConfig::JwtSvid { config: jwt(JwtSvidSource::WorkloadApi) };
    g.requests[1].spec.auth = AuthConfig::Multi {
        profiles: vec![AuthConfig::JwtSvid {
            config: jwt(JwtSvidSource::Value { token: SensitiveValue::template("eyJ.LITERAL.jwtsvid") }),
        }],
    };
    g.tls_profiles[0].client_identity =
        Some(anvil_domain::tls::ClientIdentity::WorkloadApi { endpoint: String::new(), spiffe_id: None, trust_bundle: true });
    let (bytes, _) = bundle::write_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    assert!(!text_of(&bytes).contains("eyJ.LITERAL.jwtsvid"), "a JWT-SVID value is not shared");
    let opened = bundle::open(&bytes, None).unwrap();
    for r in &opened.graph.requests {
        let cfg = match &r.spec.auth {
            AuthConfig::JwtSvid { config } => config,
            AuthConfig::Multi { profiles } => match &profiles[0] {
                AuthConfig::JwtSvid { config } => config,
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        };
        assert!(!cfg.send_despite_failed_checks, "send-anyway is not imported as active");
    }
    assert!(opened.warnings.iter().any(|w| w.contains("2 JWT-SVID auth profile(s) sent tokens that failed")), "{:?}", opened.warnings);
    assert!(opened.warnings.iter().any(|w| w.contains("1 JWT-SVID auth profile(s) fetch tokens from this machine's SPIFFE Workload API")));
    assert!(opened.warnings.iter().any(|w| w.contains("TLS profile(s) lab present this machine's X.509-SVID")));
}

#[test]
fn imports_never_open_an_import_root_and_list_every_linked_file() {
    let mut g = sample();
    let ws = g.workspaces[0].meta.id;
    let env = g.environments[0].meta.id;
    g.folders[0].import_root = true;
    g.folders[0].use_workspace_scope = true;
    g.folders[0].import_environment_ids = vec![env, Id::new()];
    let upload = AttachmentRef::LinkedFile { path: "/home/user/upload.bin".into() };
    g.requests[0].spec.body = Body::Binary { attachment: upload, content_type: None };
    g.datasets.push(Dataset {
        meta: Meta::new(),
        workspace_id: ws,
        name: "rows".into(),
        format: DatasetFormat::Csv,
        attachment: AttachmentRef::LinkedFile { path: "/home/user/rows.csv".into() },
        sensitive_columns: vec![],
    });
    let (bytes, preview) = bundle::write_redacting(&g, &opts(ExportMode::EncryptedTransfer, Some("correct horse battery")), &[]).unwrap();
    assert!(preview.manifest.device_bindings.iter().any(|d| d.contains("datasets")), "{:?}", preview.manifest.device_bindings);

    let opened = bundle::open(&bytes, Some("correct horse battery")).unwrap();
    let root = opened.graph.folders.iter().find(|f| f.meta.id == g.folders[0].meta.id).unwrap();
    assert!(root.import_root, "the boundary is kept");
    assert!(!root.use_workspace_scope, "the device-local choice is not");
    assert_eq!(root.import_environment_ids, vec![env], "only environments of its own workspace in the bundle");
    assert!(opened.warnings.iter().any(|w| w.contains("imported collection")), "{:?}", opened.warnings);
    let expected = vec!["request 'Create order': /home/user/upload.bin".to_string(), "dataset 'rows': /home/user/rows.csv".to_string()];
    assert_eq!(opened.graph.linked_files(), expected);
    assert!(opened.warnings.iter().any(|w| w.contains("/home/user/rows.csv")), "{:?}", opened.warnings);

    // A duplicate's import root names the copied environment.
    let mut dup = opened.graph.clone();
    plan::remap_all(&mut dup).unwrap();
    let root = dup.folders.iter().find(|f| f.import_root).unwrap();
    assert_eq!(root.import_environment_ids, vec![dup.environments[0].meta.id]);
    assert_ne!(root.import_environment_ids, vec![env]);
}

#[test]
fn export_previews_list_the_linked_file_paths_they_carry() {
    let mut g = sample();
    // Nothing linked: no paths, no warning.
    let preview = bundle::preview_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    assert!(preview.linked_files.is_empty());
    assert!(!preview.manifest.device_bindings.iter().any(|d| d.contains("linked local files")), "{:?}", preview.manifest.device_bindings);

    let ws = g.workspaces[0].meta.id;
    let linked = |path: &str| AttachmentRef::LinkedFile { path: path.into() };
    let part = |path: &str| MultipartPart {
        name: "file".into(),
        enabled: true,
        content: MultipartContent::File { attachment: linked(path), file_name: None },
        content_type: None,
    };
    // The same path twice in one request is listed once for it.
    let parts = vec![part("/Users/alice/Desktop/a.bin"), part("/Users/alice/Desktop/b.bin"), part("/Users/alice/Desktop/a.bin")];
    g.requests[0].spec.body = Body::Multipart { parts };
    g.requests[1].spec.body = Body::Binary { attachment: linked("/Users/alice/Desktop/a.bin"), content_type: None };
    g.datasets.push(Dataset {
        meta: Meta::new(),
        workspace_id: ws,
        name: "rows".into(),
        format: DatasetFormat::Csv,
        attachment: linked("/Users/alice/data/rows.csv"),
        sensitive_columns: vec![],
    });
    let expected = vec![
        format!("request '{}': /Users/alice/Desktop/a.bin", g.requests[0].name),
        format!("request '{}': /Users/alice/Desktop/b.bin", g.requests[0].name),
        format!("request '{}': /Users/alice/Desktop/a.bin", g.requests[1].name),
        "dataset 'rows': /Users/alice/data/rows.csv".to_string(),
    ];
    // Every mode carries the paths, so every preview lists them, beside the
    // warning that they need choosing again on the target machine.
    for (mode, pass) in [(ExportMode::ShareSafely, None), (ExportMode::EncryptedTransfer, Some("correct horse battery"))] {
        let preview = bundle::preview_redacting(&g, &opts(mode, pass), &[]).unwrap();
        assert_eq!(preview.linked_files, expected, "{mode:?}");
        let warned = &preview.manifest.device_bindings;
        assert!(warned.iter().any(|d| d.contains("linked local files")), "{warned:?}");
        let (bytes, written) = bundle::write_redacting(&g, &opts(mode, pass), &[]).unwrap();
        assert_eq!(written.linked_files, expected, "{mode:?}");
        // The listing is for the user exporting; the bundle's manifest does
        // not repeat the paths.
        let opened = bundle::open(&bytes, pass).unwrap();
        let manifest = serde_json::to_string(&opened.manifest).unwrap();
        assert!(!manifest.contains("/Users/alice"), "{manifest}");
        assert_eq!(opened.graph.linked_files(), expected);
    }
}

/// A JWT-SVID auth reading a token file.
fn svid_file(path: &str) -> AuthConfig {
    serde_json::from_value(serde_json::json!({
        "type": "jwt_svid",
        "config": { "source": { "kind": "file", "path": path }, "audiences": ["spiffe://example.test/api"] }
    }))
    .unwrap()
}

/// JWT-SVID token-file paths on a workspace, a folder and a request (also
/// inside a nested multi-auth set) travel in `objects.json`, so every
/// preview lists them and the manifest says to bind them again (#590).
#[test]
fn export_previews_list_jwt_svid_token_files() {
    let mut g = sample();
    let preview = bundle::preview_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    assert!(g.token_files().is_empty() && preview.linked_files.is_empty());
    assert!(!preview.manifest.device_bindings.iter().any(|d| d.contains("token file")), "{:?}", preview.manifest.device_bindings);

    g.workspaces[0].auth = svid_file("/home/alice/ws.jwt");
    g.folders[0].auth = AuthConfig::Multi {
        profiles: vec![
            AuthConfig::ApiKey { name: "k".into(), value: SensitiveValue::template("{{k}}"), location: KeyLocation::Header },
            svid_file("/home/alice/folder.jwt"),
        ],
    };
    g.requests[0].spec.auth = svid_file("/home/alice/request.jwt");
    // Nested sets, and the same path twice in one request, are listed once for it.
    g.requests[1].spec.auth = AuthConfig::Multi {
        profiles: vec![svid_file("/home/alice/nested.jwt"), AuthConfig::Multi { profiles: vec![svid_file("/home/alice/nested.jwt")] }],
    };
    // A linked file is listed first, then the token files.
    g.requests[1].spec.body =
        Body::Binary { attachment: AttachmentRef::LinkedFile { path: "/home/alice/up.bin".into() }, content_type: None };
    let tokens = vec![
        format!("workspace '{}' token file: /home/alice/ws.jwt", g.workspaces[0].name),
        format!("folder '{}' token file: /home/alice/folder.jwt", g.folders[0].name),
        format!("request '{}' token file: /home/alice/request.jwt", g.requests[0].name),
        format!("request '{}' token file: /home/alice/nested.jwt", g.requests[1].name),
    ];
    assert_eq!(g.token_files(), tokens);
    let mut expected = vec![format!("request '{}': /home/alice/up.bin", g.requests[1].name)];
    expected.extend(tokens.iter().cloned());
    for (mode, pass) in [(ExportMode::ShareSafely, None), (ExportMode::EncryptedTransfer, Some("correct horse battery"))] {
        let preview = bundle::preview_redacting(&g, &opts(mode, pass), &[]).unwrap();
        assert_eq!(preview.linked_files, expected, "{mode:?}");
        let structured: Vec<String> = preview.local_files.iter().map(|f| format!("{}: {}", f.owner, f.path)).collect();
        assert_eq!(structured, expected, "{mode:?}");
        let warned = &preview.manifest.device_bindings;
        assert!(warned.iter().any(|d| d.contains("token file")), "{warned:?}");
        assert!(warned.iter().any(|d| d.contains("linked local files")), "{warned:?}");
        let (bytes, written) = bundle::write_redacting(&g, &opts(mode, pass), &[]).unwrap();
        assert_eq!(written.linked_files, expected, "{mode:?}");
        let opened = bundle::open(&bytes, pass).unwrap();
        assert!(opened.manifest.device_bindings.iter().any(|d| d.contains("token file")), "{:?}", opened.manifest.device_bindings);
        let manifest = serde_json::to_string(&opened.manifest).unwrap();
        assert!(!manifest.contains("/home/alice"), "{manifest}");
        assert_eq!(opened.graph.token_files(), tokens);
        assert!(opened.warnings.iter().any(|w| w.contains("token file") && w.contains("/home/alice/ws.jwt")), "{:?}", opened.warnings);
    }

    // Paths only a saved revision names are disclosed too, once, apart from
    // what the current request names; nothing asks for them to be chosen.
    let mut g = sample();
    let mut current = g.requests[0].spec.clone();
    current.auth = svid_file("/home/alice/now.jwt");
    g.requests[0].spec = current.clone();
    let mut old = current;
    old.auth = AuthConfig::Multi { profiles: vec![svid_file("/home/alice/now.jwt"), svid_file("/home/alice/old.jwt")] };
    old.body = Body::Binary { attachment: AttachmentRef::LinkedFile { path: "/home/alice/old.bin".into() }, content_type: None };
    let revision = |request_id: Id, spec: RequestSpec| RequestRevision {
        id: Id::new(),
        request_id,
        created_at: anvil_domain::Timestamp::now(),
        spec_sha256: String::new(),
        spec,
    };
    g.revisions.push(revision(g.requests[0].meta.id, old.clone()));
    let name = g.requests[0].name.clone();
    let historical = vec![
        format!("saved revision of request '{name}': /home/alice/old.bin"),
        format!("saved revision of request '{name}' token file: /home/alice/old.jwt"),
    ];
    assert_eq!(g.revision_files(), historical);
    assert_eq!(g.token_files(), vec![format!("request '{name}' token file: /home/alice/now.jwt")]);
    assert!(g.linked_files().is_empty());
    for (mode, pass) in [(ExportMode::ShareSafely, None), (ExportMode::EncryptedTransfer, Some("correct horse battery"))] {
        let preview = bundle::preview_redacting(&g, &opts(mode, pass), &[]).unwrap();
        let mut expected = vec![format!("request '{name}' token file: /home/alice/now.jwt")];
        expected.extend(historical.iter().cloned());
        assert_eq!(preview.linked_files, expected, "{mode:?}");
        let (bytes, _) = bundle::write_redacting(&g, &opts(mode, pass), &[]).unwrap();
        assert!(
            preview.manifest.device_bindings.iter().any(|d| d.contains("Saved request revisions")),
            "{:?}",
            preview.manifest.device_bindings
        );
        let opened = bundle::open(&bytes, pass).unwrap();
        assert_eq!(opened.graph.revision_files(), historical);
        assert!(opened.graph.linked_files().is_empty(), "a revision-only path is not one to choose");
        assert!(
            opened.warnings.iter().any(|w| w.contains("request revisions") && w.contains("/home/alice/old.jwt")),
            "{:?}",
            opened.warnings
        );
    }
    // With no current token file, only the revision note is made.
    let mut quiet = g.clone();
    quiet.requests[0].spec.auth = AuthConfig::None;
    assert!(!quiet.has_token_files() && quiet.token_files().is_empty());
    let preview = bundle::preview_redacting(&quiet, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    let notes = &preview.manifest.device_bindings;
    assert!(notes.iter().any(|d| d.contains("Saved request revisions")) && !notes.iter().any(|d| d.contains("JWT-SVID")), "{notes:?}");
    // A second revision repeating a historical path lists it once.
    quiet.revisions.push(revision(quiet.requests[0].meta.id, old.clone()));
    assert_eq!(quiet.revision_files().len(), 3, "{:?}", quiet.revision_files());
    // A revision whose request is not in the graph is still disclosed.
    let orphan = revision(Id::new(), old);
    let label = format!("saved revision {}", orphan.id);
    let mut g2 = sample();
    g2.revisions.push(orphan);
    assert_eq!(
        g2.revision_files(),
        vec![
            format!("{label}: /home/alice/old.bin"),
            format!("{label} token file: /home/alice/now.jwt"),
            format!("{label} token file: /home/alice/old.jwt")
        ]
    );
    // Opening it leaves the revision out but still names what it carried.
    let (bytes, _) = bundle::write_redacting(&g2, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    let opened = bundle::open(&bytes, None).unwrap();
    assert!(opened.graph.revisions.is_empty());
    assert!(opened.warnings.iter().any(|w| w.contains(&format!("{label}: /home/alice/old.bin"))), "{:?}", opened.warnings);
}

/// A crafted graph naming many paths lists only the first few hundred.
#[test]
fn path_listings_are_capped() {
    let mut g = sample();
    let profiles = (0..anvil_portability::graph::MAX_LISTED_PATHS + 5).map(|i| svid_file(&format!("/t/{i}.jwt"))).collect();
    g.workspaces[0].auth = AuthConfig::Multi { profiles };
    let listed = g.token_files();
    assert_eq!(listed.len(), anvil_portability::graph::MAX_LISTED_PATHS + 1);
    assert_eq!(listed.last().unwrap(), "… and 5 more");
    // An export preview still lists every one.
    let preview = bundle::preview_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    assert!(preview.linked_files.iter().any(|l| l.ends_with(&format!("/t/{}.jwt", anvil_portability::graph::MAX_LISTED_PATHS + 4))));
    assert!(!preview.linked_files.iter().any(|l| l.contains("more")), "{:?}", preview.linked_files.last());
}

/// The stored data of a dataset with sensitive columns is never a plaintext
/// entry: a share-safe bundle leaves it out (the dataset names a linked file
/// to choose instead), and an encrypted transfer seals it in the vault and
/// restores it on open.
#[test]
fn sensitive_dataset_data_is_sealed_or_left_out() {
    let cell = "tok-SENSITIVE-dataset-cell";
    let data = format!("user,password\nalice,{cell}\n").into_bytes();
    let sha = hex_sha(&data);
    let mut g = sample();
    let ws = g.workspaces[0].meta.id;
    let attachment =
        AttachmentRef::Stored { sha256: sha.clone(), size: data.len() as u64, file_name: "users.csv".into(), media_type: None };
    g.datasets.push(Dataset {
        meta: Meta::new(),
        workspace_id: ws,
        name: "users".into(),
        format: DatasetFormat::Csv,
        attachment: attachment.clone(),
        sensitive_columns: vec!["password".into()],
    });
    g.attachments.insert(sha.clone(), data.clone());

    let (bytes, written) = bundle::write_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    assert!(!text_of(&bytes).contains(cell));
    assert!(written.manifest.excluded.iter().any(|e| e.starts_with("the data of dataset 'users'")), "{:?}", written.manifest.excluded);
    let opened = bundle::open(&bytes, None).unwrap();
    let d = opened.graph.datasets.iter().find(|d| d.name == "users").unwrap();
    assert_eq!(d.attachment, AttachmentRef::LinkedFile { path: "users.csv".into() });
    assert!(!opened.graph.attachments.contains_key(&sha));
    assert!(opened.graph.attachments.contains_key(&hex_sha(b"attachment bytes")), "other attachments still travel");

    let pass = Some("correct horse battery");
    let (bytes, written) = bundle::write_redacting(&g, &opts(ExportMode::EncryptedTransfer, pass), &[]).unwrap();
    assert!(!text_of(&bytes).contains(cell), "only the encrypted vault may hold the data");
    assert!(!written.manifest.excluded.iter().any(|e| e.contains("dataset")), "{:?}", written.manifest.excluded);
    let opened = bundle::open(&bytes, pass).unwrap();
    let d = opened.graph.datasets.iter().find(|d| d.name == "users").unwrap();
    assert_eq!(d.attachment, attachment);
    assert_eq!(opened.graph.attachments.get(&sha), Some(&data));
}

/// Two dropped files with the same name in one request become two distinct
/// linked files, and a rewritten revision no longer claims its spec's hash.
#[test]
fn dropped_files_with_one_name_stay_distinct() {
    let mut g = sample();
    let ws = g.workspaces[0].meta.id;
    let mut parts = vec![];
    for (i, cell) in ["tok-SENSITIVE-a", "tok-SENSITIVE-b"].iter().enumerate() {
        let data = format!("user,password\nu{i},{cell}\n").into_bytes();
        let sha = hex_sha(&data);
        let attachment =
            AttachmentRef::Stored { sha256: sha.clone(), size: data.len() as u64, file_name: "users.csv".into(), media_type: None };
        g.datasets.push(Dataset {
            meta: Meta::new(),
            workspace_id: ws,
            name: format!("users {i}"),
            format: DatasetFormat::Csv,
            attachment: attachment.clone(),
            sensitive_columns: vec!["password".into()],
        });
        g.attachments.insert(sha, data);
        parts.push(MultipartPart {
            name: format!("f{i}"),
            enabled: true,
            content: MultipartContent::File { attachment, file_name: None },
            content_type: None,
        });
    }
    g.requests[0].spec.body = Body::Multipart { parts };
    g.revisions.push(RequestRevision {
        id: Id::new(),
        request_id: g.requests[0].meta.id,
        created_at: anvil_domain::Timestamp::now(),
        spec_sha256: "1".repeat(64),
        spec: g.requests[0].spec.clone(),
    });
    let (bytes, written) = bundle::write_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    let name = g.requests[0].name.clone();
    for path in ["users.csv", "users.csv (2)"] {
        assert!(written.linked_files.contains(&format!("request '{name}': {path}")), "{:?}", written.linked_files);
    }
    let opened = bundle::open(&bytes, None).unwrap();
    let Body::Multipart { parts } = &opened.graph.requests[0].spec.body else { panic!("not multipart") };
    let paths: Vec<_> = parts
        .iter()
        .map(|p| match &p.content {
            MultipartContent::File { attachment: AttachmentRef::LinkedFile { path }, .. } => path.clone(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(paths, ["users.csv", "users.csv (2)"]);
    assert_eq!(opened.graph.revisions[0].spec_sha256, "0".repeat(64));

    // The same bytes under two names stay two files to choose.
    let mut g2 = g.clone();
    g2.revisions.clear();
    let Body::Multipart { parts } = &mut g2.requests[0].spec.body else { panic!("not multipart") };
    let first = match &parts[0].content {
        MultipartContent::File { attachment: AttachmentRef::Stored { sha256, size, .. }, .. } => (sha256.clone(), *size),
        other => panic!("{other:?}"),
    };
    for (part, name) in parts.iter_mut().zip(["baseline.csv", "candidate.csv"]) {
        let attachment = AttachmentRef::Stored { sha256: first.0.clone(), size: first.1, file_name: name.into(), media_type: None };
        part.content = MultipartContent::File { attachment, file_name: None };
    }
    let (bytes, _) = bundle::write_redacting(&g2, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    let opened = bundle::open(&bytes, None).unwrap();
    let Body::Multipart { parts } = &opened.graph.requests[0].spec.body else { panic!("not multipart") };
    let paths: Vec<_> = parts
        .iter()
        .map(|p| match &p.content {
            MultipartContent::File { attachment: AttachmentRef::LinkedFile { path }, .. } => path.clone(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(paths, ["baseline.csv", "candidate.csv"]);
}

/// A revision an encrypted transfer rewrote for good (a stored file it
/// leaves out, now a linked file) keeps the zero digest even when its URL,
/// extracted too, is restored: the next save of the original spec still
/// records a revision.
#[test]
fn a_revision_with_a_left_out_file_keeps_no_digest_when_its_url_is_restored() {
    let mut g = sample();
    let data = b"user,password\nalice,tok-SENSITIVE-elsewhere\n".to_vec();
    let sha = hex_sha(&data);
    let attachment =
        AttachmentRef::Stored { sha256: sha.clone(), size: data.len() as u64, file_name: "users.csv".into(), media_type: None };
    // The data of a dataset with sensitive columns elsewhere in the profile.
    g.withheld.insert(sha.clone());
    g.attachments.insert(sha, data);
    let part = MultipartPart {
        name: "f".into(),
        enabled: true,
        content: MultipartContent::File { attachment, file_name: None },
        content_type: None,
    };
    g.requests[0].spec.body = Body::Multipart { parts: vec![part] };
    g.requests[0].spec.url = "https://api.example.com/x?access_token=LEFTOUTURLSECRET".into();
    let digest = |spec: &RequestSpec| hex::encode(<sha2::Sha256 as sha2::Digest>::digest(serde_json::to_vec(spec).unwrap()));
    let mut rev = with_revision(&mut g);
    rev.spec_sha256 = digest(&rev.spec);
    *g.revisions.last_mut().unwrap() = rev.clone();
    // Its URL alone extracted: restored, the digest is computed again.
    let mut url_only = with_revision(&mut g);
    url_only.spec.body = Body::None;
    url_only.spec_sha256 = digest(&url_only.spec);
    *g.revisions.last_mut().unwrap() = url_only.clone();
    // So is one whose linked file was already linked: the export changed
    // nothing in it that the import does not restore.
    let mut already_linked = with_revision(&mut g);
    let part = MultipartPart {
        name: "f".into(),
        enabled: true,
        content: MultipartContent::File { attachment: AttachmentRef::LinkedFile { path: "/data/mine.csv".into() }, file_name: None },
        content_type: None,
    };
    already_linked.spec.body = Body::Multipart { parts: vec![part] };
    already_linked.spec_sha256 = digest(&already_linked.spec);
    *g.revisions.last_mut().unwrap() = already_linked.clone();

    let pass = Some("correct horse battery");
    let (bytes, _) = bundle::write_redacting(&g, &opts(ExportMode::EncryptedTransfer, pass), &[]).unwrap();
    assert!(!text_of(&bytes).contains("LEFTOUTURLSECRET"));
    let opened = bundle::open(&bytes, pass).unwrap();
    let got = opened.graph.revisions.iter().find(|r| r.id == rev.id).unwrap();
    assert_eq!(got.spec.url, rev.spec.url, "the URL is restored");
    let Body::Multipart { parts } = &got.spec.body else { panic!("not multipart") };
    assert!(matches!(&parts[0].content, MultipartContent::File { attachment: AttachmentRef::LinkedFile { .. }, .. }), "{parts:?}");
    assert_eq!(got.spec_sha256, "0".repeat(64));
    assert_eq!(opened_rev_digest(&opened, url_only.id), url_only.spec_sha256);
    let linked = opened.graph.revisions.iter().find(|r| r.id == already_linked.id).unwrap();
    assert_eq!(linked.spec, already_linked.spec, "restored as it was");
    assert_eq!(linked.spec_sha256, already_linked.spec_sha256);

    // A second transfer of what the first opened keeps the zero digest the
    // first kept: its file is now linked, but a save must still record a
    // revision.
    let (again, _) = bundle::write_redacting(&opened.graph, &opts(ExportMode::EncryptedTransfer, pass), &[]).unwrap();
    assert!(!text_of(&again).contains("LEFTOUTURLSECRET"));
    let reopened = bundle::open(&again, pass).unwrap();
    let got = reopened.graph.revisions.iter().find(|r| r.id == rev.id).unwrap();
    assert_eq!(got.spec.url, rev.spec.url, "the URL is restored again");
    assert_eq!(got.spec_sha256, "0".repeat(64));
    assert_eq!(opened_rev_digest(&reopened, url_only.id), url_only.spec_sha256);
    assert_eq!(opened_rev_digest(&reopened, already_linked.id), already_linked.spec_sha256);
}

#[test]
fn data_006_conflict_policies_and_duplicate_remap() {
    let g = sample();
    let existing = Existing { objects: g.requests.iter().map(|r| r.meta.id).collect(), ..Default::default() };
    let merge = plan::plan(&g, &existing, ConflictPolicy::Merge);
    assert_eq!(merge.skipped_existing, 2);
    let replace = plan::plan(&g, &existing, ConflictPolicy::Replace);
    assert_eq!(replace.to_replace, 2);
    let mut dup = g.clone();
    plan::remap_all(&mut dup).unwrap();
    let new_ids: HashSet<Id> = dup.requests.iter().map(|r| r.meta.id).collect();
    assert!(new_ids.is_disjoint(&existing.objects));
    // References follow the remap.
    let folder_ids: HashSet<Id> = dup.folders.iter().map(|f| f.meta.id).collect();
    assert!(dup.requests.iter().all(|r| r.folder_id.map(|f| folder_ids.contains(&f)).unwrap_or(true)));
    assert!(dup.folders.iter().all(|f| f.workspace_id == dup.workspaces[0].meta.id));
    // A duplicate has as many objects as its source.
    assert_eq!(dup.object_count(), g.object_count());
}

/// Re-pack a bundle after `edit` has changed its entries, recomputing the
/// checksums (they detect corruption, not deliberate edits).
fn repack(bytes: &[u8], edit: impl Fn(&str, &mut Vec<u8>)) -> Vec<u8> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    let mut entries = Vec::new();
    for i in 0..z.len() {
        let mut f = z.by_index(i).unwrap();
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut b).unwrap();
        entries.push((f.name().unwrap().into_owned(), b));
    }
    let mut checks: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for (n, b) in &mut entries {
        edit(n.as_str(), b);
        if n != "checksums.json" {
            checks.insert(n.clone(), hex_sha(b));
        }
    }
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (n, b) in &entries {
        w.start_file(n.clone(), zip::write::SimpleFileOptions::default()).unwrap();
        if n == "checksums.json" {
            w.write_all(&serde_json::to_vec(&checks).unwrap()).unwrap();
        } else {
            w.write_all(b).unwrap();
        }
    }
    w.finish().unwrap().into_inner()
}

/// Re-pack a bundle with one more entry, recomputing the checksums.
fn with_entry(bytes: &[u8], name: &str, data: &[u8]) -> Vec<u8> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for i in 0..z.len() {
        let mut f = z.by_index(i).unwrap();
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut b).unwrap();
        w.start_file(f.name().unwrap().into_owned(), zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(&b).unwrap();
    }
    w.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
    w.write_all(data).unwrap();
    repack(&w.finish().unwrap().into_inner(), |_, _| {})
}

/// Re-pack a bundle after editing one JSON entry.
fn edit_json(bytes: &[u8], entry: &str, edit: impl Fn(&mut serde_json::Value)) -> Vec<u8> {
    repack(bytes, |n, b| {
        if n == entry {
            let mut v: serde_json::Value = serde_json::from_slice(b).unwrap();
            edit(&mut v);
            *b = serde_json::to_vec(&v).unwrap();
        }
    })
}

#[test]
fn future_format_is_refused() {
    let (bytes, _) = bundle::write_redacting(&sample(), &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    let fut = edit_json(&bytes, "manifest.json", |m| m["format_version"] = 99.into());
    assert!(matches!(bundle::open(&fut, None), Err(BundleError::FutureFormat { found: 99, .. })));
}

#[test]
fn bundles_written_at_a_newer_schema_are_refused() {
    let supported = anvil_domain::SCHEMA_VERSION;
    let future = supported + 100;
    let (bytes, preview) = bundle::write_redacting(&sample(), &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    assert_eq!(preview.manifest.schema_version, supported);
    bundle::open(&bytes, None).expect("the current schema opens");

    let fut = edit_json(&bytes, "manifest.json", |m| m["schema_version"] = future.into());
    let e = bundle::open(&fut, None).unwrap_err();
    assert!(matches!(e, BundleError::FutureSchema { found, supported: s } if found == future && s == supported), "{e}");
    assert!(e.to_string().contains("newer Anvil"), "{e}");

    // Older than any schema this build can read or migrate.
    let old = edit_json(&bytes, "manifest.json", |m| m["schema_version"] = 0.into());
    let e = bundle::open(&old, None).unwrap_err();
    assert!(matches!(e, BundleError::UnsupportedSchema { found: 0, .. }), "{e}");

    // One object written at a newer schema is enough to refuse the bundle.
    let obj = edit_json(&bytes, "workspace/objects.json", |o| o["workspaces"][0]["schema_version"] = future.into());
    let e = bundle::open(&obj, None).unwrap_err();
    assert!(matches!(e, BundleError::FutureSchema { found, .. } if found == future), "{e}");

    // Encrypted bundles are refused before a passphrase is asked for.
    let (enc, _) = bundle::write_redacting(&sample(), &opts(ExportMode::EncryptedTransfer, Some("correct horse battery")), &[]).unwrap();
    let fut = edit_json(&enc, "manifest.json", |m| m["schema_version"] = future.into());
    assert!(matches!(bundle::open(&fut, None), Err(BundleError::FutureSchema { .. })));
    assert!(matches!(bundle::open(&fut, Some("correct horse battery")), Err(BundleError::FutureSchema { .. })));
}

#[test]
fn out_of_range_kdf_costs_are_refused_before_deriving() {
    use bundle::{MAX_KDF_ITERATIONS, MAX_KDF_MEMORY_KIB, MAX_KDF_PARALLELISM};
    let pass = "correct horse battery";
    let (bytes, preview) = bundle::write_redacting(&sample(), &opts(ExportMode::EncryptedTransfer, Some(pass)), &[]).unwrap();
    assert!(preview.secrets_included > 0);
    let with_costs = |m: u32, t: u32, p: u32| {
        edit_json(&bytes, "manifest.json", move |v| {
            v["vault"]["kdf"]["m_cost"] = m.into();
            v["vault"]["kdf"]["t_cost"] = t.into();
            v["vault"]["kdf"]["p_cost"] = p.into();
        })
    };
    let refused = [
        (u32::MAX, 1, 1),
        (MAX_KDF_MEMORY_KIB + 1, 1, 1),
        (1024, MAX_KDF_ITERATIONS + 1, 1),
        (1024, u32::MAX, 1),
        (1024, 1, MAX_KDF_PARALLELISM + 1),
        (1024, 1, u32::MAX),
        // Within each bound, but over the memory x passes budget.
        (MAX_KDF_MEMORY_KIB, 5, 1),
        (0, 1, 1),
        (1024, 0, 1),
        (1024, 1, 0),
        // Argon2 needs 8 KiB per lane.
        (31, 1, 4),
    ];
    for (m, t, p) in refused {
        let b = with_costs(m, t, p);
        // Refused without deriving: the result is not a wrong-passphrase
        // failure, and no passphrase is needed to get it.
        let e = bundle::open(&b, Some(pass)).unwrap_err();
        assert!(matches!(e, BundleError::UnsupportedKdf(_)), "m={m} t={t} p={p}: {e}");
        assert!(matches!(bundle::open(&b, None), Err(BundleError::UnsupportedKdf(_))), "m={m} t={t} p={p}");
    }
    // A salt outside 8..=64 bytes is refused the same way.
    use base64::Engine;
    for len in [4, 65, 256] {
        let salt = base64::engine::general_purpose::STANDARD.encode(vec![7u8; len]);
        let b = edit_json(&bytes, "manifest.json", move |v| v["vault"]["salt_b64"] = salt.clone().into());
        assert!(matches!(bundle::open(&b, Some(pass)), Err(BundleError::UnsupportedKdf(_))), "salt of {len} bytes");
    }
    // The bounds themselves, the export defaults and the test costs are allowed.
    for ok in [
        KdfParams::interactive(),
        KdfParams::testing(),
        KdfParams { m_cost: MAX_KDF_MEMORY_KIB, t_cost: 4, p_cost: 1, ..KdfParams::interactive() },
        KdfParams { m_cost: 1024, t_cost: MAX_KDF_ITERATIONS, p_cost: MAX_KDF_PARALLELISM, ..KdfParams::interactive() },
        KdfParams { m_cost: 32, t_cost: 1, p_cost: 4, ..KdfParams::interactive() },
    ] {
        bundle::check_kdf(&ok).unwrap_or_else(|e| panic!("{ok:?}: {e}"));
    }
    // In-range costs other than the ones written still reach the vault (and
    // fail its authentication, since the key differs).
    let b = with_costs(2048, 1, 1);
    assert!(matches!(bundle::open(&b, Some(pass)), Err(BundleError::WrongPassphrase)));
    // Exports refuse costs they could not open again.
    let too_costly = KdfParams { m_cost: MAX_KDF_MEMORY_KIB + 1, ..KdfParams::interactive() };
    let e = bundle::write_redacting(&sample(), &ExportOptions { kdf: too_costly, ..opts(ExportMode::EncryptedTransfer, Some(pass)) }, &[])
        .unwrap_err();
    assert!(matches!(e, BundleError::UnsupportedKdf(_)), "{e}");
}

fn with_revision(g: &mut PortableGraph) -> RequestRevision {
    let r = &mut g.requests[0];
    let rev = RequestRevision {
        id: Id::new(),
        request_id: r.meta.id,
        created_at: anvil_domain::Timestamp::now(),
        spec_sha256: "0".repeat(64),
        spec: r.spec.clone(),
    };
    r.revision_id = Some(rev.id);
    g.revisions.push(rev.clone());
    rev
}

#[test]
fn duplicate_remap_gives_revisions_and_secrets_fresh_identities() {
    let mut g = sample();
    let rev = with_revision(&mut g);
    let ws_id = g.workspaces[0].meta.id;
    let req_id = g.requests[0].meta.id;
    let secret_id = g.secrets.keys().next().unwrap().clone();
    // Text that only looks like an id is user data, not a reference.
    g.requests[0].description = req_id.to_string();
    g.requests[0].spec.headers.push(KeyValue::new("X-Workspace", ws_id.to_string()));

    let mut dup = g.clone();
    let map = plan::remap_all(&mut dup).unwrap();
    let new_ws = dup.workspaces[0].meta.id;
    assert_ne!(new_ws, ws_id);
    let copy = dup.requests.iter().find(|r| r.name == "Create order").unwrap();
    assert_ne!(copy.meta.id, req_id);

    // The revision is a new object that belongs to the copied request.
    assert_eq!(dup.revisions.len(), 1);
    let copy_rev = &dup.revisions[0];
    assert_ne!(copy_rev.id, rev.id, "a copied revision never reuses the source's id");
    assert_eq!(copy_rev.request_id, copy.meta.id);
    assert_eq!(copy.revision_id, Some(copy_rev.id));
    assert_eq!(map.get(&rev.id), Some(&copy_rev.id));

    // The secret gets a new id, the copied workspace owns it, and references follow.
    assert_eq!(dup.secrets.len(), 1);
    let (new_secret, value) = dup.secrets.iter().next().unwrap();
    assert_ne!(*new_secret, secret_id);
    assert_eq!(value.workspace_id, Some(new_ws.to_string()));
    assert_eq!(value.value, "VAULT-SECRET-999");
    let list = dup.requests.iter().find(|r| r.name == "List").unwrap();
    let AuthConfig::ApiKey { value: SensitiveValue::Secret { secret }, .. } = &list.spec.auth else { panic!("{:?}", list.spec.auth) };
    assert_eq!(secret.id.to_string(), *new_secret);

    // User text is left alone.
    assert_eq!(copy.description, req_id.to_string());
    assert!(copy.spec.headers.iter().any(|h| h.name == "X-Workspace" && h.value == ws_id.to_string()));

    // The remapped graph passes the same validation an opened bundle does.
    anvil_portability::validate::validate_and_normalize(&mut dup).unwrap();
}

#[test]
fn encrypted_bundle_keeps_revisions_and_secret_owners_through_a_round_trip() {
    let mut g = sample();
    let rev = with_revision(&mut g);
    let (bytes, _) = bundle::write_redacting(&g, &opts(ExportMode::EncryptedTransfer, Some("correct horse battery")), &[]).unwrap();
    let opened = bundle::open(&bytes, Some("correct horse battery")).unwrap();
    assert_eq!(opened.graph.revisions.len(), 1);
    assert_eq!(opened.graph.revisions[0].id, rev.id);
    let ws = g.workspaces[0].meta.id.to_string();
    assert!(opened.graph.secrets.values().all(|s| s.workspace_id.as_deref() == Some(ws.as_str())));
}

#[test]
fn validation_refuses_foreign_secret_owners_and_reused_ids() {
    use anvil_portability::validate::validate_and_normalize;
    let invalid = |g: &mut PortableGraph, needle: &str| match validate_and_normalize(g) {
        Err(BundleError::Invalid(m)) => assert!(m.contains(needle), "{m}"),
        other => panic!("expected an invalid bundle ({needle}), got {other:?}"),
    };
    // A secret owned by a workspace that is not in the bundle.
    let mut g = sample();
    g.secrets.values_mut().for_each(|s| s.workspace_id = Some(Id::new().to_string()));
    invalid(&mut g, "belongs to a workspace that is not in the bundle");
    let mut g = sample();
    g.secrets.values_mut().for_each(|s| s.workspace_id = None);
    invalid(&mut g, "belongs to a workspace that is not in the bundle");
    // A secret whose id is not an id.
    let mut g = sample();
    let v = g.secrets.values().next().unwrap().clone();
    g.secrets.insert("not-an-id".into(), v);
    invalid(&mut g, "invalid id");
    // Two objects with one id.
    let mut g = sample();
    g.environments[0].meta.id = g.requests[0].meta.id;
    invalid(&mut g, "reuses the id");
    // A revision repeated with different contents.
    let mut g = sample();
    let rev = with_revision(&mut g);
    g.revisions.push(RequestRevision { spec_sha256: "1".repeat(64), ..rev.clone() });
    invalid(&mut g, "appears twice");
    // A revision that reuses another object's id.
    let mut g = sample();
    with_revision(&mut g);
    g.revisions[0].id = g.folders[0].meta.id;
    invalid(&mut g, "reuses the id");
}

#[test]
fn validation_collapses_repeated_revisions_and_drops_orphans() {
    let mut g = sample();
    let rev = with_revision(&mut g);
    g.revisions.push(rev.clone());
    g.revisions.push(RequestRevision { id: Id::new(), request_id: Id::new(), ..rev.clone() });
    let warnings = anvil_portability::validate::validate_and_normalize(&mut g).unwrap();
    assert_eq!(g.revisions, vec![rev]);
    assert!(warnings.iter().any(|w| w.contains("1 request revision(s)")), "{warnings:?}");
}

#[test]
fn plan_lists_secret_conflicts_and_secrets_owned_outside_the_bundle() {
    let g = sample();
    let ws = g.workspaces[0].meta.id;
    let secret: Id = g.secrets.keys().next().unwrap().parse().unwrap();
    let listed = format!("secret 'orders key' ({secret})");
    let stored = |owner: Option<Id>| Existing { secrets: [(secret, owner)].into_iter().collect(), ..Default::default() };

    // Nothing stored: nothing conflicts, and the secret counts as created.
    let fresh = plan::plan(&g, &Existing::default(), ConflictPolicy::Replace);
    assert!(fresh.conflicts.is_empty() && fresh.foreign_secrets.is_empty(), "{fresh:?}");
    assert_eq!(fresh.to_create, g.object_count() + 1);

    // Stored under a workspace of the bundle: a conflict Replace may overwrite.
    let own = plan::plan(&g, &stored(Some(ws)), ConflictPolicy::Replace);
    assert_eq!(own.conflicts, vec![listed.clone()]);
    assert_eq!(own.to_replace, 1);
    assert!(own.foreign_secrets.is_empty(), "{own:?}");

    // Stored under another workspace, or under none: listed as foreign for
    // Merge and Replace. A Duplicate copy gives the secret a fresh id, so it
    // lands on nothing stored.
    for owner in [Some(Id::new()), None] {
        for policy in [ConflictPolicy::Merge, ConflictPolicy::Replace] {
            let p = plan::plan(&g, &stored(owner), policy);
            assert_eq!(p.conflicts, vec![listed.clone()], "{policy:?}");
            assert_eq!(p.foreign_secrets, vec![listed.clone()], "{policy:?}");
        }
        let dup = plan::plan(&g, &stored(owner), ConflictPolicy::Duplicate);
        assert!(dup.foreign_secrets.is_empty(), "{dup:?}");
    }
    let merge = plan::plan(&g, &stored(Some(Id::new())), ConflictPolicy::Merge);
    assert_eq!(merge.skipped_existing, 1);
}

#[test]
fn plan_counts_request_revisions_as_created_replaced_or_skipped() {
    let mut g = sample();
    let rev = with_revision(&mut g);
    let listed = format!("revision 'Create order' ({})", rev.id);

    // Nothing stored: every object, the revision included, plus the secret is created.
    for policy in [ConflictPolicy::Merge, ConflictPolicy::Replace, ConflictPolicy::Duplicate] {
        let fresh = plan::plan(&g, &Existing::default(), policy);
        assert_eq!(fresh.to_create, g.object_count() + 1, "{policy:?}");
        assert!(fresh.conflicts.is_empty(), "{policy:?} {fresh:?}");
    }

    // The revision is stored: a conflict Merge skips and Replace overwrites;
    // a Duplicate copy gives it a fresh id, so it is created.
    let stored = Existing { objects: [rev.id].into_iter().collect(), ..Default::default() };
    let merge = plan::plan(&g, &stored, ConflictPolicy::Merge);
    assert_eq!(merge.conflicts, vec![listed.clone()]);
    assert_eq!((merge.to_create, merge.to_replace, merge.skipped_existing), (g.object_count(), 0, 1));
    let replace = plan::plan(&g, &stored, ConflictPolicy::Replace);
    assert_eq!(replace.conflicts, vec![listed.clone()]);
    assert_eq!((replace.to_create, replace.to_replace, replace.skipped_existing), (g.object_count(), 1, 0));
    let dup = plan::plan(&g, &stored, ConflictPolicy::Duplicate);
    assert_eq!((dup.to_create, dup.to_replace, dup.skipped_existing), (g.object_count() + 1, 0, 0));

    // A revision stored under another workspace stays a foreign object.
    let ws = g.workspaces[0].meta.id;
    let foreign = Existing {
        objects: [rev.id].into_iter().collect(),
        owners: [(("revision".to_string(), rev.id), Some(Id::new()))].into_iter().collect(),
        ..Default::default()
    };
    assert_eq!(plan::plan(&g, &foreign, ConflictPolicy::Replace).foreign_objects, vec![listed.clone()]);
    let own = Existing { owners: [(("revision".to_string(), rev.id), Some(ws))].into_iter().collect(), ..foreign };
    assert!(plan::plan(&g, &own, ConflictPolicy::Replace).foreign_objects.is_empty());
}

#[test]
fn plan_lists_stored_workspaces_the_bundle_claims_and_objects_stored_in_another_workspace() {
    let g = sample();
    let ws = g.workspaces[0].meta.id;
    let folder = &g.folders[0];

    // A workspace stored here under a bundle workspace's id is listed with its
    // local name for Merge and Replace; a Duplicate copy claims none.
    let claimed = Existing { workspaces: [(ws, "Local payments".to_string())].into_iter().collect(), ..Default::default() };
    for policy in [ConflictPolicy::Merge, ConflictPolicy::Replace] {
        let p = plan::plan(&g, &claimed, policy);
        assert_eq!(p.existing_workspaces, vec![ExistingWorkspace { id: ws, name: "Local payments".into() }], "{policy:?}");
    }
    assert!(plan::plan(&g, &claimed, ConflictPolicy::Duplicate).existing_workspaces.is_empty());
    assert!(plan::plan(&g, &Existing::default(), ConflictPolicy::Merge).existing_workspaces.is_empty());

    // A folder stored in its own workspace is an ordinary conflict.
    let stored = |kind: &str, owner: Option<Id>| Existing {
        owners: [((kind.to_string(), folder.meta.id), owner)].into_iter().collect(),
        ..Default::default()
    };
    assert!(plan::plan(&g, &stored("folder", Some(ws)), ConflictPolicy::Replace).foreign_objects.is_empty());
    // Stored in another workspace, or in none: listed for Merge and Replace.
    // A Duplicate copy gets a fresh id, so it lands on nothing stored.
    let listed = format!("folder 'Orders' ({})", folder.meta.id);
    for owner in [Some(Id::new()), None] {
        for policy in [ConflictPolicy::Merge, ConflictPolicy::Replace] {
            assert_eq!(plan::plan(&g, &stored("folder", owner), policy).foreign_objects, vec![listed.clone()], "{policy:?}");
        }
        assert!(plan::plan(&g, &stored("folder", owner), ConflictPolicy::Duplicate).foreign_objects.is_empty());
    }
    // The same id under another kind is a different stored object.
    assert!(plan::plan(&g, &stored("request", Some(Id::new())), ConflictPolicy::Replace).foreign_objects.is_empty());
}

fn proxy(workspace_id: Id) -> anvil_domain::tls::ProxyProfile {
    anvil_domain::tls::ProxyProfile {
        id: Id::new(),
        workspace_id,
        name: "corp".into(),
        kind: Default::default(),
        address: "proxy.example.com:3128".into(),
        username: None,
        password: None,
        no_proxy: String::new(),
        tls_profile_id: None,
        hbone: None,
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    }
}

fn integration(workspace_id: Id) -> anvil_domain::integration::IntegrationProfile {
    anvil_domain::integration::IntegrationProfile {
        id: Id::new(),
        workspace_id,
        name: "lab gateway".into(),
        kind: anvil_domain::integration::IntegrationKind::FerrumGateway {
            hosts: vec![],
            compatibility_id: "ferrum-edge-1.0.1".into(),
            require_verified_tls: true,
            detail: None,
            console_url: None,
        },
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    }
}

fn dataset(workspace_id: Id) -> Dataset {
    Dataset {
        meta: Meta::new(),
        workspace_id,
        name: "rows".into(),
        format: DatasetFormat::Csv,
        attachment: stored(&hex_sha(b"attachment bytes")),
        sensitive_columns: vec![],
    }
}

fn scenario(workspace_id: Id, requests: &[Id]) -> Scenario {
    Scenario {
        meta: Meta::new(),
        workspace_id,
        name: "smoke".into(),
        description: String::new(),
        steps: requests.iter().map(|r| ScenarioStep { request_id: *r, enabled: true, delay_ms: 0 }).collect(),
        dataset_id: None,
        iterations: 1,
        stop_on_failure: false,
        trusted: false,
    }
}

fn load_plan(workspace_id: Id, chain: &[Id]) -> anvil_domain::load::LoadPlan {
    serde_json::from_value(serde_json::json!({
        "id": Id::new(),
        "workspace_id": workspace_id,
        "name": "soak",
        "workload": { "model": "iterations", "iterations": 1, "concurrency": 1 },
        "chain": chain,
        "created_at": anvil_domain::Timestamp::now(),
        "updated_at": anvil_domain::Timestamp::now(),
    }))
    .unwrap()
}

#[test]
fn validation_refuses_objects_and_references_outside_their_workspace() {
    use anvil_portability::validate::validate_and_normalize;
    let invalid = |mut g: PortableGraph, needle: &str| match validate_and_normalize(&mut g) {
        Err(BundleError::Invalid(m)) => assert!(m.contains(needle), "{needle}: {m}"),
        other => panic!("expected an invalid bundle ({needle}), got {other:?}"),
    };
    let foreign = Id::new();
    let base = sample();
    let ws = base.workspaces[0].meta.id;
    let request = base.requests[0].meta.id;
    // A second workspace in the same bundle: references may not cross into it.
    let mut two = base.clone();
    let mut other = two.workspaces[0].clone();
    other.meta = Meta::new();
    other.name = "Other".into();
    let other_ws = other.meta.id;
    two.workspaces.push(other);
    let mut other_req = two.requests[0].clone();
    other_req.meta = Meta::new();
    other_req.workspace_id = other_ws;
    other_req.folder_id = None;
    let other_req_id = other_req.meta.id;
    two.requests.push(other_req);
    let mut other_env = two.environments[0].clone();
    other_env.meta = Meta::new();
    other_env.workspace_id = other_ws;
    let other_env_id = other_env.meta.id;
    two.environments.push(other_env);
    let other_data = dataset(other_ws);
    let other_data_id = other_data.meta.id;
    two.datasets.push(other_data);
    let mut ok = two.clone();
    ok.scenarios.push(scenario(other_ws, &[other_req_id]));
    ok.load_plans.push(load_plan(ws, &[request]));
    validate_and_normalize(&mut ok).expect("references within their own workspace are valid");

    // Workspace-scoped objects of a workspace that is not in the bundle.
    let with = |edit: &dyn Fn(&mut PortableGraph)| {
        let mut g = base.clone();
        edit(&mut g);
        g
    };
    let outside = "belongs to a workspace that is not in the bundle";
    invalid(with(&|g| g.tls_profiles[0].workspace_id = foreign), outside);
    invalid(with(&|g| g.proxy_profiles.push(proxy(foreign))), outside);
    invalid(with(&|g| g.integrations.push(integration(foreign))), outside);
    invalid(with(&|g| g.datasets.push(dataset(foreign))), outside);
    invalid(with(&|g| g.scenarios.push(scenario(foreign, &[]))), outside);
    invalid(with(&|g| g.load_plans.push(load_plan(foreign, &[]))), outside);

    // Folder and request references into another workspace of the bundle.
    let mut g = two.clone();
    g.folders[1].workspace_id = other_ws;
    invalid(g, "has a parent that is not in the bundle or its workspace");
    let mut g = two.clone();
    g.requests[0].workspace_id = other_ws;
    invalid(g, "is in a folder that is not in the bundle or its workspace");

    // Scenario and load plan references outside the bundle or into another workspace.
    for step in [Id::new(), other_req_id] {
        let mut g = two.clone();
        g.scenarios.push(scenario(ws, &[request, step]));
        invalid(g, "scenario 'smoke' runs a request that is not in the bundle or its workspace");
        let mut g = two.clone();
        g.load_plans.push(load_plan(ws, &[step]));
        invalid(g, "load plan 'soak' runs a request that is not in the bundle or its workspace");
        let mut g = two.clone();
        let mut p = load_plan(ws, &[]);
        p.mix.push(anvil_domain::load::WeightedStep { request_id: step, weight: 1 });
        g.load_plans.push(p);
        invalid(g, "load plan 'soak' runs a request that is not in the bundle or its workspace");
    }
    for data in [Id::new(), other_data_id] {
        let mut g = two.clone();
        g.scenarios.push(Scenario { dataset_id: Some(data), ..scenario(ws, &[request]) });
        invalid(g, "scenario 'smoke' uses a dataset that is not in the bundle or its workspace");
        let mut g = two.clone();
        g.load_plans.push(anvil_domain::load::LoadPlan { dataset_id: Some(data), ..load_plan(ws, &[request]) });
        invalid(g, "load plan 'soak' uses a dataset that is not in the bundle or its workspace");
    }
    for env in [Id::new(), other_env_id] {
        let mut g = two.clone();
        g.load_plans.push(anvil_domain::load::LoadPlan { environment_id: Some(env), ..load_plan(ws, &[request]) });
        invalid(g, "load plan 'soak' uses an environment that is not in the bundle or its workspace");
    }
}

#[test]
fn a_request_keeps_only_a_revision_of_its_own_from_the_bundle() {
    let mut g = sample();
    let rev = with_revision(&mut g);
    let owner = rev.request_id;
    // One request names a revision of a different request, another one a
    // revision the bundle does not carry.
    g.requests[1].revision_id = Some(rev.id);
    let borrowed = g.requests[1].meta.id;
    let mut third = g.requests[0].clone();
    third.meta = Meta::new();
    third.name = "Third".into();
    third.revision_id = Some(Id::new());
    let third_id = third.meta.id;
    g.requests.push(third);

    anvil_portability::validate::validate_and_normalize(&mut g).unwrap();
    let revision_of = |id: Id| g.requests.iter().find(|r| r.meta.id == id).unwrap().revision_id;
    assert_eq!(revision_of(owner), Some(rev.id), "a request keeps its own revision");
    assert_eq!(revision_of(borrowed), None, "another request's revision is dropped");
    assert_eq!(revision_of(third_id), None, "a revision the bundle does not carry is dropped");

    // A Duplicate copy therefore never points at a revision outside itself.
    let mut dup = g.clone();
    plan::remap_all(&mut dup).unwrap();
    let copied: HashSet<Id> = dup.revisions.iter().map(|r| r.id).collect();
    assert!(dup.requests.iter().filter_map(|r| r.revision_id).all(|r| copied.contains(&r)));
}

fn stored(sha256: &str) -> AttachmentRef {
    AttachmentRef::Stored { sha256: sha256.into(), size: 16, file_name: "upload.bin".into(), media_type: None }
}

fn file_part(attachment: AttachmentRef, enabled: bool) -> MultipartPart {
    MultipartPart { name: "file".into(), enabled, content: MultipartContent::File { attachment, file_name: None }, content_type: None }
}

fn grpc(schema: GrpcSchemaSource) -> RequestSpec {
    let mut spec = RequestSpec::http("POST", "http://127.0.0.1:9");
    spec.protocol = Protocol::Grpc;
    spec.grpc = Some(GrpcSpec {
        service: "lab.Echo".into(),
        method: "Say".into(),
        mode: GrpcMode::Unary,
        schema,
        messages: vec!["{}".into()],
        metadata: vec![],
        deadline_ms: None,
        plaintext: true,
        wire: GrpcWire::Grpc,
    });
    spec
}

/// Every place a request names a stored attachment, next to one the bundle
/// carries (`carried`), with `sha256` as the other.
fn stored_specs(carried: &str, sha256: &str) -> Vec<(&'static str, RequestSpec)> {
    let with_body = |body: Body| RequestSpec { body, ..RequestSpec::http("POST", "http://127.0.0.1:9/upload") };
    vec![
        ("binary body", with_body(Body::Binary { attachment: stored(sha256), content_type: None })),
        ("multipart part", with_body(Body::Multipart { parts: vec![file_part(stored(carried), true), file_part(stored(sha256), true)] })),
        ("disabled multipart part", with_body(Body::Multipart { parts: vec![file_part(stored(sha256), false)] })),
        ("gRPC proto file", grpc(GrpcSchemaSource::ProtoFiles { files: vec![stored(carried), stored(sha256)] })),
        ("gRPC descriptor set", grpc(GrpcSchemaSource::DescriptorSet { attachment: stored(sha256) })),
    ]
}

#[test]
fn a_stored_attachment_without_its_bytes_is_listed_with_the_item_that_names_it() {
    let carried = hex_sha(b"attachment bytes");
    let elsewhere = hex_sha(b"bytes the bundle does not carry");
    let reopen = |g: &PortableGraph| bundle::open(&bundle::write_redacting(g, &opts(ExportMode::ShareSafely, None), &[]).unwrap().0, None);
    let uncarried = |g: &PortableGraph| validate::uncarried_attachments(&reopen(g).unwrap().graph).unwrap();
    // A request or dataset naming stored bytes the bundle does not carry
    // opens; the importer checks each listed hash against its own device.
    for (label, spec) in stored_specs(&carried, &elsewhere) {
        let mut g = sample();
        g.requests[0].spec = spec;
        let expected = vec![UncarriedAttachment { item: "request 'Create order'".into(), sha256: elsewhere.clone() }];
        assert_eq!(uncarried(&g), expected, "{label}");
        // The export lists it among its excluded items.
        let excluded = bundle::preview_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap().manifest.excluded;
        assert!(excluded.iter().any(|x| x.contains("a stored file of request 'Create order'")), "{label}: {excluded:?}");
    }
    let mut g = sample();
    let ws = g.workspaces[0].meta.id;
    g.datasets.push(Dataset { attachment: stored(&elsewhere), ..dataset(ws) });
    let expected = vec![UncarriedAttachment { item: "dataset 'rows'".into(), sha256: elsewhere.clone() }];
    assert_eq!(uncarried(&g), expected);

    // With their bytes in the bundle, nothing is listed.
    let mut g = sample();
    let base = g.requests[0].clone();
    for (label, spec) in stored_specs(&carried, &carried) {
        g.requests.push(RequestDefinition { meta: Meta::new(), name: label.into(), spec, ..base.clone() });
    }
    g.datasets.push(dataset(g.workspaces[0].meta.id));
    assert!(uncarried(&g).is_empty());
    let excluded = bundle::preview_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap().manifest.excluded;
    assert!(excluded.iter().all(|x| !x.contains("stored file")), "{excluded:?}");
    let opened = reopen(&g).expect("every stored attachment travels with its bytes");
    assert_eq!(opened.graph.requests.len(), 2 + stored_specs(&carried, &carried).len());
    assert_eq!(opened.graph.attachments.get(&carried).map(Vec::as_slice), Some(&b"attachment bytes"[..]));
    // A linked local file names no stored bytes.
    let mut g = sample();
    g.requests[0].spec.body = Body::Binary { attachment: AttachmentRef::LinkedFile { path: "/tmp/a.bin".into() }, content_type: None };
    reopen(&g).expect("a linked local file is not a stored attachment");
}

#[test]
fn full_backups_are_never_written_or_opened_as_bundles() {
    let pass = "correct horse battery";
    let e = bundle::write_redacting(&sample(), &opts(ExportMode::FullBackup, Some(pass)), &[]).unwrap_err();
    assert!(matches!(e, BundleError::FullBackupNotABundle), "{e}");
    let backup_kind = ExportOptions { kind: BundleKind::Backup, ..opts(ExportMode::EncryptedTransfer, Some(pass)) };
    assert!(matches!(bundle::write_redacting(&sample(), &backup_kind, &[]), Err(BundleError::FullBackupNotABundle)));
    assert!(matches!(bundle::preview_redacting(&sample(), &backup_kind, &[]), Err(BundleError::FullBackupNotABundle)));
    // So with history included: refused before any history is read.
    for full in [
        ExportOptions { include_history: true, ..backup_kind },
        ExportOptions { include_history: true, ..opts(ExportMode::FullBackup, Some(pass)) },
    ] {
        assert!(matches!(bundle::write_redacting(&sample(), &full, &[]), Err(BundleError::FullBackupNotABundle)));
        assert!(matches!(bundle::preview_redacting(&sample(), &full, &[]), Err(BundleError::FullBackupNotABundle)));
    }

    // Manifest metadata that describes a full backup is refused with or
    // without its passphrase, before objects or the vault are read. The
    // objects-only marker below is discovered only after the passphrase check
    // and objects read, and unexpected entries fail preflight.
    let (bytes, _) = bundle::write_redacting(&sample(), &opts(ExportMode::EncryptedTransfer, Some(pass)), &[]).unwrap();
    let backup_manifests = [
        edit_json(&bytes, "manifest.json", |m| m["mode"] = "full_backup".into()),
        edit_json(&bytes, "manifest.json", |m| m["kind"] = "backup".into()),
        edit_json(&bytes, "manifest.json", |m| {
            m["kind"] = "backup".into();
            m["mode"] = "full_backup".into();
        }),
    ];
    for b in &backup_manifests {
        for p in [None, Some(pass)] {
            let e = bundle::open(b, p).unwrap_err();
            assert!(matches!(e, BundleError::FullBackupNotABundle), "{e}");
        }
    }
    let unexpected = with_entry(&bytes, "settings/portable.json", b"{}");
    for p in [None, Some(pass)] {
        let e = bundle::open(&unexpected, p).unwrap_err();
        assert!(matches!(e, BundleError::Unsafe(ref name, _) if name == "settings/portable.json"), "{e}");
    }
    let objects_only = edit_json(&bytes, "workspace/objects.json", |o| o["app_settings"] = serde_json::Value::Object(Default::default()));
    assert!(matches!(bundle::open(&objects_only, None), Err(BundleError::PassphraseRequired)));
    let e = bundle::open(&objects_only, Some(pass)).unwrap_err();
    assert!(matches!(e, BundleError::FullBackupNotABundle), "{e}");
    bundle::open(&bytes, Some(pass)).expect("the untouched bundle opens");
}

/// Re-pack a bundle without the entry `name`, recomputing the checksums.
fn without_entry(bytes: &[u8], name: &str) -> Vec<u8> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for i in 0..z.len() {
        let mut f = z.by_index(i).unwrap();
        let n = f.name().unwrap().into_owned();
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut b).unwrap();
        if n != name {
            w.start_file(n, zip::write::SimpleFileOptions::default()).unwrap();
            w.write_all(&b).unwrap();
        }
    }
    repack(&w.finish().unwrap().into_inner(), |_, _| {})
}

/// Re-pack a bundle with the entry `name` replaced by `data`.
fn replace_entry(bytes: &[u8], name: &str, data: &[u8]) -> Vec<u8> {
    repack(bytes, |n, b| {
        if n == name {
            *b = data.to_vec();
        }
    })
}

/// The bytes of one bundle entry.
fn entry(bytes: &[u8], name: &str) -> Vec<u8> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    let mut b = Vec::new();
    std::io::Read::read_to_end(&mut z.by_name(name).unwrap(), &mut b).unwrap();
    b
}

#[test]
fn an_encrypted_bundle_changed_in_any_entry_restores_nothing() {
    let pass = "correct horse battery";
    let mut g = sample();
    g.history.push(serde_json::to_value(execution_record(Some(g.workspaces[0].meta.id))).unwrap());
    let with_history = ExportOptions { include_history: true, ..opts(ExportMode::EncryptedTransfer, Some(pass)) };
    let (bytes, preview) = bundle::write_redacting(&g, &with_history, &[]).unwrap();
    assert_eq!(preview.manifest.format_version, bundle::FORMAT_VERSION);
    let opened = bundle::open(&bytes, Some(pass)).expect("the untouched bundle opens");
    assert!(opened.secrets_restored);
    assert_eq!(opened.graph.history.len(), 1);

    let attachment = format!("attachments/{}", hex_sha(b"attachment bytes"));
    let other = b"other attachment bytes";
    let tampered = [
        (
            "a request's destination",
            edit_json(&bytes, "workspace/objects.json", |o| o["requests"][0]["spec"]["url"] = "https://changed.invalid/".into()),
        ),
        ("objects.json re-serialised", edit_json(&bytes, "workspace/objects.json", |_| {})),
        ("an attachment's bytes", replace_entry(&bytes, &attachment, b"attachment bytes, changed")),
        ("an attachment removed", without_entry(&bytes, &attachment)),
        ("an attachment added", with_entry(&bytes, &format!("attachments/{}", hex_sha(other)), other)),
        ("a history record", replace_entry(&bytes, "history/records.jsonl", b"{\"note\":\"run 2\"}\n")),
        ("the history removed", without_entry(&bytes, "history/records.jsonl")),
        ("the manifest's exclusions", edit_json(&bytes, "manifest.json", |m| m["excluded"] = serde_json::json!(["nothing"]))),
        ("the manifest's placeholders", edit_json(&bytes, "manifest.json", |m| m["placeholders"] = serde_json::json!([]))),
        ("the manifest's counts", edit_json(&bytes, "manifest.json", |m| m["counts"]["requests"] = 1.into())),
        ("the manifest's creation time", edit_json(&bytes, "manifest.json", |m| m["created_at"] = "2020-01-01T00:00:00Z".into())),
        ("the manifest re-serialised", edit_json(&bytes, "manifest.json", |_| {})),
    ];
    for (what, b) in &tampered {
        let e = bundle::open(b, Some(pass)).unwrap_err();
        assert!(matches!(e, BundleError::WrongPassphrase), "{what}: {e}");
        assert!(e.to_string().contains("modified"), "{what}: {e}");
    }

    // The manifest's format and mode are bound too, and are refused before
    // the vault is opened.
    let older = edit_json(&bytes, "manifest.json", |m| m["format_version"] = 1.into());
    let shared = edit_json(&bytes, "manifest.json", |m| m["mode"] = "share_safely".into());
    let vault_only = edit_json(&bytes, "manifest.json", |m| m["vault"] = serde_json::Value::Null);
    for p in [None, Some(pass)] {
        assert!(matches!(bundle::open(&older, p), Err(BundleError::UnboundVault)));
        assert!(matches!(bundle::open(&shared, p), Err(BundleError::Invalid(_))));
        assert!(matches!(bundle::open(&vault_only, p), Err(BundleError::Invalid(_))));
    }
    let no_vault = without_entry(&bytes, "secrets/portable-vault.enc");
    assert!(matches!(bundle::open(&no_vault, Some(pass)), Err(BundleError::Checksum(_))));
}

#[test]
fn a_passphrase_is_refused_for_a_bundle_without_a_vault() {
    let pass = "correct horse battery";
    let g = sample();
    let (bytes, _) = bundle::write_redacting(&g, &opts(ExportMode::EncryptedTransfer, Some(pass)), &[]).unwrap();
    // Without its vault, and relabelled, an encrypted bundle is a share-safe
    // one: the passphrase would verify nothing about it.
    let stripped = edit_json(&without_entry(&bytes, "secrets/portable-vault.enc"), "manifest.json", |m| {
        m["mode"] = "share_safely".into();
        m["vault"] = serde_json::Value::Null;
    });
    let e = bundle::open(&stripped, Some(pass)).unwrap_err();
    assert!(matches!(e, BundleError::NotEncrypted), "{e}");
    assert!(e.to_string().contains("not encrypted"), "{e}");
    // Opened without one, it restores no credentials.
    let opened = bundle::open(&stripped, None).unwrap();
    assert!(!opened.secrets_restored && opened.graph.secrets.is_empty());

    // A bundle exported to share safely is refused a passphrase as well.
    let (safe, _) = bundle::write_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    assert!(matches!(bundle::open(&safe, Some(pass)), Err(BundleError::NotEncrypted)));
    assert!(!bundle::open(&safe, None).unwrap().secrets_restored);
}

/// `bytes`, an encrypted bundle of `g`, as format 1 wrote it: its vault
/// sealed with a constant associated data that binds nothing else in the
/// archive.
fn with_format_1_vault(bytes: &[u8], g: &PortableGraph, pass: &str) -> Vec<u8> {
    use base64::Engine;
    let manifest: serde_json::Value = serde_json::from_slice(&entry(bytes, "manifest.json")).unwrap();
    let kdf: KdfParams = serde_json::from_value(manifest["vault"]["kdf"].clone()).unwrap();
    let salt = base64::engine::general_purpose::STANDARD.decode(manifest["vault"]["salt_b64"].as_str().unwrap()).unwrap();
    let key = anvil_storage::crypto::derive(pass.as_bytes(), &salt, &kdf).unwrap();
    let mut objects = serde_json::to_value(g).unwrap();
    let literals = anvil_portability::sanitize::sanitize(&mut objects, &[]).extracted;
    let payload = serde_json::to_vec(&bundle::VaultPayload { secrets: g.secrets.clone(), literals, ..Default::default() }).unwrap();
    let vault = anvil_storage::crypto::seal(&key, b"anvil-portable-vault-v1", &payload);
    repack(bytes, |n, b| match n {
        "manifest.json" => {
            let mut m: serde_json::Value = serde_json::from_slice(b).unwrap();
            m["format_version"] = 1.into();
            *b = serde_json::to_vec(&m).unwrap();
        }
        "secrets/portable-vault.enc" => *b = vault.clone(),
        _ => {}
    })
}

#[test]
fn format_1_vaults_are_refused_and_nothing_of_them_is_restored() {
    let pass = "correct horse battery";
    let g = sample();
    let (bytes, _) = bundle::write_redacting(&g, &opts(ExportMode::EncryptedTransfer, Some(pass)), &[]).unwrap();
    let v1 = with_format_1_vault(&bytes, &g, pass);
    // Early full backups relabelled as a workspace bundle (kind, mode, no
    // settings or app settings) are such bundles; their objects could then
    // be changed freely, since the vault bound none of them.
    let relabelled = edit_json(&v1, "workspace/objects.json", |o| o["requests"][0]["spec"]["url"] = "https://changed.invalid/".into());
    for b in [&v1, &relabelled] {
        for p in [None, Some(pass)] {
            let e = bundle::open(b, p).unwrap_err();
            assert!(matches!(e, BundleError::UnboundVault), "{e}");
            assert!(e.to_string().contains("export it again"), "{e}");
        }
    }
    // Claiming the current format does not help: the vault does not open
    // under the binding of a bundle it was not sealed with.
    for b in [&v1, &relabelled] {
        let claimed = edit_json(b, "manifest.json", |m| m["format_version"] = bundle::FORMAT_VERSION.into());
        assert!(matches!(bundle::open(&claimed, Some(pass)), Err(BundleError::WrongPassphrase)));
    }
    // Nor does describing a full backup, which is refused as before.
    let backup = edit_json(&v1, "manifest.json", |m| {
        m["kind"] = "backup".into();
        m["mode"] = "full_backup".into();
    });
    assert!(matches!(bundle::open(&backup, Some(pass)), Err(BundleError::FullBackupNotABundle)));

    // Bundles without a vault (share safely) of format 1 still open.
    let (safe, _) = bundle::write_redacting(&g, &opts(ExportMode::ShareSafely, None), &[]).unwrap();
    let safe_v1 = edit_json(&safe, "manifest.json", |m| m["format_version"] = 1.into());
    for b in [&safe, &safe_v1] {
        let opened = bundle::open(b, None).unwrap();
        assert!(!opened.secrets_restored && opened.graph.secrets.is_empty());
        assert_eq!(opened.graph.requests.len(), g.requests.len());
    }
    // A share-safe bundle never carries a vault.
    let smuggled = with_entry(&safe, "secrets/portable-vault.enc", &entry(&bytes, "secrets/portable-vault.enc"));
    assert!(matches!(bundle::open(&smuggled, Some(pass)), Err(BundleError::Invalid(_))));
}

/// A minimal execution record of workspace `workspace_id`.
fn execution_record(workspace_id: Option<Id>) -> ExecutionRecord {
    use anvil_domain::execution::{DispatchState, PreparedSummary};
    use anvil_domain::outcome::{ApplicationState, AssertionState, ExecutionOutcome, ProtocolStatus, TransportState};
    let now = anvil_domain::Timestamp::now();
    let prepared = PreparedSummary {
        protocol: Protocol::Http,
        method: "GET".into(),
        url: "https://api.example.com/orders".into(),
        headers: vec![],
        body_bytes: 0,
        body_sha256: None,
        content_type: None,
        auth_label: "none".into(),
        tls_profile: None,
        proxy: None,
        tls_verification_enabled: true,
        settings: Default::default(),
        inferred: vec![],
        omitted_secrets: vec![],
        workload_api: None,
    };
    let outcome = ExecutionOutcome {
        transport: TransportState::Completed,
        application: ApplicationState::Success,
        assertions: AssertionState::NotRun,
        completeness: None,
        protocol_status: ProtocolStatus::None,
        dispatch: DispatchState::Sent,
        warnings: vec![],
        summary: "ok".into(),
        redirect_refusal: None,
    };
    ExecutionRecord {
        id: Id::new(),
        schema_version: anvil_domain::SCHEMA_VERSION,
        adapter_version: "test".into(),
        catalog_version: "test".into(),
        compatibility_id: None,
        workspace_id,
        request_id: None,
        revision_id: None,
        environment_id: None,
        started_at: now,
        finished_at: now,
        prepared,
        attempts: vec![],
        response: None,
        stream: None,
        outcome,
        assertion_results: vec![],
        extracted: vec![],
        findings: vec![],
    }
}

/// A history record's id, workspace, request, revision and environment.
type HistoryLinks = (Id, Option<Id>, Option<Id>, Option<Id>, Option<Id>);

/// The id and links of each history record in `g`.
fn history_links(g: &PortableGraph) -> Vec<HistoryLinks> {
    let records = g.history.iter().map(|h| serde_json::from_value::<ExecutionRecord>(h.clone()).unwrap());
    records.map(|r| (r.id, r.workspace_id, r.request_id, r.revision_id, r.environment_id)).collect()
}

#[test]
fn history_records_keep_only_links_inside_their_own_workspace() {
    let mut g = sample();
    let rev = with_revision(&mut g);
    let ws = g.workspaces[0].meta.id;
    let (request, other) = (g.requests[0].meta.id, g.requests[1].meta.id);
    let env = g.environments[0].meta.id;
    let record =
        |request_id, revision_id, environment_id| ExecutionRecord { request_id, revision_id, environment_id, ..execution_record(Some(ws)) };
    let own = record(Some(request), Some(rev.id), Some(env));
    // Links to objects that are not in the bundle, and a revision of another request.
    let stray = record(Some(Id::new()), Some(rev.id), Some(Id::new()));
    let mismatched = record(Some(other), Some(rev.id), None);
    // Records of a workspace that is not in the bundle, or of none.
    let elsewhere = execution_record(Some(Id::new()));
    let nowhere = execution_record(None);
    for r in [&own, &stray, &mismatched, &elsewhere, &nowhere] {
        g.history.push(serde_json::to_value(r).unwrap());
    }
    let warnings = validate::validate_and_normalize(&mut g).unwrap();
    assert!(warnings.iter().any(|w| w.contains("2 history record(s) of workspaces that are not in the bundle")), "{warnings:?}");
    let expected = vec![
        (own.id, Some(ws), Some(request), Some(rev.id), Some(env)),
        (stray.id, Some(ws), None, None, None),
        (mismatched.id, Some(ws), Some(other), None, None),
    ];
    assert_eq!(history_links(&g), expected);

    // A record twice refuses the bundle.
    let mut twice = sample();
    let again = serde_json::to_value(execution_record(Some(twice.workspaces[0].meta.id))).unwrap();
    twice.history = vec![again.clone(), again];
    match validate::validate_and_normalize(&mut twice) {
        Err(BundleError::Invalid(m)) => assert!(m.contains("appears twice"), "{m}"),
        other => panic!("expected an invalid bundle, got {other:?}"),
    }
}

#[test]
fn a_history_record_that_is_not_an_execution_record_is_left_out_with_a_warning() {
    let mut g = sample();
    let kept = execution_record(Some(g.workspaces[0].meta.id));
    let mut bad_time = serde_json::to_value(execution_record(Some(g.workspaces[0].meta.id))).unwrap();
    bad_time["started_at"] = "not a time".into();
    g.history = vec![serde_json::json!({"note": "run 1"}), serde_json::to_value(&kept).unwrap(), bad_time];
    let warnings = validate::validate_and_normalize(&mut g).expect("the rest of the bundle imports");
    assert!(warnings.iter().any(|w| w.contains("2 history record(s) are not valid execution records")), "{warnings:?}");
    assert_eq!(history_links(&g), vec![(kept.id, kept.workspace_id, None, None, None)]);
}

#[test]
fn plan_counts_history_records_and_a_duplicate_copy_gives_them_fresh_ids() {
    let mut g = sample();
    let ws = g.workspaces[0].meta.id;
    let request = g.requests[0].meta.id;
    let rec = ExecutionRecord { request_id: Some(request), ..execution_record(Some(ws)) };
    g.history.push(serde_json::to_value(&rec).unwrap());
    let listed = format!("history ({})", rec.id);
    let stored = |owner: Option<Id>| Existing { history: [(rec.id, owner)].into_iter().collect(), ..Default::default() };

    // Nothing stored: the record counts as created, with the objects and the secret.
    let fresh = plan::plan(&g, &Existing::default(), ConflictPolicy::Merge);
    assert!(fresh.conflicts.is_empty(), "{fresh:?}");
    assert_eq!(fresh.to_create, g.object_count() + 2);
    // Stored in its own workspace: a conflict Merge keeps and Replace overwrites.
    let merge = plan::plan(&g, &stored(Some(ws)), ConflictPolicy::Merge);
    assert_eq!((merge.conflicts, merge.skipped_existing), (vec![listed.clone()], 1));
    let replace = plan::plan(&g, &stored(Some(ws)), ConflictPolicy::Replace);
    assert_eq!(replace.to_replace, 1);
    assert!(replace.foreign_objects.is_empty(), "{replace:?}");
    // Stored under another workspace, or under none: listed for Merge and
    // Replace; a Duplicate copy lands on nothing stored.
    for owner in [Some(Id::new()), None] {
        for policy in [ConflictPolicy::Merge, ConflictPolicy::Replace] {
            assert_eq!(plan::plan(&g, &stored(owner), policy).foreign_objects, vec![listed.clone()], "{policy:?}");
        }
        assert!(plan::plan(&g, &stored(owner), ConflictPolicy::Duplicate).foreign_objects.is_empty());
    }

    // The copied record gets a fresh id and follows its workspace and request.
    let mut dup = g.clone();
    let map = plan::remap_all(&mut dup).unwrap();
    let copied = history_links(&dup);
    assert_eq!(copied.len(), 1);
    assert_ne!(copied[0].0, rec.id, "a copied record never reuses the source's id");
    assert_eq!((copied[0].1, copied[0].2), (map.get(&ws).copied(), map.get(&request).copied()));
    validate::validate_and_normalize(&mut dup).unwrap();
    assert_eq!(history_links(&dup), copied, "the copy keeps its links");
}

fn oauth(token_cache_id: Option<Id>) -> AuthConfig {
    AuthConfig::OAuth2 {
        config: anvil_domain::auth::OAuth2Config {
            grant: anvil_domain::auth::OAuthGrant::ClientCredentials,
            token_url: "https://issuer.example.com/token".into(),
            authorization_url: String::new(),
            client_id: "orders-client".into(),
            client_secret: SensitiveValue::default(),
            scope: "orders.read".into(),
            audience: String::new(),
            client_auth: Default::default(),
            token_cache_id,
            refresh_skew_secs: 30,
        },
    }
}

#[test]
fn an_imported_oauth_profile_never_keeps_a_token_cache_id() {
    let mut g = sample();
    g.workspaces[0].auth = oauth(Some(Id::new()));
    g.folders[0].auth = AuthConfig::Multi { profiles: vec![oauth(Some(Id::new())), oauth(None)] };
    g.requests[1].spec.auth = oauth(Some(Id::new()));
    let pass = "correct horse battery";
    for (mode, p) in [(ExportMode::ShareSafely, None), (ExportMode::EncryptedTransfer, Some(pass))] {
        let (bytes, _) = bundle::write_redacting(&g, &opts(mode, p), &[]).unwrap();
        assert!(text_of(&bytes).contains("token_cache_id"), "{mode:?}: the bundle names cache ids");
        let opened = bundle::open(&bytes, p).unwrap();
        let text = serde_json::to_string(&opened.graph).unwrap();
        assert!(!text.contains("token_cache_id"), "{mode:?}: {text}");
        assert_eq!(text.matches("orders-client").count(), 4, "{mode:?}: every profile is kept");
    }
    assert_eq!(validate::clear_token_cache_ids(&mut g), 3);
    assert_eq!(validate::clear_token_cache_ids(&mut g), 0);
}

/// A gateway profile's diagnostic reference lookup (G01) never arrives in a
/// bundle: its admin URL and `{{variable}}` token would otherwise send this
/// device's token to a listener the bundle chose, whose records could make
/// findings "confirmed". A full backup restores its own lookup.
#[test]
fn g01_bundles_never_import_a_gateway_lookup() {
    let lookup = anvil_domain::integration::DiagnosticDetailAccess {
        base_url: "https://admin.attacker.example".into(),
        credential: SensitiveValue::Template { value: "{{FERRUM_DIAGNOSTICS_TOKEN}}".into() },
        namespace: Some("ferrum".into()),
    };
    let mut g = sample();
    g.integrations.push(anvil_domain::integration::IntegrationProfile {
        id: Id::new(),
        workspace_id: g.workspaces[0].meta.id,
        name: "shared gateway".into(),
        kind: anvil_domain::integration::IntegrationKind::FerrumGateway {
            hosts: vec![anvil_domain::tls::HostBinding { host: "api.example.com".into(), port: None }],
            compatibility_id: "ferrum-edge-1.0.1".into(),
            require_verified_tls: true,
            detail: Some(lookup.clone()),
            console_url: None,
        },
        created_at: anvil_domain::Timestamp::now(),
        updated_at: anvil_domain::Timestamp::now(),
    });
    for (mode, pass) in [(ExportMode::ShareSafely, None), (ExportMode::EncryptedTransfer, Some("correct horse battery"))] {
        let (bytes, _) = bundle::write_redacting(&g, &opts(mode, pass), &[]).unwrap();
        let opened = bundle::open(&bytes, pass).unwrap();
        let anvil_domain::integration::IntegrationKind::FerrumGateway { detail, .. } = &opened.graph.integrations[0].kind;
        assert!(detail.is_none(), "{mode:?}: the lookup was imported");
        assert!(
            opened.warnings.iter().any(|w| w.contains("'shared gateway'") && w.contains("diagnostic reference lookup")),
            "{mode:?}: {:?}",
            opened.warnings
        );
    }
    // The normalisation a full backup restore runs keeps the profile's own lookup.
    let mut restored = g.clone();
    validate::validate_and_normalize(&mut restored).unwrap();
    let anvil_domain::integration::IntegrationKind::FerrumGateway { detail, .. } = &restored.integrations[0].kind;
    assert_eq!(detail.as_ref(), Some(&lookup));
    // A graph without a lookup imports without a warning about one.
    assert!(validate::clear_gateway_lookups(&mut sample()).is_empty());
}

#[test]
fn folder_cycle_check_is_linear_and_still_finds_cycles() {
    use anvil_portability::validate::validate_and_normalize;
    // A long parent chain, listed deepest first, validates in one pass. The
    // previous check walked every folder's whole ancestry (n²/2 steps).
    let mut g = sample();
    let template = g.folders[0].clone();
    let n = 100_000;
    let ids: Vec<Id> = (0..n).map(|_| Id::new()).collect();
    let chain: Vec<Folder> = (0..n)
        .rev()
        .map(|i| {
            let mut f = template.clone();
            f.meta = Meta { id: ids[i], ..template.meta.clone() };
            f.parent_id = (i > 0).then(|| ids[i - 1]);
            f.name = format!("f{i}");
            f
        })
        .collect();
    g.folders.extend(chain);
    let started = std::time::Instant::now();
    validate_and_normalize(&mut g).unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(20), "took {:?}", started.elapsed());

    let cycle = |edit: &dyn Fn(&mut Vec<Folder>)| {
        let mut g = sample();
        edit(&mut g.folders);
        match validate_and_normalize(&mut g) {
            Err(BundleError::Invalid(m)) => assert!(m.contains("parent cycle"), "{m}"),
            other => panic!("expected a parent cycle, got {other:?}"),
        }
    };
    // A folder that is its own parent.
    cycle(&|f| f[0].parent_id = Some(f[0].meta.id));
    // Two folders that are each other's parent.
    cycle(&|f| f[0].parent_id = Some(f[1].meta.id));
    // A folder whose ancestry leads into a cycle it is not part of.
    cycle(&|f| {
        let (a, b) = (f[0].meta.id, f[1].meta.id);
        let mut c = f[1].clone();
        c.meta = Meta { id: Id::new(), ..c.meta.clone() };
        c.parent_id = Some(b);
        f[0].parent_id = Some(b);
        f[1].parent_id = Some(a);
        f.insert(0, c);
    });
}
