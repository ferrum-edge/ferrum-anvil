//! `anvil spec-drift`: compare observed traffic with an OpenAPI
//! description and suggest revisions.
//!
//! Two sources: a HAR capture (`--har`, with the spec file; no profile
//! needed) or the history of an imported spec's collection (`--import`,
//! opens the profile). Exit codes: 0 no finding at or above `--fail-on` ·
//! 2 findings at or above it · 3 local error, or response bodies that could
//! not be checked against their schema (unless `--allow-incomplete`).

use crate::lint::FailOn;
use anvil_app::App;
use anvil_app::file_grants::{PinnedFileId, regular_file_id};
use anvil_contract::drift::SuggestionKind;
use anvil_contract::{DriftOptions, DriftReport, Spec, terminal_safe as t};
use anvil_domain::Id;
use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, ValueEnum};
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, ValueEnum)]
pub enum Format {
    Text,
    Json,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum Apply {
    /// Additions only (the suggestions marked recommended).
    Recommended,
    /// Additions and relaxations.
    All,
}

#[derive(Args)]
pub struct SpecDriftArgs {
    /// The OpenAPI/Swagger description (with `--har`); `-` reads stdin.
    #[arg(required_unless_present = "import", conflicts_with = "import")]
    spec: Option<PathBuf>,
    /// A HAR 1.2 capture of the traffic (browser dev tools, a proxy).
    #[arg(long, requires = "spec")]
    har: Option<PathBuf>,
    /// Instead: an imported spec (its import id, printed by `import-spec` or
    /// shown in the desktop's Contract view) and its collection's history.
    #[arg(long, conflicts_with = "har")]
    import: Option<String>,
    /// Newest history records read (with `--import`).
    #[arg(long, default_value_t = 500)]
    limit: usize,
    #[arg(long, value_enum, default_value = "text")]
    format: Format,
    /// Write the description revised with the chosen suggestions here (in
    /// the description's syntax; YAML is written anew, without comments).
    #[arg(long, value_name = "FILE")]
    revised: Option<PathBuf>,
    /// Write the chosen suggestions as an RFC 6902 JSON Patch here.
    #[arg(long, value_name = "FILE")]
    patch: Option<PathBuf>,
    /// Which suggestions go into --revised and --patch.
    #[arg(long, value_enum, default_value = "recommended")]
    apply: Apply,
    /// Exit with 2 when a finding is at least this severe.
    #[arg(long, value_enum, default_value = "error")]
    fail_on: FailOn,
    /// Accept a report with response bodies that could not be checked
    /// against their schema (see `unchecked_bodies` and the notes) instead of
    /// exiting with 3.
    #[arg(long)]
    allow_incomplete: bool,
}

impl SpecDriftArgs {
    pub fn needs_profile(&self) -> bool {
        self.import.is_some()
    }
}

/// A regular file the command read, which no output may be.
struct Input {
    /// What it is, for the refusal: "the spec (shop.yaml)".
    what: String,
    id: PinnedFileId,
}

/// The bytes of `path` (`-`: standard input). A regular file read, standard
/// input redirected from one included, is added to `inputs`.
fn read(path: &Path, what: &str, max: u64, inputs: &mut Vec<Input>) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    let file = if path.as_os_str() == "-" {
        std::io::stdin().take(max + 1).read_to_end(&mut v)?;
        stdin_file().context("cannot inspect standard input")?
    } else {
        let file = File::open(path).with_context(|| format!("cannot read {what} {}", path.display()))?;
        (&file).take(max + 1).read_to_end(&mut v)?;
        file
    };
    if v.len() as u64 > max {
        bail!("{what} {} is larger than {max} bytes", path.display());
    }
    if let Some(id) = regular_file_id(&file).with_context(|| format!("cannot inspect {what} {}", path.display()))? {
        inputs.push(Input { what: format!("{what} ({})", path.display()), id });
    }
    Ok(v)
}

/// Standard input as a file of its own, to inspect.
#[cfg(unix)]
fn stdin_file() -> std::io::Result<File> {
    use std::os::fd::AsFd;
    Ok(File::from(std::io::stdin().as_fd().try_clone_to_owned()?))
}

/// Standard input as a file of its own, to inspect.
#[cfg(windows)]
fn stdin_file() -> std::io::Result<File> {
    use std::os::windows::io::AsHandle;
    Ok(File::from(std::io::stdin().as_handle().try_clone_to_owned()?))
}

/// An output opened for writing, with nothing in it changed yet.
struct Output<'a> {
    option: &'static str,
    path: &'a Path,
    /// `None` for a named pipe, which opens only once its reader does: that
    /// reader may first wait for the end of the other output.
    file: Option<File>,
    /// Its identity, when it is a regular file.
    id: Option<PinnedFileId>,
    /// Where this run created it, if it did.
    created: Option<PathBuf>,
}

impl<'a> Output<'a> {
    fn open(option: &'static str, path: &'a Path) -> Result<Output<'a>> {
        let mut out = Output { option, path, file: None, id: None, created: None };
        if is_named_pipe(path) {
            return Ok(out);
        }
        let (file, created) = open_untouched(path).with_context(|| format!("cannot write {}", path.display()))?;
        out.created = created;
        out.id = regular_file_id(&file).with_context(|| format!("cannot inspect {}", path.display()))?;
        out.file = Some(file);
        Ok(out)
    }

    /// Remove the file if this run created it and it is still that one, empty.
    fn discard(&self) {
        let (Some(created), Some(id)) = (&self.created, self.id) else { return };
        // On Windows `created` can be a link that the file was created through.
        let Ok(real) = std::fs::canonicalize(created) else { return };
        let Ok(now) = OpenOptions::new().write(true).open(&real) else { return };
        if regular_file_id(&now).is_ok_and(|now| now == Some(id)) && now.metadata().is_ok_and(|m| m.len() == 0) {
            let _ = std::fs::remove_file(&real);
        }
    }

    /// Replace the content with `text`, through the handle that was checked.
    fn write(self, text: &str) -> std::io::Result<()> {
        let mut file = match self.file {
            Some(file) => file,
            None => {
                let file = OpenOptions::new().write(true).open(self.path)?;
                if regular_file_id(&file)?.is_some() {
                    return Err(std::io::Error::other("it was a named pipe and is now a file"));
                }
                file
            }
        };
        if self.id.is_some() {
            file.set_len(0)?;
        }
        file.write_all(text.as_bytes())
    }
}

/// Whether `path` leads to a named pipe.
fn is_named_pipe(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::metadata(path).is_ok_and(|m| m.file_type().is_fifo())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Open `path` for writing without truncating it, creating it if it is not
/// there: the file, and where it was created if it was.
fn open_untouched(path: &Path) -> std::io::Result<(File, Option<PathBuf>)> {
    let mut at = path.to_path_buf();
    // A link to a file that is not there yet is followed by hand, as only an
    // exclusive create tells that the file is this run's. As many links in a
    // row as an open follows.
    for _ in 0..40 {
        match OpenOptions::new().write(true).open(&at) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            opened => return Ok((opened?, None)),
        }
        match OpenOptions::new().write(true).create_new(true).open(&at) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                // Otherwise it appeared just now, and the next round opens it.
                if let Ok(target) = std::fs::read_link(&at) {
                    at = at.parent().unwrap_or(Path::new("")).join(target);
                }
            }
            created => return Ok((created?, Some(at))),
        }
    }
    Err(std::io::Error::other("too many links"))
}

/// Refuse outputs that are one regular file, or one of `inputs`.
fn check_outputs(outputs: &[Output<'_>], inputs: &[Input]) -> Result<()> {
    for (i, out) in outputs.iter().enumerate() {
        let Some(id) = out.id else { continue };
        let name = format!("{} ({})", out.option, out.path.display());
        if let Some(other) = outputs[..i].iter().find(|o| o.id == Some(id)) {
            bail!("{} ({}) and {name} name the same file; nothing was written", other.option, other.path.display());
        }
        if let Some(input) = inputs.iter().find(|input| input.id == id) {
            bail!("{name} is the same file as {}; nothing was written", input.what);
        }
    }
    Ok(())
}

/// Open every output of `wanted`, check them against each other and `inputs`,
/// and only then change any. A failure before that leaves every file as it
/// was, without the ones created here.
fn open_outputs<'a>(wanted: &[(&'static str, &'a Path)], inputs: &[Input]) -> Result<Vec<Output<'a>>> {
    let mut outputs = Vec::new();
    let mut opened = Ok(());
    for &(option, path) in wanted {
        match Output::open(option, path) {
            Ok(out) => outputs.push(out),
            Err(e) => {
                opened = Err(e);
                break;
            }
        }
    }
    if let Err(e) = opened.and_then(|()| check_outputs(&outputs, inputs)) {
        outputs.iter().for_each(Output::discard);
        return Err(e);
    }
    Ok(outputs)
}

/// HAR mode: no profile.
pub fn spec_drift_files(a: &SpecDriftArgs) -> Result<i32> {
    let spec_path = a.spec.as_ref().ok_or_else(|| anyhow!("a spec file is required"))?;
    let har_path = a.har.as_ref().ok_or_else(|| anyhow!("pass the traffic with --har FILE, or use --import for history"))?;
    let mut inputs = Vec::new();
    // The bytes of each file are freed once it is parsed.
    let spec = {
        let bytes = read(spec_path, "the spec", 32 << 20, &mut inputs)?;
        Spec::parse(&bytes).map_err(|e| anyhow!("{}: {}", spec_path.display(), t(&e.to_string())))?
    };
    let har = {
        let bytes = read(har_path, "the HAR file", anvil_contract::observe::MAX_HAR_BYTES as u64, &mut inputs)?;
        anvil_contract::observe::from_har(&bytes).map_err(|e| anyhow!("{}: {}", har_path.display(), t(&e)))?
    };
    let mut report = anvil_contract::analyze(&spec, &har.observations, &DriftOptions::default());
    report.notes.extend(har.note());
    finish(a, &spec, &report, &spec_path.display().to_string(), &inputs)
}

/// History mode: an import of the open profile.
pub fn spec_drift_import(app: &App, a: &SpecDriftArgs) -> Result<i32> {
    let id: Id = a.import.as_deref().unwrap_or_default().parse().map_err(|_| anyhow!("--import takes an import id"))?;
    let checked = app.drift_report_with_source(&id, a.limit)?;
    finish(a, &checked.spec, &checked.report, &checked.file_name, &[])
}

fn finish(a: &SpecDriftArgs, spec: &Spec, report: &DriftReport, name: &str, inputs: &[Input]) -> Result<i32> {
    let chosen: Vec<String> = report.suggestions.iter().filter(|s| a.apply == Apply::All || s.recommended).map(|s| s.id.clone()).collect();
    if a.revised.is_some() || a.patch.is_some() {
        let rev = anvil_contract::revise(spec, report, &chosen);
        let patch = anvil_contract::json_safe(&serde_json::to_string_pretty(&rev.json_patch)?) + "\n";
        let wanted: Vec<(&'static str, &Path)> =
            [("--revised", &a.revised), ("--patch", &a.patch)].into_iter().filter_map(|(o, p)| Some((o, p.as_deref()?))).collect();
        for out in open_outputs(&wanted, inputs)? {
            let (path, revised) = (out.path, out.option == "--revised");
            out.write(if revised { &rev.text } else { &patch }).with_context(|| format!("cannot write {}", path.display()))?;
            if revised {
                eprintln!("wrote the revised description to {} ({} suggestion(s) applied)", path.display(), rev.applied.len());
            } else {
                eprintln!("wrote {} JSON Patch operation(s) to {}", rev.json_patch.len(), path.display());
            }
        }
    }
    match a.format {
        Format::Json => println!("{}", anvil_contract::json_safe(&serde_json::to_string_pretty(report)?)),
        Format::Text => print!("{}", text(report, name, &chosen)),
    }
    if report.unchecked_bodies > 0 && !a.allow_incomplete {
        eprintln!(
            "error: {} response {} could not be checked against {} schema (see the notes); pass --allow-incomplete to accept that",
            report.unchecked_bodies,
            bodies(report.unchecked_bodies),
            if report.unchecked_bodies == 1 { "its" } else { "their" }
        );
        return Ok(3);
    }
    let threshold = a.fail_on.threshold();
    Ok(if threshold.is_some_and(|t| report.findings.iter().any(|f| f.severity >= t)) { 2 } else { 0 })
}

fn text(r: &DriftReport, name: &str, chosen: &[String]) -> String {
    let mut s = String::new();
    // Everything from the spec or the traffic goes through `terminal_safe`.
    let name = t(name);
    let title = t(r.spec.title.as_deref().unwrap_or("untitled"));
    s.push_str(&format!(
        "{name} — {title} ({}) · {} exchange(s), {} matched, {} without response, {} ignored\n\n",
        r.spec.dialect, r.observations, r.matched, r.without_response, r.ignored
    ));
    if r.findings.is_empty() && r.unchecked_bodies == 0 {
        s.push_str("No drift: every exchange matches the description.\n\n");
    } else if r.findings.is_empty() {
        s.push_str(&format!(
            "No drift found, but {} response {} could not be checked against the description (see the notes).\n\n",
            r.unchecked_bodies,
            bodies(r.unchecked_bodies)
        ));
    } else if r.unchecked_bodies > 0 {
        s.push_str(&format!(
            "{} response {} could not be checked against the description (see the notes).\n\n",
            r.unchecked_bodies,
            bodies(r.unchecked_bodies)
        ));
    }
    for f in &r.findings {
        s.push_str(&format!("{:<5} ×{:<3} {}\n", f.severity.label(), f.count, t(&f.message)));
        for id in &f.suggestions {
            if let Some(sug) = r.suggestions.iter().find(|x| &x.id == id) {
                s.push_str(&format!("            → {} {}\n", sug.id, t(&sug.title)));
            }
        }
    }
    let called = r.operations.iter().filter(|o| o.calls > 0).count();
    s.push_str(&format!("\ncoverage: {called} of {} operation(s) called\n", r.operations.len()));
    for o in &r.operations {
        let statuses = o.statuses.iter().map(|(k, v)| format!("{k}×{v}")).collect::<Vec<_>>().join(" ");
        let p95 = o.latency_ms.map(|l| format!("p95 {:.0} ms", l.p95)).unwrap_or_default();
        s.push_str(&format!("  {:<40} {:>4} call(s)  {statuses}  {p95}\n", t(&o.operation), o.calls));
    }
    if !r.undeclared.is_empty() {
        s.push_str("\nnot in the description:\n");
        for u in &r.undeclared {
            s.push_str(&format!("  {} {}  {} call(s)\n", t(&u.method), t(&u.path), u.calls));
        }
    }
    if !r.suggestions.is_empty() {
        s.push_str("\nsuggestions ([x] = used by --revised/--patch):\n");
        for sug in &r.suggestions {
            let mark = if chosen.contains(&sug.id) { "x" } else { " " };
            let kind = match sug.kind {
                SuggestionKind::Addition => "",
                SuggestionKind::Relaxation => " (relaxation)",
            };
            s.push_str(&format!("  [{mark}] {} {}{kind}\n", sug.id, t(&sug.title)));
        }
    }
    for n in &r.notes {
        s.push_str(&format!("note: {}\n", t(n)));
    }
    s
}

fn bodies(n: usize) -> &'static str {
    if n == 1 { "body" } else { "bodies" }
}
