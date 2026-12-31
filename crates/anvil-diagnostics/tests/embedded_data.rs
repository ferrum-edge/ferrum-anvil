//! The data this crate compiles in (with `include_str!`, or compressed by
//! `build.rs` for the Ferrum Edge catalogs) lives under `data/`, inside
//! the crate, so the crate can be published to crates.io (a package cannot
//! reach files outside its own directory). The repository's own copies stay
//! canonical: `catalog/` and the pinned `contracts/ferrum-contracts/`. Each
//! file under `data/` must be byte-identical to the file at the same path from
//! the repository root, and every Ferrum compatibility catalog must have a copy.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn repo_root() -> PathBuf {
    crate_dir().join("../..")
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())).flatten() {
        let path = entry.path();
        if path.is_dir() {
            files(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn relative(path: &Path, base: &Path) -> String {
    path.strip_prefix(base).unwrap().components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/")
}

#[test]
fn embedded_data_matches_the_repository_copies() {
    let data = crate_dir().join("data");
    let mut copies = Vec::new();
    files(&data, &mut copies);
    assert!(!copies.is_empty(), "no embedded data under {}", data.display());
    let mut stale = Vec::new();
    for copy in &copies {
        let rel = relative(copy, &data);
        let canonical = repo_root().join(&rel);
        match std::fs::read(&canonical) {
            Ok(bytes) if bytes == std::fs::read(copy).unwrap() => {}
            Ok(_) => stale.push(format!("cp {rel} crates/anvil-diagnostics/data/{rel}")),
            Err(_) => stale.push(format!("{rel} no longer exists: remove crates/anvil-diagnostics/data/{rel}")),
        }
    }
    assert!(
        stale.is_empty(),
        "crates/anvil-diagnostics/data/ differs from the repository's copies; from the repository root run:\n  {}",
        stale.join("\n  ")
    );
}

#[test]
fn every_ferrum_catalog_has_an_embedded_copy() {
    let ids = |dir: PathBuf| -> BTreeSet<String> {
        std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .flatten()
            .filter(|e| e.path().join("outcomes.json").exists())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect()
    };
    let canonical = ids(repo_root().join("catalog/ferrum"));
    let embedded = ids(crate_dir().join("data/catalog/ferrum"));
    assert_eq!(
        canonical, embedded,
        "copy each catalog/ferrum/<id>/outcomes.json to crates/anvil-diagnostics/data/catalog/ferrum/<id>/ (and embed it in src/ferrum.rs)"
    );
}
