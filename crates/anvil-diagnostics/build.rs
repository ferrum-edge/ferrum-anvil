//! Compresses the Ferrum Edge catalogs for `src/ferrum.rs`. Embedded as text,
//! each one added about 1.9 MB to every binary (docs/performance.md, "Desktop
//! binary size"); the readable copies stay under `data/`.

use flate2::{Compression, write::GzEncoder};
use std::io::Write;
use std::path::{Path, PathBuf};

fn main() {
    let catalogs = Path::new("data/catalog/ferrum");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={}", catalogs.display());
    for entry in std::fs::read_dir(catalogs).expect("data/catalog/ferrum") {
        let dir = entry.expect("data/catalog/ferrum");
        if !dir.path().is_dir() {
            continue;
        }
        let json = std::fs::read(dir.path().join("outcomes.json")).expect("outcomes.json");
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(&json).expect("compress");
        let name = format!("{}.json.gz", dir.file_name().to_string_lossy());
        std::fs::write(out.join(name), gz.finish().expect("compress")).expect("write the compressed catalog");
    }
}
