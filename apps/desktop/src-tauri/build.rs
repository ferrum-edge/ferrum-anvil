/// Values of `ANVIL_DISTRIBUTION`. A Homebrew build is marked by
/// `ANVIL_INSTALL_CHANNEL=homebrew` instead (set by the Homebrew tap's
/// formula; `cmd_update` reads it too). Keep in step with
/// `distribution::Channel`.
const DISTRIBUTIONS: [&str; 2] = ["standalone", "microsoft-store"];

fn main() {
    // The distribution channel is fixed when the app is compiled, so a Store
    // build can never switch its in-app updater back on at run time. Unset or
    // empty means the standalone GitHub release build; anything unknown fails
    // the build rather than falling back to the self-updating channel.
    println!("cargo:rerun-if-env-changed=ANVIL_DISTRIBUTION");
    println!("cargo:rerun-if-env-changed=ANVIL_INSTALL_CHANNEL");
    let requested = std::env::var("ANVIL_DISTRIBUTION").unwrap_or_default();
    let homebrew = std::env::var("ANVIL_INSTALL_CHANNEL").is_ok_and(|c| c.trim().eq_ignore_ascii_case("homebrew"));
    let channel = match (requested.trim(), homebrew) {
        ("" | "standalone", true) => "homebrew",
        ("", false) => "standalone",
        (c, false) if DISTRIBUTIONS.contains(&c) => c,
        (c, true) if DISTRIBUTIONS.contains(&c) => {
            panic!("ANVIL_DISTRIBUTION={c:?} contradicts ANVIL_INSTALL_CHANNEL=homebrew")
        }
        (other, _) => panic!(
            "ANVIL_DISTRIBUTION={other:?} is not a distribution channel (expected one of {DISTRIBUTIONS:?}; a Homebrew build sets ANVIL_INSTALL_CHANNEL=homebrew)"
        ),
    };
    println!("cargo:rustc-env=ANVIL_DISTRIBUTION_CHANNEL={channel}");
    tauri_build::build()
}
