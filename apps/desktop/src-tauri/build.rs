/// Distribution channels a build can be compiled for (`ANVIL_DISTRIBUTION`).
/// Keep in step with `distribution::Channel`.
const CHANNELS: [&str; 3] = ["standalone", "microsoft-store", "homebrew"];

fn main() {
    // The distribution channel is fixed when the app is compiled, so a Store
    // build can never switch its in-app updater back on at run time. Unset or
    // empty means the standalone GitHub release build; anything unknown fails
    // the build rather than falling back to the self-updating channel.
    println!("cargo:rerun-if-env-changed=ANVIL_DISTRIBUTION");
    let requested = std::env::var("ANVIL_DISTRIBUTION").unwrap_or_default();
    let channel = match requested.trim() {
        "" => "standalone",
        c if CHANNELS.contains(&c) => c,
        other => panic!("ANVIL_DISTRIBUTION={other:?} is not a distribution channel (expected one of {CHANNELS:?})"),
    };
    println!("cargo:rustc-env=ANVIL_DISTRIBUTION_CHANNEL={channel}");
    tauri_build::build()
}
