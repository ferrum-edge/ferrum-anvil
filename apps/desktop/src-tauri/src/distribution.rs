//! How this build of Anvil was distributed, and so who updates it.
//!
//! The channel is chosen when the app is compiled (`build.rs`):
//! `ANVIL_DISTRIBUTION` is `standalone` (the GitHub release installers, which
//! update themselves with the signed Tauri updater) or `microsoft-store` (the
//! MSIX package the Microsoft Store installs and updates); a build with
//! `ANVIL_INSTALL_CHANNEL=homebrew` (the Homebrew tap's formula) is `homebrew`.
//! Only a standalone build runs the in-app updater. A Homebrew build still
//! checks GitHub for a newer release and names the `brew upgrade` command
//! (`cmd_update`); a Windows-managed one never contacts GitHub.
//!
//! On Windows a standalone build that finds itself running with an MSIX
//! package identity (installed from a package, not from the Anvil
//! installers) also leaves updating to the package's owner: replacing files
//! inside an installed package is never right.

use serde::Serialize;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Channel {
    Standalone,
    MicrosoftStore,
    Homebrew,
}

/// The channel this binary was compiled for.
pub const CHANNEL: Channel = Channel::from_build(env!("ANVIL_DISTRIBUTION_CHANNEL"));

/// Kept in the binary so packaging and release checks can confirm which
/// channel an executable was compiled for without running it.
#[used]
static CHANNEL_MARKER: &str = concat!("anvil-distribution-channel=", env!("ANVIL_DISTRIBUTION_CHANNEL"), ";");

impl Channel {
    const fn from_build(name: &str) -> Channel {
        match name.as_bytes() {
            b"standalone" => Channel::Standalone,
            b"microsoft-store" => Channel::MicrosoftStore,
            b"homebrew" => Channel::Homebrew,
            // build.rs accepts no other value.
            _ => panic!("unknown ANVIL_DISTRIBUTION_CHANNEL"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Channel::Standalone => "standalone",
            Channel::MicrosoftStore => "microsoft-store",
            Channel::Homebrew => "homebrew",
        }
    }

    /// Who installs updates for a build of this channel; `None` for the
    /// standalone build, which updates itself.
    pub fn update_manager(self) -> Option<UpdateManager> {
        match self {
            Channel::Standalone => None,
            Channel::MicrosoftStore => Some(UpdateManager::MicrosoftStore),
            Channel::Homebrew => Some(UpdateManager::Homebrew),
        }
    }
}

/// Who updates an installation that does not update itself.
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateManager {
    MicrosoftStore,
    Homebrew,
    /// A Windows package that is not the Store build (sideloaded or
    /// repackaged): whoever installed the package updates it.
    WindowsPackage,
}

/// What the running installation is: its channel and who updates it.
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Distribution {
    pub channel: Channel,
    /// `None`: the in-app updater installs updates.
    pub updates_managed_by: Option<UpdateManager>,
    /// The process runs with an MSIX package identity (Windows only).
    pub packaged: bool,
}

impl Distribution {
    pub fn in_app_updates(&self) -> bool {
        self.updates_managed_by.is_none()
    }

    /// Who updates this installation when Windows does (the Microsoft Store,
    /// or the MSIX package it runs from): such an installation never checks
    /// GitHub. `None` for a standalone build and for a Homebrew build, whose
    /// update check `cmd_update` handles.
    pub fn windows_managed(&self) -> Option<UpdateManager> {
        self.updates_managed_by.filter(|m| matches!(m, UpdateManager::MicrosoftStore | UpdateManager::WindowsPackage))
    }
}

/// The running installation.
pub fn current() -> Distribution {
    static CURRENT: std::sync::OnceLock<Distribution> = std::sync::OnceLock::new();
    *CURRENT.get_or_init(|| resolve(CHANNEL, has_package_identity()))
}

fn resolve(channel: Channel, packaged: bool) -> Distribution {
    let updates_managed_by = match channel.update_manager() {
        Some(m) => Some(m),
        None if packaged => Some(UpdateManager::WindowsPackage),
        None => None,
    };
    Distribution { channel, updates_managed_by, packaged }
}

/// The data directory a build of `channel` uses when `ANVIL_DATA_DIR` is not
/// set. The Store package keeps its profiles apart from a standalone install
/// on the same account: MSIX virtualizes AppData writes into the package's
/// own storage (removed with the package), while files a standalone install
/// already created there stay visible to the package. Sharing one folder would
/// split a profile's files between the two locations.
pub fn default_data_dir(channel: Channel) -> std::path::PathBuf {
    let standalone = anvil_storage::default_data_dir();
    match channel {
        Channel::MicrosoftStore => standalone.with_file_name("Ferrum Anvil (Microsoft Store)"),
        Channel::Standalone | Channel::Homebrew => standalone,
    }
}

/// The environment variable that overrides the data directory of a build of
/// `channel`. The Store build has its own: a user who set `ANVIL_DATA_DIR` for
/// the standalone app or the CLI would otherwise point the Store app at the
/// standalone profiles, which AppData virtualization can then split.
pub fn data_dir_variable(channel: Channel) -> &'static str {
    match channel {
        Channel::MicrosoftStore => "ANVIL_MSSTORE_DATA_DIR",
        Channel::Standalone | Channel::Homebrew => "ANVIL_DATA_DIR",
    }
}

/// The data directory of a build of `channel`, and whether it came from the
/// override variable; `var` reads the environment.
pub fn data_dir(channel: Channel, var: impl Fn(&str) -> Option<std::ffi::OsString>) -> (std::path::PathBuf, bool) {
    match var(data_dir_variable(channel)).filter(|v| !v.is_empty()) {
        Some(dir) => (dir.into(), true),
        None => (default_data_dir(channel), false),
    }
}

/// Whether this process runs with an MSIX package identity.
#[cfg(windows)]
#[allow(unsafe_code)]
fn has_package_identity() -> bool {
    // appmodel.h, kernel32 (Windows 8 and later). With a zero-length buffer it
    // returns ERROR_INSUFFICIENT_BUFFER when the process has a package
    // identity and APPMODEL_ERROR_NO_PACKAGE when it has none.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentPackageFullName(package_full_name_length: *mut u32, package_full_name: *mut u16) -> i32;
    }
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    let mut len = 0u32;
    // SAFETY: `len` is a valid u32; a null buffer with length 0 is the
    // documented way to ask for the required length.
    let rc = unsafe { GetCurrentPackageFullName(&mut len, std::ptr::null_mut()) };
    rc == ERROR_INSUFFICIENT_BUFFER
}

#[cfg(not(windows))]
fn has_package_identity() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_unpackaged_standalone_build_updates_itself() {
        assert!(resolve(Channel::Standalone, false).in_app_updates());
        let cases = [
            (Channel::Standalone, true, UpdateManager::WindowsPackage),
            (Channel::MicrosoftStore, false, UpdateManager::MicrosoftStore),
            (Channel::MicrosoftStore, true, UpdateManager::MicrosoftStore),
            (Channel::Homebrew, false, UpdateManager::Homebrew),
        ];
        for (channel, packaged, manager) in cases {
            let d = resolve(channel, packaged);
            assert!(!d.in_app_updates(), "{channel:?} packaged={packaged}");
            assert_eq!(d.updates_managed_by, Some(manager));
        }
    }

    #[test]
    fn only_windows_managed_installations_skip_github() {
        // A Homebrew build is not updated in the app, but still checks GitHub
        // and names its brew command (cmd_update).
        assert_eq!(resolve(Channel::Homebrew, false).windows_managed(), None);
        assert_eq!(resolve(Channel::Standalone, false).windows_managed(), None);
        assert_eq!(resolve(Channel::Standalone, true).windows_managed(), Some(UpdateManager::WindowsPackage));
        assert_eq!(resolve(Channel::MicrosoftStore, false).windows_managed(), Some(UpdateManager::MicrosoftStore));
    }

    #[test]
    fn channel_names_round_trip_and_serialize_as_kebab_case() {
        for c in [Channel::Standalone, Channel::MicrosoftStore, Channel::Homebrew] {
            assert_eq!(Channel::from_build(c.as_str()), c);
            assert_eq!(serde_json::to_value(c).unwrap(), c.as_str());
        }
        assert_eq!(serde_json::to_value(UpdateManager::MicrosoftStore).unwrap(), "microsoft-store");
    }

    #[test]
    fn this_test_build_is_the_channel_its_environment_names() {
        // `cargo test` with neither variable: what every GitHub release build
        // is compiled as.
        let blank = |v: Option<&str>| v.is_none_or(|v| v.trim().is_empty());
        let homebrew = option_env!("ANVIL_INSTALL_CHANNEL").is_some_and(|c| c.trim().eq_ignore_ascii_case("homebrew"));
        match (blank(option_env!("ANVIL_DISTRIBUTION")), homebrew) {
            (true, false) => assert_eq!(CHANNEL, Channel::Standalone),
            (true, true) => assert_eq!(CHANNEL, Channel::Homebrew),
            _ => {}
        }
        assert!(CHANNEL_MARKER.starts_with("anvil-distribution-channel="));
        assert!(CHANNEL_MARKER.ends_with(&format!("{};", CHANNEL.as_str())));
    }

    /// The overlay the Store packaging passes to `tauri build --config`: its
    /// own identifier (so its WebView2 data and logs do not share a standalone
    /// install's folders), no bundle (the MSIX is made by packaging/windows/msix)
    /// and never an updater key.
    #[test]
    fn the_store_config_overlay_has_its_own_identifier_and_no_updater_key() {
        let base: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let store: serde_json::Value = serde_json::from_str(include_str!("../tauri.microsoft-store.conf.json")).unwrap();
        assert_eq!(store["identifier"], "com.ferrumedge.anvil.msstore");
        assert_ne!(store["identifier"], base["identifier"]);
        assert_eq!(store["bundle"]["active"], false);
        assert_eq!(store["plugins"]["updater"]["pubkey"], "");
        let mut keys: Vec<&String> = store.as_object().unwrap().keys().filter(|k| *k != "$schema").collect();
        keys.sort();
        assert_eq!(keys, ["bundle", "identifier", "plugins"], "the overlay changes nothing else (no security or CSP settings)");
    }

    #[test]
    fn the_store_build_keeps_its_data_apart_from_a_standalone_install() {
        let standalone = default_data_dir(Channel::Standalone);
        let store = default_data_dir(Channel::MicrosoftStore);
        assert_eq!(standalone, anvil_storage::default_data_dir());
        assert_eq!(default_data_dir(Channel::Homebrew), standalone);
        assert_ne!(store, standalone);
        assert_eq!(store.parent(), standalone.parent());
        assert_eq!(store.file_name().unwrap(), "Ferrum Anvil (Microsoft Store)");
    }

    #[test]
    fn the_store_build_ignores_the_standalone_data_dir_override() {
        let env = |want: &'static str, dir: &'static str| move |name: &str| (name == want).then(|| std::ffi::OsString::from(dir));
        let shared = env("ANVIL_DATA_DIR", "/shared");
        assert_eq!(data_dir(Channel::Standalone, shared), ("/shared".into(), true));
        assert_eq!(data_dir(Channel::Homebrew, shared), ("/shared".into(), true));
        assert_eq!(data_dir(Channel::MicrosoftStore, shared), (default_data_dir(Channel::MicrosoftStore), false));
        let store = env("ANVIL_MSSTORE_DATA_DIR", "/store");
        assert_eq!(data_dir(Channel::MicrosoftStore, store), ("/store".into(), true));
        assert_eq!(data_dir(Channel::Standalone, store), (default_data_dir(Channel::Standalone), false));
        let empty = env("ANVIL_MSSTORE_DATA_DIR", "");
        assert_eq!(data_dir(Channel::MicrosoftStore, empty), (default_data_dir(Channel::MicrosoftStore), false));
    }
}
