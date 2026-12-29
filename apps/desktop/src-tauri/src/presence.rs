//! Trusted user presence for changes that weaken how the open profile is
//! protected. An unlocked webview is not trusted to vouch for the user: a
//! command that replaces the unlock credential, lifts a workspace's
//! device-identity seal, opens an imported collection to its workspace or
//! weakens the lock policy asks in a native dialog that the backend shows
//! itself, and goes ahead only on the user's answer there. So does a move
//! that takes requests out of an imported collection not open to its
//! workspace, which opens them as much, and a backup restore's lock policy
//! when it is weaker than the profile's, and the removal of damaged stored
//! revisions, which no version of Anvil can read. No argument the webview passes
//! stands in for that answer, and each answer authorizes only the one
//! change it was asked for, under the lock epoch it was asked in: a lock or
//! a profile switch while the dialog is open refuses the change.
//! Changes that only strengthen protection are not asked about. A name the
//! webview chose appears in a dialog only through [`shown`].
//!
//! A passphrase change right after an unlock with the recovery key is not
//! asked about either: that unlock proved the recovery key to the backend.
//! The proof is held for [`RECOVERY_REAUTH_TTL`] in the lock epoch it was
//! made in, and the next passphrase change uses it up.
//!
//! The idle lock does not rely on the webview alone either. Its activity
//! reports (`touch`, and every data command) postpone the idle lock only
//! within [`RENDERER_ACTIVITY_CEILING`] of the last native sign of the
//! user: an unlock, an answer in a native confirmation, or the window
//! gaining focus, which the OS reports to the backend. A webview that keeps
//! reporting activity cannot keep the profile open indefinitely.

use crate::commands::{R, e};
use crate::state::DesktopState;
use anvil_app::App;
use anvil_app::backup::KEPT_LOCK_NOTE;
use anvil_app::cleanup::RemovedRevisions;
use anvil_app::port::ImportReport;
use anvil_domain::Id;
use anvil_domain::settings::{AppSettings, LockPolicy};
use anvil_domain::workspace::{Folder, RequestDefinition};
use anvil_storage::KdfParams;
use anvil_storage::vault::KeychainConversion;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::Window;
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
use unicode_general_category::{GeneralCategory, get_general_category};

/// What a command returns when the user declined, or closed, the native
/// confirmation it asked. A code, like `LOCKED` and `CANCELED`: the UI words it.
pub(crate) const NOT_CONFIRMED: &str = "NOT_CONFIRMED";

/// How long the webview's activity reports alone keep the idle lock off
/// (or the idle timeout, if longer).
pub(crate) const RENDERER_ACTIVITY_CEILING: Duration = Duration::from_secs(4 * 60 * 60);

/// How long an unlock with the recovery key lets the next passphrase change
/// go ahead without a native confirmation.
pub(crate) const RECOVERY_REAUTH_TTL: Duration = Duration::from_secs(10 * 60);

/// The most characters of a name a native dialog shows.
const SHOWN_NAME_CHARS: usize = 64;

/// Characters that change how the text around them is shown without
/// showing themselves: every format character (general category Cf), such
/// as bidirectional marks, embeddings, overrides and isolates, zero-width
/// characters, prepended number signs and interlinear annotations, and
/// also fillers, variation selectors and tags.
const INVISIBLE: [(char, char); 25] = [
    ('\u{00AD}', '\u{00AD}'),
    ('\u{034F}', '\u{034F}'),
    ('\u{0600}', '\u{0605}'),
    ('\u{061C}', '\u{061C}'),
    ('\u{06DD}', '\u{06DD}'),
    ('\u{070F}', '\u{070F}'),
    ('\u{0890}', '\u{0891}'),
    ('\u{08E2}', '\u{08E2}'),
    ('\u{115F}', '\u{1160}'),
    ('\u{17B4}', '\u{17B5}'),
    ('\u{180B}', '\u{180F}'),
    ('\u{200B}', '\u{200F}'),
    ('\u{202A}', '\u{202E}'),
    ('\u{2060}', '\u{206F}'),
    ('\u{3164}', '\u{3164}'),
    ('\u{FE00}', '\u{FE0F}'),
    ('\u{FEFF}', '\u{FEFF}'),
    ('\u{FFA0}', '\u{FFA0}'),
    ('\u{FFF9}', '\u{FFFB}'),
    ('\u{110BD}', '\u{110BD}'),
    ('\u{110CD}', '\u{110CD}'),
    ('\u{13430}', '\u{1343F}'),
    ('\u{1BCA0}', '\u{1BCA3}'),
    ('\u{1D173}', '\u{1D17A}'),
    ('\u{E0000}', '\u{E0FFF}'),
];

/// Combining marks (Mn and Me) that stack on any letter.
/// A run of them can draw over the dialog's lines above and below.
fn is_combining_mark(c: char) -> bool {
    matches!(get_general_category(c), GeneralCategory::NonspacingMark | GeneralCategory::EnclosingMark)
}

/// The most Unicode Mn and Me marks a native dialog shows in a row.
const STACKED_MARKS: usize = 2;

fn within(table: &[(char, char)], c: char) -> bool {
    table.iter().any(|(lo, hi)| (*lo..=*hi).contains(&c))
}

/// `name`, which the webview chose, as a native dialog shows it: without
/// control or format characters, with at most [`STACKED_MARKS`] combining
/// marks in a row, with whitespace (line breaks too) collapsed to single
/// spaces, and cut to [`SHOWN_NAME_CHARS`] characters. It cannot add lines to the dialog, reorder the backend's
/// text around it, draw over it or push it out of view.
pub(crate) fn shown(name: &str) -> String {
    let mut out = visible(name);
    if out.chars().count() > SHOWN_NAME_CHARS {
        out = out.chars().take(SHOWN_NAME_CHARS - 1).collect::<String>() + "…";
    }
    if out.is_empty() { "(no name)".into() } else { out }
}

/// Like [`shown`], but never cut: for a destination (a parsed
/// `scheme://host:port`) or a host name or address a connection setting
/// names, whose end is where its registrable domain is, so a cut could hide
/// what the user agrees to. Its caller bounds the length (a connection
/// setting past the limit a confirmation shows is not shown at all).
pub(crate) fn shown_whole(text: &str) -> String {
    let out = visible(text);
    if out.is_empty() { "(none)".into() } else { out }
}

/// `text` without control or format characters, with at most
/// [`STACKED_MARKS`] combining marks in a row and whitespace collapsed to
/// single spaces.
fn visible(text: &str) -> String {
    let mut marks = 0;
    let visible: String = text
        .chars()
        .filter(|c| !within(&INVISIBLE, *c))
        .filter(|c| {
            marks = if is_combining_mark(*c) { marks + 1 } else { 0 };
            marks <= STACKED_MARKS
        })
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    visible.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A question the backend asks the user in a native dialog. Its text comes
/// from the backend, never from the webview: a name the webview chose goes
/// through [`shown`].
pub(crate) struct Prompt {
    pub title: &'static str,
    pub message: String,
    pub ok: &'static str,
}

/// Asks the user directly, in a way the webview cannot answer for them.
pub(crate) trait Presence: Sync {
    /// Whether the user chose `prompt.ok`. Closing the dialog is a refusal.
    fn confirm(&self, prompt: Prompt) -> impl Future<Output = bool> + Send;
}

/// The native message dialog, attached to the window the command came from.
pub(crate) struct NativePresence(pub Window);

impl Presence for NativePresence {
    fn confirm(&self, prompt: Prompt) -> impl Future<Output = bool> + Send {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let window = &self.0;
        let dialog = window
            .dialog()
            .message(prompt.message)
            .title(prompt.title)
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancelCustom(prompt.ok.into(), "Cancel".into()));
        #[cfg(any(windows, target_os = "macos"))]
        let dialog = dialog.parent(window);
        dialog.show(move |ok| {
            let _ = tx.send(ok);
        });
        // A dialog that goes away without an answer is a refusal.
        async move { rx.await.unwrap_or(false) }
    }
}

/// Native signs of the user, kept by the backend (see the module docs).
pub struct PresenceState {
    native: Mutex<Instant>,
    /// The lock epoch of the last unlock with the recovery key, and when it was.
    recovery: Mutex<Option<(u64, Instant)>>,
}

impl Default for PresenceState {
    fn default() -> Self {
        PresenceState { native: Mutex::new(Instant::now()), recovery: Mutex::new(None) }
    }
}

impl PresenceState {
    /// A native sign the user is there: an unlock, an answer in a native
    /// confirmation, or the window gaining focus. Never a webview report.
    pub fn saw_user(&self) {
        *self.native.lock() = Instant::now();
    }

    /// Time since the last native sign of the user.
    pub fn native_idle(&self) -> Duration {
        self.native.lock().elapsed()
    }

    /// The open profile was unlocked with its recovery key in lock epoch `epoch`.
    pub fn recovery_unlocked(&self, epoch: u64) {
        *self.recovery.lock() = Some((epoch, Instant::now()));
    }

    /// Use up the proof of a recovery-key unlock, if it was made in lock
    /// epoch `epoch` and is still fresh. Taken whatever the outcome, so it
    /// authorizes at most one passphrase change.
    fn take_recovery_reauth(&self, epoch: u64) -> bool {
        matches!(self.recovery.lock().take(), Some((seen, at)) if seen == epoch && at.elapsed() <= RECOVERY_REAUTH_TTL)
    }
}

/// Whether the idle lock is due under a timeout of `idle_minutes` (0 =
/// never): after that long without an activity report, or without a native
/// sign of the user for [`RENDERER_ACTIVITY_CEILING`] (or the timeout, if
/// longer) however often the webview reports activity.
pub(crate) fn idle_lock_due(idle_minutes: u32, reported_idle: Duration, native_idle: Duration) -> bool {
    if idle_minutes == 0 {
        return false;
    }
    let limit = Duration::from_secs(u64::from(idle_minutes) * 60);
    reported_idle > limit || native_idle > limit.max(RENDERER_ACTIVITY_CEILING)
}

/// Ask the user, natively, to go ahead with `prompt` for the open, unlocked
/// profile. Returns the lock epoch the answer is bound to; the change must
/// be made under it (see [`fenced`]).
pub(crate) async fn confirm(st: &DesktopState, presence: &impl Presence, prompt: Prompt) -> R<u64> {
    let seen = st.epoch();
    st.app()?;
    if !presence.confirm(prompt).await {
        return Err(NOT_CONFIRMED.into());
    }
    if st.epoch() != seen {
        return Err("LOCKED".into());
    }
    st.presence.saw_user();
    Ok(seen)
}

/// The open, unlocked profile, if no lock or profile switch landed since `seen`.
pub(crate) fn fenced(st: &DesktopState, seen: u64) -> R<Arc<App>> {
    let app = st.app()?;
    if st.epoch() != seen {
        return Err("LOCKED".into());
    }
    Ok(app)
}

fn profile_name(st: &DesktopState) -> R<String> {
    Ok(shown(&st.app()?.header.display_name))
}

/// Replace the passphrase of the open profile, once the user confirmed it
/// natively or just unlocked it with the recovery key.
pub(crate) async fn change_passphrase(st: &DesktopState, presence: &impl Presence, new_passphrase: String, kdf: KdfParams) -> R<()> {
    let new_passphrase = zeroize::Zeroizing::new(new_passphrase);
    if new_passphrase.chars().count() < 8 {
        return Err("the passphrase needs at least 8 characters".into());
    }
    let now = st.epoch();
    let seen = if st.presence.take_recovery_reauth(now) {
        now
    } else {
        let message = format!(
            "Change the passphrase of the profile “{}”? Anvil will rotate its encryption key and re-encrypt all active data. The old passphrase and recovery key will stop opening active data. Historical copies remain historical. Close older Anvil builds first.\n\nOnly continue if you asked for this change yourself.",
            profile_name(st)?
        );
        let prompt = Prompt { title: "Change the profile passphrase", message, ok: "Change passphrase" };
        confirm(st, presence, prompt).await?
    };
    let recovery = acknowledge_replacement(st, presence, seen).await?;
    let change = st.begin_key_change(seen)?;
    anvil_app::off_runtime(move || {
        let guard = change;
        guard.app.change_passphrase(&new_passphrase, &recovery, kdf)
    })
    .await
    .map(|_| ())
    .map_err(e)
}

/// Display and acknowledge the replacement in a backend-owned dialog before
/// any ciphertext changes. Recovery reauthentication never skips this step.
async fn acknowledge_replacement(st: &DesktopState, presence: &impl Presence, seen: u64) -> R<anvil_storage::vault::RotationRecoveryKey> {
    fenced(st, seen)?;
    let recovery = anvil_storage::vault::RotationRecoveryKey::generate();
    let message = format!(
        "Save this NEW recovery key offline before continuing:\n\n{}\n\nIt replaces your previous recovery key. Confirm only after checking your saved record. Cancel leaves your credentials and data unchanged. You will need the new passphrase or this key to reopen Anvil.",
        recovery.as_str()
    );
    let acknowledged =
        confirm(st, presence, Prompt { title: "Save the replacement recovery key", message, ok: "Saved — rotate key" }).await?;
    if acknowledged != seen {
        return Err("LOCKED".into());
    }
    Ok(recovery)
}

/// Protect the open OS-keychain profile with a passphrase instead, once the
/// user confirmed it natively.
pub(crate) async fn convert_to_passphrase(
    st: &DesktopState,
    presence: &impl Presence,
    new_passphrase: String,
    kdf: KdfParams,
) -> R<KeychainConversion> {
    let new_passphrase = zeroize::Zeroizing::new(new_passphrase);
    if new_passphrase.chars().count() < 8 {
        return Err("the passphrase needs at least 8 characters".into());
    }
    let message = format!(
        "Protect the profile “{}” with a passphrase instead of the OS keychain? From now on only the new passphrase (or the new recovery key) unlocks it.\n\nOnly continue if you asked for this change yourself.",
        profile_name(st)?
    );
    let prompt = Prompt { title: "Set a profile passphrase", message, ok: "Set passphrase" };
    let seen = confirm(st, presence, prompt).await?;
    let recovery = acknowledge_replacement(st, presence, seen).await?;
    let change = st.begin_key_change(seen)?;
    anvil_app::off_runtime(move || {
        let guard = change;
        guard.app.convert_to_passphrase(&new_passphrase, &recovery, kdf)
    })
    .await
    .map_err(e)
}

/// Lift the device-identity seal of `ws`, once the user confirmed it
/// natively. A workspace that is not sealed is left as it is, unasked.
/// Returns whether it was sealed.
pub(crate) async fn allow_device_identity(st: &DesktopState, presence: &impl Presence, ws: Id) -> R<bool> {
    let app = st.app()?;
    if !app.device_identity_sealed(&ws).map_err(e)? {
        return Ok(false);
    }
    let message = format!(
        "Let requests in the workspace “{}” use this device's workload identity (JWT-SVID or X.509-SVID) and its gateway profiles' diagnostic reference lookups? A bundle import or backup restore wrote into it.\n\nOnly continue if you trust what was imported or restored.",
        shown(&app.workspace(&ws).map_err(e)?.name)
    );
    let prompt = Prompt { title: "Allow this device's workload identity", message, ok: "Allow" };
    let seen = confirm(st, presence, prompt).await?;
    fenced(st, seen)?.allow_device_identity(&ws).map_err(e)
}

/// Open the import root `folder` to its workspace (`allow`), once the user
/// confirmed it natively, or isolate it again: unasked, unless that
/// establishes or alters what one of its requests does with vault-backed
/// authority (see [`crate::persistence_authority::isolate_import_root`]).
pub(crate) async fn set_workspace_scope(st: &DesktopState, presence: &impl Presence, folder: Id, allow: bool) -> R<Folder> {
    if !allow {
        return crate::persistence_authority::isolate_import_root(st, presence, folder).await;
    }
    let app = st.app()?;
    let f = app.folder(&folder).map_err(e)?;
    if !f.import_root || f.use_workspace_scope {
        // Already open, or not an import root (refused there).
        return app.set_import_root_workspace_scope(&folder, true).map_err(e);
    }
    let message =
        format!("Open “{}” to its workspace on this device? {OPENS}\n\nOnly continue if you trust what was imported.", shown(&f.name));
    let prompt = Prompt { title: "Open imported collection to the workspace", message, ok: "Open to workspace" };
    let seen = confirm(st, presence, prompt).await?;
    fenced(st, seen)?.set_import_root_workspace_scope(&folder, true).map_err(e)
}

/// What requests out of an imported collection's isolation use.
const OPENS: &str = "Its requests will also use the workspace's variables, active environment and auth, variables of folders above it, values extracted and dataset rows from the rest of a run, and this device's workload identity (JWT-SVID or X.509-SVID) and TLS client identities.";

/// The question for a move that takes `what` out of the imported collection
/// `root`, which is not open to its workspace.
pub(crate) fn leaving_import(what: String, root: &Folder) -> Prompt {
    let message = format!(
        "Move {what} out of the imported collection “{}”? {OPENS}\n\nOnly continue if you made this move yourself and trust what was imported.",
        shown(&root.name)
    );
    Prompt { title: "Move out of imported collection", message, ok: "Move" }
}

/// Move the request `request` to `folder` at `sort_key`, asking natively
/// first when the move takes it out of an imported collection not open to
/// its workspace, or changes what it does with vault-backed authority (see
/// [`crate::persistence_authority::move_request`]).
pub(crate) async fn move_request(
    st: &DesktopState,
    presence: &impl Presence,
    request: Id,
    folder: Option<Id>,
    sort_key: f64,
) -> R<RequestDefinition> {
    crate::persistence_authority::move_request(st, presence, request, folder, sort_key).await
}

/// Move the folder `folder` under `parent` at `sort_key`, asking natively
/// first as [`move_request`] does, for everything in it.
pub(crate) async fn move_folder(st: &DesktopState, presence: &impl Presence, folder: Id, parent: Option<Id>, sort_key: f64) -> R<Folder> {
    crate::persistence_authority::move_folder(st, presence, folder, parent, sort_key).await
}

/// A confirmed move now leaves another imported collection than the one the
/// user was asked about.
pub(crate) const MOVED_MEANWHILE: &str = "the tree changed while you were asked; move it again";

/// Save the settings dialog's settings. A change that weakens the lock
/// policy, or alters default connection settings for any saved request
/// carrying vault-backed authority, is saved only once the user confirmed it
/// natively, and only over the state it was asked against.
/// `keep_size_cap` keeps the stored history size cap.
pub(crate) async fn save_settings(st: &DesktopState, presence: &impl Presence, settings: AppSettings, keep_size_cap: bool) -> R<()> {
    let seen = st.epoch();
    let app = st.app()?;
    let stored = app.settings().map_err(e)?;
    let weaker = stored.lock.weakening(&settings.lock);
    let app = if weaker.is_empty() {
        app
    } else {
        let message = format!(
            "Change the lock settings of the profile “{}”? Anvil would {}.\n\nOnly continue if you asked for this change yourself.",
            shown(&app.header.display_name),
            weaker.join(", and ")
        );
        let prompt = Prompt { title: "Weaken the lock settings", message, ok: "Save" };
        let confirmed = confirm(st, presence, prompt).await?;
        if confirmed != seen {
            return Err("LOCKED".into());
        }
        fenced(st, seen)?
    };
    if stored.defaults == settings.defaults {
        if !app.save_edited_settings(&settings, &stored.lock, keep_size_cap).map_err(e)? {
            return Err("the lock settings changed meanwhile; review them and save again".into());
        }
        return Ok(());
    }
    crate::persistence_authority::save_app_settings_defaults(st, presence, seen, settings, stored.lock, keep_size_cap).await
}

/// Offer the lock policy a backup restore withheld from `report` (see
/// [`ImportReport::withheld_lock`]) because it is weaker than the
/// profile's. It applies only once the user confirms it natively; declined,
/// or refused by a lock while the dialog is open, the profile keeps its own,
/// as the restore left it, and the report says so.
pub(crate) async fn offer_restored_lock(st: &DesktopState, presence: &impl Presence, report: &mut ImportReport) {
    let Some(lock) = report.withheld_lock.take() else { return };
    if let Ok(true) = apply_restored_lock(st, presence, lock).await {
        report.warnings.retain(|w| !w.starts_with(KEPT_LOCK_NOTE));
        report.warnings.push("The backup's lock settings apply now, as you confirmed.".into());
    }
}

/// Replace the profile's lock policy with `lock`, a restored backup's,
/// once the user confirmed it natively, and only over the policy the user
/// was asked against. Whether it was applied.
async fn apply_restored_lock(st: &DesktopState, presence: &impl Presence, lock: LockPolicy) -> R<bool> {
    let app = st.app()?;
    let stored = app.settings().map_err(e)?.lock;
    let weaker = stored.weakening(&lock);
    if weaker.is_empty() {
        return Ok(false);
    }
    let message = format!(
        "Use the lock settings of the restored backup for the profile “{}”? Anvil would {}.\n\nThe restore kept this profile's own lock settings. Only continue if you want the backup's.",
        shown(&app.header.display_name),
        weaker.join(", and ")
    );
    let prompt = Prompt { title: "Weaken the lock settings", message, ok: "Use the backup's" };
    let seen = confirm(st, presence, prompt).await?;
    let app = fenced(st, seen)?;
    let mut next = app.settings().map_err(e)?;
    next.lock = lock;
    app.save_settings_if_lock_is(&next, &stored).map_err(e)
}

/// Remove the damaged stored revisions `ids` of the open profile, once the
/// user confirmed it natively (see `App::remove_undecodable_revisions`). A
/// removal that would be refused (one of them decodes, a newer Anvil may
/// have written it, or it is gone) is refused before the user is asked.
pub(crate) async fn remove_damaged_revisions(st: &DesktopState, presence: &impl Presence, ids: Vec<Id>) -> R<RemovedRevisions> {
    let app = st.app()?;
    let checked = ids.clone();
    anvil_app::off_runtime(move || app.check_removable_revisions(&checked)).await.map_err(e)?;
    let message = format!(
        "Remove {} damaged stored revision(s) of the profile “{}”? They do not decrypt, so nothing can read them, and while one is left no stored file is released. A checkpoint of the profile is taken first and keeps them.\n\nOnly continue if you asked for this yourself.",
        ids.len(),
        profile_name(st)?
    );
    let prompt = Prompt { title: "Remove damaged revisions", message, ok: "Remove" };
    let seen = confirm(st, presence, prompt).await?;
    let app = fenced(st, seen)?;
    anvil_app::off_runtime(move || app.remove_undecodable_revisions(&ids)).await.map_err(e)
}

#[cfg(test)]
pub(crate) mod testing {
    use super::{Presence, Prompt};
    use parking_lot::Mutex;

    /// Answers every confirmation with `yes`, after running `during` (which
    /// stands in for what happens while the dialog is open), and keeps the
    /// messages it was asked.
    pub(crate) struct Answer<F = fn()> {
        yes: bool,
        during: F,
        pub(crate) asked: Mutex<Vec<String>>,
    }

    fn nothing() {}

    impl Answer {
        pub(crate) fn yes() -> Self {
            Answer { yes: true, during: nothing, asked: Mutex::new(Vec::new()) }
        }

        pub(crate) fn no() -> Self {
            Answer { yes: false, during: nothing, asked: Mutex::new(Vec::new()) }
        }
    }

    impl<F: Fn() + Sync> Answer<F> {
        pub(crate) fn with(yes: bool, during: F) -> Self {
            Answer { yes, during, asked: Mutex::new(Vec::new()) }
        }

        pub(crate) fn times(&self) -> usize {
            self.asked.lock().len()
        }
    }

    impl<F: Fn() + Sync> Presence for Answer<F> {
        fn confirm(&self, prompt: Prompt) -> impl Future<Output = bool> + Send {
            (self.during)();
            self.asked.lock().push(prompt.message);
            let yes = self.yes;
            async move { yes }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Answer;
    use super::*;
    use crate::state::tests::{PASSPHRASE, TempRoot, create};
    use anvil_app::device_identity::DeviceIdentitySeal;
    use anvil_app::profiles::{ProfileManager, Unlock};
    use anvil_storage::kind;

    const NEW_PASSPHRASE: &str = "a different passphrase";

    /// A desktop state with an unlocked passphrase profile open.
    fn opened() -> (TempRoot, DesktopState, std::path::PathBuf) {
        let root = TempRoot::new();
        let st = DesktopState::new(root.0.clone());
        let (app, dir) = create(&st, "P");
        st.set_app_since(app, st.epoch()).unwrap();
        (root, st, dir)
    }

    fn opens_with(dir: &std::path::Path, passphrase: &str) -> bool {
        ProfileManager::unlock(dir, Unlock::Passphrase(passphrase)).is_ok()
    }

    fn reopen(st: &DesktopState, dir: &std::path::Path, passphrase: &str) {
        let (h, key) = ProfileManager::unlock(dir, Unlock::Passphrase(passphrase)).unwrap();
        st.set_app_since(App::open(dir.to_path_buf(), h, key).unwrap(), st.epoch()).unwrap();
    }

    #[tokio::test]
    async fn a_passphrase_change_is_refused_unless_confirmed_natively() {
        let (_root, st, dir) = opened();
        let no = Answer::no();
        let r = change_passphrase(&st, &no, NEW_PASSPHRASE.into(), KdfParams::testing()).await;
        assert_eq!(r, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        assert!(opens_with(&dir, PASSPHRASE), "the old passphrase still opens the profile");
        assert!(!opens_with(&dir, NEW_PASSPHRASE));

        let yes = Answer::yes();
        change_passphrase(&st, &yes, NEW_PASSPHRASE.into(), KdfParams::testing()).await.unwrap();
        assert_eq!(yes.times(), 2, "intent and replacement recovery acknowledgment");
        assert!(yes.asked.lock()[0].contains("“P”"), "the dialog names the profile");
        assert!(opens_with(&dir, NEW_PASSPHRASE));
    }

    #[tokio::test]
    async fn each_passphrase_change_asks_again() {
        let (_root, st, dir) = opened();
        let yes = Answer::yes();
        change_passphrase(&st, &yes, NEW_PASSPHRASE.into(), KdfParams::testing()).await.unwrap();
        reopen(&st, &dir, NEW_PASSPHRASE);
        // An earlier answer authorizes nothing more.
        let no = Answer::no();
        let r = change_passphrase(&st, &no, PASSPHRASE.into(), KdfParams::testing()).await;
        assert_eq!(r, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        assert!(opens_with(&dir, NEW_PASSPHRASE));
    }

    #[tokio::test]
    async fn refusing_the_replacement_recovery_dialog_leaves_the_epoch_and_data_unchanged() {
        struct IntentOnly(std::sync::atomic::AtomicUsize);
        impl Presence for IntentOnly {
            fn confirm(&self, _: Prompt) -> impl Future<Output = bool> + Send {
                let yes = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                async move { yes }
            }
        }
        let (_root, st, dir) = opened();
        let seen = st.epoch();
        let presence = IntentOnly(std::sync::atomic::AtomicUsize::new(0));
        assert_eq!(change_passphrase(&st, &presence, NEW_PASSPHRASE.into(), KdfParams::testing()).await, Err(NOT_CONFIRMED.into()));
        assert_eq!(st.epoch(), seen);
        assert!(st.app().is_ok());
        assert!(opens_with(&dir, PASSPHRASE));
        assert!(!opens_with(&dir, NEW_PASSPHRASE));
    }

    #[tokio::test]
    async fn a_lock_while_the_dialog_is_open_refuses_the_change_even_once_unlocked_again() {
        let (_root, st, dir) = opened();
        let app = st.app().unwrap();
        let relock = || {
            st.lock();
            let (_, key) = ProfileManager::unlock(&dir, Unlock::Passphrase(PASSPHRASE)).unwrap();
            st.unlock_since(&app, key, st.epoch()).unwrap();
        };
        let yes = Answer::with(true, relock);
        let r = change_passphrase(&st, &yes, NEW_PASSPHRASE.into(), KdfParams::testing()).await;
        assert_eq!(r, Err("LOCKED".to_string()));
        assert!(st.app().is_ok(), "the profile is unlocked again");
        assert!(opens_with(&dir, PASSPHRASE));
        assert!(!opens_with(&dir, NEW_PASSPHRASE));
    }

    #[tokio::test]
    async fn recovery_reauthentication_never_skips_replacement_acknowledgment() {
        let (_root, st, dir) = opened();
        st.presence.recovery_unlocked(st.epoch());
        let no = Answer::no();
        assert_eq!(change_passphrase(&st, &no, NEW_PASSPHRASE.into(), KdfParams::testing()).await, Err(NOT_CONFIRMED.into()));
        assert_eq!(no.times(), 1, "replacement credential still needs acknowledgment");
        assert!(opens_with(&dir, PASSPHRASE));
        st.presence.recovery_unlocked(st.epoch());
        let yes = Answer::yes();
        change_passphrase(&st, &yes, NEW_PASSPHRASE.into(), KdfParams::testing()).await.unwrap();
        assert_eq!(yes.times(), 1, "recovery proof replaces intent only");
        assert!(st.app().is_err());
        reopen(&st, &dir, NEW_PASSPHRASE);
        let no = Answer::no();
        assert_eq!(change_passphrase(&st, &no, PASSPHRASE.into(), KdfParams::testing()).await, Err(NOT_CONFIRMED.into()));
        assert_eq!(no.times(), 1);
    }

    #[tokio::test]
    async fn a_recovery_unlock_from_an_earlier_epoch_authorizes_nothing() {
        let (_root, st, dir) = opened();
        let app = st.app().unwrap();
        st.presence.recovery_unlocked(st.epoch());
        st.lock();
        let (_, key) = ProfileManager::unlock(&dir, Unlock::Passphrase(PASSPHRASE)).unwrap();
        st.unlock_since(&app, key, st.epoch()).unwrap();
        let no = Answer::no();
        let r = change_passphrase(&st, &no, NEW_PASSPHRASE.into(), KdfParams::testing()).await;
        assert_eq!(r, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        assert!(opens_with(&dir, PASSPHRASE));
    }

    #[tokio::test]
    async fn a_keychain_conversion_is_refused_unless_confirmed_natively() {
        let (_root, st, dir) = opened();
        let no = Answer::no();
        let r = convert_to_passphrase(&st, &no, NEW_PASSPHRASE.into(), KdfParams::testing()).await;
        // Refused before the profile's protection is even looked at.
        assert_eq!(r.map(|_| ()), Err(NOT_CONFIRMED.to_string()));
        assert_eq!(no.times(), 1);
        assert!(opens_with(&dir, PASSPHRASE));
    }

    #[tokio::test]
    async fn sensitive_changes_are_refused_while_locked_without_asking() {
        let (_root, st, _dir) = opened();
        st.lock();
        let yes = Answer::yes();
        let ws = Id::new();
        assert_eq!(change_passphrase(&st, &yes, NEW_PASSPHRASE.into(), KdfParams::testing()).await, Err("LOCKED".to_string()));
        assert_eq!(convert_to_passphrase(&st, &yes, NEW_PASSPHRASE.into(), KdfParams::testing()).await.map(|_| ()), Err("LOCKED".into()));
        assert_eq!(allow_device_identity(&st, &yes, ws).await, Err("LOCKED".to_string()));
        assert_eq!(save_settings(&st, &yes, AppSettings::default(), false).await, Err("LOCKED".to_string()));
        assert_eq!(yes.times(), 0);
    }

    #[tokio::test]
    async fn a_revision_removal_that_would_be_refused_is_refused_before_asking() {
        let (_root, st, _dir) = opened();
        let app = st.app().unwrap();
        let ws = app.create_workspace("W").unwrap().meta.id;
        let get = anvil_domain::request::RequestSpec::http("GET", "https://petstore.example/pets");
        let r = app.create_request(&ws, None, "r", get).unwrap();
        let revision = r.revision_id.unwrap();
        let yes = Answer::yes();
        // It decodes: nothing to ask about, and it is kept.
        let refused = remove_damaged_revisions(&st, &yes, vec![revision]).await.unwrap_err();
        assert!(refused.contains("decodes"), "{refused}");
        assert!(remove_damaged_revisions(&st, &yes, vec![Id::new()]).await.is_err(), "not stored");
        assert_eq!(yes.times(), 0);
        assert_eq!(app.store.object_meta(kind::REVISION).unwrap().len(), 1);
        assert!(!app.dir.join("checkpoints").exists(), "no checkpoint was taken");
        st.lock();
        assert_eq!(remove_damaged_revisions(&st, &yes, vec![revision]).await.map(|_| ()), Err("LOCKED".to_string()));
        assert_eq!(yes.times(), 0);
    }

    /// A workspace sealed from this device's workload identity, as a bundle
    /// import or backup restore leaves it.
    fn sealed_workspace(st: &DesktopState) -> Id {
        let app = st.app().unwrap();
        let ws = app.create_workspace("Imported").unwrap().meta.id;
        let seal = DeviceIdentitySeal { workspace_id: ws, sealed_at: anvil_domain::Timestamp::now() };
        app.store.put(kind::DEVICE_IDENTITY_SEAL, &ws, Some(&ws), None, 0.0, &seal).unwrap();
        assert!(app.device_identity_sealed(&ws).unwrap());
        ws
    }

    #[tokio::test]
    async fn a_device_identity_seal_is_lifted_only_once_confirmed_natively() {
        let (_root, st, _dir) = opened();
        let ws = sealed_workspace(&st);
        let no = Answer::no();
        assert_eq!(allow_device_identity(&st, &no, ws).await, Err(NOT_CONFIRMED.to_string()));
        assert!(st.app().unwrap().device_identity_sealed(&ws).unwrap(), "still sealed");
        let yes = Answer::yes();
        assert_eq!(allow_device_identity(&st, &yes, ws).await, Ok(true));
        assert!(yes.asked.lock()[0].contains("“Imported”"));
        assert!(!st.app().unwrap().device_identity_sealed(&ws).unwrap());
        // Nothing left to lift: not asked.
        let again = Answer::no();
        assert_eq!(allow_device_identity(&st, &again, ws).await, Ok(false));
        assert_eq!(again.times(), 0);
    }

    #[tokio::test]
    async fn an_import_root_is_opened_only_once_confirmed_natively_and_isolated_unasked() {
        let (_root, st, _dir) = opened();
        let app = st.app().unwrap();
        let ws = app.create_workspace("W").unwrap().meta.id;
        // As a spec or collection import leaves its root folder.
        let mut f = app.create_folder(&ws, None, "Petstore").unwrap();
        f.import_root = true;
        app.store.put(kind::FOLDER, &f.meta.id, Some(&f.workspace_id), f.parent_id.as_ref(), f.sort_key, &f).unwrap();
        let root = f.meta.id;
        let no = Answer::no();
        assert_eq!(set_workspace_scope(&st, &no, root, true).await.map(|_| ()), Err(NOT_CONFIRMED.to_string()));
        assert!(!app.folder(&root).unwrap().use_workspace_scope);
        let yes = Answer::yes();
        assert!(set_workspace_scope(&st, &yes, root, true).await.unwrap().use_workspace_scope);
        assert_eq!(yes.times(), 1);
        // Isolating again strengthens it: not asked.
        let unasked = Answer::no();
        assert!(!set_workspace_scope(&st, &unasked, root, false).await.unwrap().use_workspace_scope);
        assert_eq!(unasked.times(), 0);
    }

    /// An imported collection's root folder in a new workspace, as a spec or
    /// collection import leaves it, with a subfolder and a request in each.
    struct Imported {
        app: Arc<App>,
        ws: Id,
        root: Id,
        sub: Id,
        request: Id,
        deep: Id,
    }

    fn imported(st: &DesktopState) -> Imported {
        let app = st.app().unwrap();
        let ws = app.create_workspace("W").unwrap().meta.id;
        let mut f = app.create_folder(&ws, None, "Petstore").unwrap();
        f.import_root = true;
        app.store.put(kind::FOLDER, &f.meta.id, Some(&f.workspace_id), f.parent_id.as_ref(), f.sort_key, &f).unwrap();
        let root = f.meta.id;
        let sub = app.create_folder(&ws, Some(root), "pets").unwrap().meta.id;
        let get = || anvil_domain::request::RequestSpec::http("GET", "https://petstore.example/pets");
        let request = app.create_request(&ws, Some(root), "List pets", get()).unwrap().meta.id;
        let deep = app.create_request(&ws, Some(sub), "Get pet", get()).unwrap().meta.id;
        Imported { app, ws, root, sub, request, deep }
    }

    #[tokio::test]
    async fn moving_a_request_out_of_an_imported_collection_is_refused_unless_confirmed_natively() {
        let (_root, st, _dir) = opened();
        let i = imported(&st);
        let no = Answer::no();
        assert_eq!(move_request(&st, &no, i.request, None, 1.0).await.map(|_| ()), Err(NOT_CONFIRMED.to_string()));
        assert_eq!(i.app.request(&i.request).unwrap().folder_id, Some(i.root), "not moved");
        let asked = no.asked.lock()[0].clone();
        assert!(asked.contains("“List pets”") && asked.contains("“Petstore”"), "{asked}");
        let yes = Answer::yes();
        assert_eq!(move_request(&st, &yes, i.request, None, 1.0).await.unwrap().folder_id, None);
        assert_eq!(yes.times(), 1);
    }

    #[tokio::test]
    async fn moving_a_folder_out_of_an_imported_collection_is_refused_unless_confirmed_natively() {
        let (_root, st, _dir) = opened();
        let i = imported(&st);
        let elsewhere = i.app.create_folder(&i.ws, None, "Mine").unwrap().meta.id;
        let no = Answer::no();
        assert_eq!(move_folder(&st, &no, i.sub, Some(elsewhere), 1.0).await.map(|_| ()), Err(NOT_CONFIRMED.to_string()));
        assert_eq!(i.app.folder(&i.sub).unwrap().parent_id, Some(i.root), "not moved");
        assert!(no.asked.lock()[0].contains("“pets” and everything in it"));
        let yes = Answer::yes();
        assert_eq!(move_folder(&st, &yes, i.sub, Some(elsewhere), 1.0).await.unwrap().parent_id, Some(elsewhere));
        assert_eq!(yes.times(), 1);
    }

    #[tokio::test]
    async fn moves_that_keep_or_strengthen_import_isolation_are_not_asked() {
        let (_root, st, _dir) = opened();
        let i = imported(&st);
        let unasked = Answer::no();
        // Within the collection.
        move_request(&st, &unasked, i.request, Some(i.sub), 1.0).await.unwrap();
        move_request(&st, &unasked, i.deep, Some(i.root), 2.0).await.unwrap();
        // Into it, from the workspace.
        let mine =
            i.app.create_request(&i.ws, None, "Mine", anvil_domain::request::RequestSpec::http("GET", "https://a.example/")).unwrap();
        move_request(&st, &unasked, mine.meta.id, Some(i.sub), 3.0).await.unwrap();
        // The collection itself, with everything in it, stays isolated wherever it goes.
        let parent = i.app.create_folder(&i.ws, None, "Imports").unwrap().meta.id;
        assert_eq!(move_folder(&st, &unasked, i.root, Some(parent), 1.0).await.unwrap().parent_id, Some(parent));
        assert_eq!(unasked.times(), 0);
        // Once the user opened it to the workspace, leaving it opens nothing more.
        i.app.set_import_root_workspace_scope(&i.root, true).unwrap();
        assert_eq!(move_request(&st, &unasked, i.request, None, 4.0).await.unwrap().folder_id, None);
        assert_eq!(unasked.times(), 0);
    }

    #[tokio::test]
    async fn a_confirmed_move_does_not_take_a_request_out_of_another_collection() {
        let (_root, st, _dir) = opened();
        let i = imported(&st);
        let mut other = i.app.create_folder(&i.ws, None, "Other import").unwrap();
        other.import_root = true;
        i.app.store.put(kind::FOLDER, &other.meta.id, Some(&i.ws), None, other.sort_key, &other).unwrap();
        // While the user is asked about leaving "Petstore", the request lands in another collection.
        let meanwhile = || {
            i.app.move_request(&i.request, Some(other.meta.id), 1.0).unwrap();
        };
        let yes = Answer::with(true, meanwhile);
        assert_eq!(move_request(&st, &yes, i.request, None, 1.0).await.map(|_| ()), Err(MOVED_MEANWHILE.to_string()));
        assert_eq!(i.app.request(&i.request).unwrap().folder_id, Some(other.meta.id));
    }

    #[tokio::test]
    async fn saving_a_folder_never_moves_it() {
        let (_root, st, _dir) = opened();
        let i = imported(&st);
        let mut sub = i.app.folder(&i.sub).unwrap();
        sub.parent_id = None;
        sub.name = "renamed".into();
        let saved = i.app.save_folder_in_place(sub).unwrap();
        assert_eq!((saved.parent_id, saved.name.as_str()), (Some(i.root), "renamed"));
        assert_eq!(i.app.folder(&i.sub).unwrap().parent_id, Some(i.root));
    }

    #[test]
    fn a_name_is_shown_on_one_line_without_invisible_characters_and_cut_short() {
        assert_eq!(shown("  Pay\u{202E}ments\r\n\tteam\u{2028}A  "), "Payments team A");
        assert_eq!(shown("a\u{200B}b\u{2066}c\u{2069}\u{FEFF}\u{E0041}"), "abc");
        assert_eq!(shown("\n\u{202E}"), "(no name)");
        let long = shown(&"é".repeat(100));
        assert_eq!(long.chars().count(), SHOWN_NAME_CHARS);
        assert!(long.ends_with('…'));
        assert_eq!(shown("Payments"), "Payments");
    }

    #[test]
    fn a_name_is_shown_without_format_characters_or_stacked_marks() {
        assert_eq!(shown("a\u{FFF9}b\u{FFFA}c\u{FFFB}"), "abc");
        assert_eq!(shown("\u{0600}\u{0605}1\u{06DD}2\u{070F}3\u{110BD}4\u{1D173}\u{13430}"), "1234");
        assert_eq!(shown("Z\u{0336}\u{0301}\u{20DD}\u{1DC0}\u{0489}\u{0315}a"), "Z\u{0336}\u{0301}a");
        // A run split by an invisible character is still one run.
        assert_eq!(shown("e\u{0301}\u{200B}\u{0302}\u{0303}"), "e\u{0301}\u{0302}");
        // Two marks on each letter, as in decomposed Vietnamese, stay.
        assert_eq!(shown("e\u{0323}\u{0302}e\u{0323}\u{0302}"), "e\u{0323}\u{0302}e\u{0323}\u{0302}");
    }

    #[test]
    fn all_unicode_nonspacing_and_enclosing_marks_count_toward_the_cap() {
        assert_eq!(shown("a\u{1CD0}\u{0E48}\u{0301}\u{0302}b"), "a\u{1CD0}\u{0E48}b");
        // Listed and previously unlisted marks remain one run until a non-mark.
        assert_eq!(shown("x\u{0301}\u{0E48}\u{0302}\u{1CD0}y"), "x\u{0301}\u{0E48}y");
    }

    #[tokio::test]
    async fn a_weaker_lock_policy_from_a_restore_applies_only_once_confirmed_natively() {
        let (_root, st, _dir) = opened();
        let app = st.app().unwrap();
        let restored = LockPolicy { idle_minutes: 0, ..LockPolicy::default() };
        let no = Answer::no();
        assert_eq!(apply_restored_lock(&st, &no, restored.clone()).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(app.settings().unwrap().lock, LockPolicy::default());
        assert!(no.asked.lock()[0].contains("never lock after inactivity"));
        let yes = Answer::yes();
        assert_eq!(apply_restored_lock(&st, &yes, restored.clone()).await, Ok(true));
        assert_eq!(app.settings().unwrap().lock, restored);
        // No longer weaker than the profile's: nothing to ask or apply.
        let unasked = Answer::no();
        assert_eq!(apply_restored_lock(&st, &unasked, restored).await, Ok(false));
        assert_eq!(unasked.times(), 0);
    }

    #[test]
    fn only_a_weaker_lock_policy_counts_as_weakening() {
        let base = LockPolicy::default();
        let with = |f: fn(&mut LockPolicy)| {
            let mut p = LockPolicy::default();
            f(&mut p);
            p
        };
        assert!(base.weakening(&base).is_empty());
        assert!(base.weakening(&with(|p| p.idle_minutes = 5)).is_empty(), "a shorter timeout is stronger");
        assert_eq!(base.weakening(&with(|p| p.idle_minutes = 0)).len(), 1);
        assert_eq!(base.weakening(&with(|p| p.idle_minutes = 60)).len(), 1);
        assert_eq!(base.weakening(&with(|p| p.lock_on_os_lock = false)).len(), 1);
        // From "never", any timeout is stronger.
        let never = with(|p| p.idle_minutes = 0);
        assert!(never.weakening(&with(|p| p.idle_minutes = 600)).is_empty());
        assert!(with(|p| p.lock_on_os_lock = false).weakening(&base).is_empty());
    }

    #[tokio::test]
    async fn a_weaker_lock_policy_is_saved_only_once_confirmed_natively() {
        let (_root, st, _dir) = opened();
        let app = st.app().unwrap();
        let mut weaker = app.settings().unwrap();
        weaker.lock.idle_minutes = 0;
        weaker.lock.lock_on_os_lock = false;
        let no = Answer::no();
        assert_eq!(save_settings(&st, &no, weaker.clone(), false).await, Err(NOT_CONFIRMED.to_string()));
        assert_eq!(app.settings().unwrap().lock, LockPolicy::default());
        let yes = Answer::yes();
        save_settings(&st, &yes, weaker.clone(), false).await.unwrap();
        assert_eq!(app.settings().unwrap().lock, weaker.lock);
        assert_eq!(yes.times(), 1);
    }

    #[tokio::test]
    async fn other_settings_and_a_stronger_lock_policy_are_saved_unasked() {
        let (_root, st, _dir) = opened();
        let app = st.app().unwrap();
        let mut stronger = app.settings().unwrap();
        stronger.lock.idle_minutes = 5;
        stronger.check_for_updates = !stronger.check_for_updates;
        let unasked = Answer::no();
        save_settings(&st, &unasked, stronger.clone(), false).await.unwrap();
        assert_eq!(unasked.times(), 0);
        let saved = app.settings().unwrap();
        assert_eq!((saved.lock, saved.check_for_updates), (stronger.lock, stronger.check_for_updates));
    }

    #[tokio::test]
    async fn an_unedited_history_size_cap_stays_as_it_is_when_the_save_is_made() {
        let (_root, st, _dir) = opened();
        let app = st.app().unwrap();
        let mut sent = app.settings().unwrap();
        sent.lock.idle_minutes = 0;
        sent.history.max_age_days = 7;
        sent.history.max_total_bytes = 1;
        // Changed while the lock policy was asked about, to a cap that no
        // JavaScript number holds.
        let meanwhile = || {
            let mut other = app.settings().unwrap();
            other.history.max_total_bytes = u64::MAX;
            app.save_settings_keeping_standards(&other).unwrap();
        };
        save_settings(&st, &Answer::with(true, meanwhile), sent.clone(), true).await.unwrap();
        let saved = app.settings().unwrap().history;
        assert_eq!((saved.max_total_bytes, saved.max_age_days), (u64::MAX, 7));
        save_settings(&st, &Answer::no(), sent, false).await.unwrap();
        assert_eq!(app.settings().unwrap().history.max_total_bytes, 1);
    }

    #[tokio::test]
    async fn a_confirmation_is_not_applied_over_a_lock_policy_changed_while_it_was_asked() {
        let (_root, st, _dir) = opened();
        let app = st.app().unwrap();
        let mut weaker = app.settings().unwrap();
        weaker.lock.idle_minutes = 0;
        let meanwhile = || {
            let mut other = app.settings().unwrap();
            other.lock.idle_minutes = 1;
            app.save_settings_keeping_standards(&other).unwrap();
        };
        let yes = Answer::with(true, meanwhile);
        assert!(save_settings(&st, &yes, weaker, false).await.unwrap_err().contains("changed meanwhile"));
        assert_eq!(app.settings().unwrap().lock.idle_minutes, 1);
    }

    #[test]
    fn activity_reports_alone_cannot_hold_off_the_idle_lock() {
        let minute = Duration::from_secs(60);
        // Reported activity within the timeout, native presence recent: not due.
        assert!(!idle_lock_due(15, minute, minute));
        // No activity report for longer than the timeout: due.
        assert!(idle_lock_due(15, 16 * minute, minute));
        // Constant reports, but no native sign of the user past the ceiling: due.
        assert!(idle_lock_due(15, Duration::ZERO, RENDERER_ACTIVITY_CEILING + minute));
        // A timeout longer than the ceiling is the bound instead.
        assert!(!idle_lock_due(600, Duration::ZERO, RENDERER_ACTIVITY_CEILING + minute));
        assert!(idle_lock_due(600, Duration::ZERO, 601 * minute));
        // Never locking when idle was itself confirmed natively.
        assert!(!idle_lock_due(0, Duration::MAX, Duration::MAX));
    }

    #[test]
    fn an_activity_report_is_no_native_sign_of_the_user() {
        let root = TempRoot::new();
        let st = DesktopState::new(root.0.clone());
        std::thread::sleep(Duration::from_millis(20));
        for _ in 0..5 {
            st.touch();
        }
        assert!(st.presence.native_idle() >= Duration::from_millis(20), "touch never counts as native presence");
        st.presence.saw_user();
        assert!(st.presence.native_idle() < Duration::from_millis(20));
    }
}
