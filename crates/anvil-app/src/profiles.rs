//! Local profiles (selectors, not OS security boundaries) and unlocking.
//!
//! A linked provider identity (see [`crate::identity`]) is an additional
//! unlock *policy*, never a key: every unlock still unwraps the data key
//! with the passphrase, the recovery key or the OS keychain.

use crate::identity::{self, IdentityPolicyError, UnlockRequirements};
use crate::{AppError, Result};
use anvil_domain::workspace::{LinkedIdentity, ProtectionMode, names_match};
use anvil_identity::VerifiedIdentity;
use anvil_storage::vault::{self, KeychainConversion, ProfileHeader};
use anvil_storage::{KdfParams, Key};
use serde::Serialize;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize)]
pub struct ProfileSummary {
    pub profile_id: String,
    pub display_name: String,
    pub protection: anvil_domain::workspace::ProtectionMode,
    pub dir: PathBuf,
    pub created_at: anvil_domain::Timestamp,
    /// The OS credential store entry a profile converted to a passphrase
    /// left behind because the store refused to delete it. It no longer
    /// unlocks the profile; its removal is retried at each unlock until it is
    /// gone, and it can be removed by hand.
    pub leftover_keychain_entry: Option<KeychainEntryName>,
}

/// Where an OS credential store entry is: its service and account names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeychainEntryName {
    pub service: String,
    pub account: String,
}

fn leftover_keychain_entry(h: &ProfileHeader) -> Option<KeychainEntryName> {
    let account = match &h.rotation {
        Some(policy) => &policy.retired_keychain.first()?.account,
        None => h.keychain_account.as_ref().filter(|_| h.protection == ProtectionMode::Passphrase)?,
    };
    Some(KeychainEntryName { service: vault::KEYCHAIN_SERVICE.into(), account: account.clone() })
}

pub struct ProfileManager {
    pub root: PathBuf,
}

pub enum Unlock<'a> {
    Passphrase(&'a str),
    RecoveryKey(&'a str),
    Keychain,
}

/// Policy mutations create a new encryption epoch, protected as chosen here.
pub enum PolicyRotation<'a> {
    /// A new passphrase and replacement recovery credential. Deliver and
    /// acknowledge the recovery credential before invoking the mutation. An
    /// OS-keychain profile becomes a passphrase profile.
    Passphrase { new_passphrase: &'a str, recovery: &'a vault::RotationRecoveryKey, kdf: KdfParams },
    /// OS-keychain profiles only: the new key goes to a new OS credential-store
    /// entry and the profile stays keychain-protected (no recovery key).
    Keychain,
}

impl PolicyRotation<'_> {
    fn check(&self) -> Result<()> {
        match self {
            PolicyRotation::Passphrase { new_passphrase, .. } => check_new_passphrase(new_passphrase),
            PolicyRotation::Keychain => Ok(()),
        }
    }

    /// Rotate `store` to this protection, preparing the new policy with `prepare`.
    fn rotate<F>(&self, store: &anvil_storage::Store, prepare: F) -> Result<()>
    where
        F: FnOnce(
            &ProfileHeader,
            &Key,
            &Key,
            Option<Option<serde_json::Value>>,
        ) -> std::result::Result<Option<serde_json::Value>, vault::VaultError>,
    {
        match self {
            PolicyRotation::Passphrase { new_passphrase, recovery, kdf } => {
                store.rotate_data_key(new_passphrase, recovery, *kdf, prepare)?;
            }
            PolicyRotation::Keychain => {
                store.rotate_keychain_data_key(prepare)?;
            }
        }
        identity::remove_legacy_sidecar(store.dir());
        Ok(())
    }
}

impl ProfileManager {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        ProfileManager { root: root.into() }
    }

    fn profiles_dir(&self) -> PathBuf {
        self.root.join("profiles")
    }

    pub fn list(&self) -> Vec<ProfileSummary> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir(self.profiles_dir()) {
            for e in rd.flatten() {
                if let Ok(h) = vault::read_header(&e.path()) {
                    out.push(ProfileSummary {
                        leftover_keychain_entry: leftover_keychain_entry(&h),
                        profile_id: h.profile_id,
                        display_name: h.display_name,
                        protection: h.protection,
                        dir: e.path(),
                        created_at: h.created_at,
                    });
                }
            }
        }
        out.sort_by_key(|a| a.created_at);
        out
    }

    /// The profile `id_or_name` names: its id, or its display name with case
    /// ignored ([`names_match`]) when no other profile has it. An id wins over
    /// another profile's name. A name several profiles share is refused with
    /// their ids, rather than unlocking whichever was created first.
    pub fn find(&self, id_or_name: &str) -> Result<ProfileSummary> {
        let mut all = self.list();
        if let Some(i) = all.iter().position(|p| p.profile_id == id_or_name) {
            return Ok(all.swap_remove(i));
        }
        let mut named: Vec<ProfileSummary> = all.into_iter().filter(|p| names_match(&p.display_name, id_or_name)).collect();
        match named.len() {
            0 => Err(AppError::NotFound(format!("profile '{id_or_name}'"))),
            1 => Ok(named.remove(0)),
            n => Err(AppError::Invalid(format!(
                "{n} profiles are named '{id_or_name}'; name the one you mean by its id: {}",
                named.iter().map(|p| p.profile_id.as_str()).collect::<Vec<_>>().join(", ")
            ))),
        }
    }

    /// Create a passphrase-protected profile. Returns (summary, dek, recovery key shown once).
    pub fn create_passphrase(
        &self,
        display_name: &str,
        passphrase: &str,
        kdf: KdfParams,
    ) -> Result<(ProfileSummary, Key, Zeroizing<String>)> {
        if passphrase.chars().count() < 8 {
            return Err(AppError::Invalid("the unlock passphrase must have at least 8 characters".into()));
        }
        let dir = self.profiles_dir().join(uuid::Uuid::now_v7().to_string());
        let c = vault::create_enrolled_passphrase_profile(&dir, display_name, passphrase, kdf)?;
        let s = ProfileSummary {
            profile_id: c.header.profile_id.clone(),
            display_name: c.header.display_name.clone(),
            protection: c.header.protection,
            dir,
            created_at: c.header.created_at,
            leftover_keychain_entry: None,
        };
        Ok((s, c.dek, c.recovery_key.unwrap_or_default()))
    }

    pub fn create_keychain(&self, display_name: &str) -> Result<(ProfileSummary, Key)> {
        let dir = self.profiles_dir().join(uuid::Uuid::now_v7().to_string());
        let c = vault::create_enrolled_keychain_profile(&dir, display_name)?;
        let s = ProfileSummary {
            profile_id: c.header.profile_id.clone(),
            display_name: c.header.display_name.clone(),
            protection: c.header.protection,
            dir,
            created_at: c.header.created_at,
            leftover_keychain_entry: None,
        };
        Ok((s, c.dek))
    }

    /// Unlock with the passphrase, recovery key or OS keychain.
    ///
    /// When a linked provider identity requires a fresh sign-in, the
    /// passphrase and keychain paths are refused here — in the backend — with
    /// [`IdentityPolicyError::FreshLoginRequired`]; use
    /// [`ProfileManager::unlock_with_fresh_login`]. The recovery key always
    /// works without a provider (offline/recovery path).
    pub fn unlock(dir: &Path, how: Unlock<'_>) -> Result<(ProfileHeader, Key)> {
        Self::unlock_checked(dir, how, None, anvil_domain::Timestamp::now())
    }

    /// Unlock with the local secret *and* a provider sign-in that just
    /// happened. The proof never unlocks anything by itself: `how` must
    /// still unwrap the data key.
    pub fn unlock_with_fresh_login(dir: &Path, how: Unlock<'_>, proof: VerifiedIdentity) -> Result<(ProfileHeader, Key)> {
        Self::unlock_with_fresh_login_at(dir, how, proof, anvil_domain::Timestamp::now())
    }

    /// [`ProfileManager::unlock_with_fresh_login`] with an explicit clock (tests).
    pub fn unlock_with_fresh_login_at(
        dir: &Path,
        how: Unlock<'_>,
        proof: VerifiedIdentity,
        now: anvil_domain::Timestamp,
    ) -> Result<(ProfileHeader, Key)> {
        Self::unlock_checked(dir, how, Some(&proof), now)
    }

    fn unlock_checked(
        dir: &Path,
        how: Unlock<'_>,
        proof: Option<&VerifiedIdentity>,
        now: anvil_domain::Timestamp,
    ) -> Result<(ProfileHeader, Key)> {
        Self::unlock_checked_policy(dir, how, proof, now, false)
    }

    fn unlock_checked_policy(
        dir: &Path,
        how: Unlock<'_>,
        proof: Option<&VerifiedIdentity>,
        now: anvil_domain::Timestamp,
        enroll_missing: bool,
    ) -> Result<(ProfileHeader, Key)> {
        let mut h = vault::read_header(dir)?;
        let recovery = matches!(how, Unlock::RecoveryKey(_));
        let binding = match identity::read_binding(dir) {
            Ok(b) => b,
            // An unreadable binding blocks the ordinary paths only.
            Err(e) if !recovery => return Err(e),
            Err(_) => None,
        };
        if !recovery && !enroll_missing && !has_current_records(&h) {
            return Err(IdentityPolicyError::PolicyEnrollmentRequired.into());
        }
        // Gate before the key is unwrapped, from the plaintext hint.
        if !recovery {
            match (&binding, proof) {
                (Some(b), Some(p)) => identity::check_proof(b.provider(), b.subject(), p, now)?,
                (Some(b), None) if b.require_fresh_login() => {
                    return Err(IdentityPolicyError::FreshLoginRequired { provider: b.provider().to_string() }.into());
                }
                (None, Some(_)) => return Err(IdentityPolicyError::NotLinked.into()),
                _ => {}
            }
        }
        let k = match how {
            Unlock::Passphrase(p) => vault::unlock_with_passphrase(&h, p)?,
            Unlock::RecoveryKey(r) => vault::unlock_with_recovery(&h, r)?,
            Unlock::Keychain => vault::unlock_with_keychain(&h)?,
        };
        // After unwrapping, the sealed binding is authoritative: an edited
        // hint cannot switch the policy off. The recovery key stays usable.
        if let Some(b) = &binding
            && !recovery
        {
            identity::verify_binding(b, &h, &k)?;
        }
        if !recovery && h.rotation.is_some() {
            let canonical = anvil_storage::rotation::binding(dir)?.ok_or(vault::VaultError::HeaderTampered)?;
            vault::verify_rotation_binding(&h, &k, &canonical)?;
        }
        anvil_storage::Store::verify_profile_key(dir, &k)?;
        // A header written by an earlier build gets its protection MAC (and
        // a keychain profile's entry its tag) now that the key is proven.
        vault::upgrade_header(dir, &mut h, &k).ok();
        // Keychain entries left over from converting this profile to a
        // passphrase or from rotations. They no longer unlock anything;
        // removing them is retried at each unlock until they are gone.
        if h.rotation.as_ref().is_some_and(|p| !p.retired_keychain.is_empty()) {
            vault::retire_rotated_keychain(dir, &mut h, &k).ok();
        } else if h.rotation.is_none() && h.protection == ProtectionMode::Passphrase && h.keychain_account.is_some() {
            vault::retire_keychain_entry(dir, &mut h).ok();
        }
        // Old-key material a rotation interrupted before its scrub left on
        // disk (sidecar wraps, checkpoints, the legacy identity sidecar).
        if h.rotation.is_some() {
            if let Err(e) = anvil_storage::rotation::scrub_superseded(dir, &k) {
                tracing::warn!(dir = %dir.display(), error = %e, "old-key material after rotation could not be removed yet");
            }
            identity::remove_legacy_sidecar(dir);
        }
        Ok((h, k))
    }

    /// Lock-screen view: protection mode, linked identity and whether a
    /// fresh provider sign-in is required. Reads no secrets.
    pub fn unlock_requirements(dir: &Path) -> Result<UnlockRequirements> {
        let h = vault::read_header(dir)?;
        let linked = identity::hint(dir)?;
        Ok(UnlockRequirements {
            protection: h.protection,
            fresh_login_required: linked.as_ref().map(|l| l.require_fresh_login).unwrap_or(false),
            linked,
            recovery_key_available: h.recovery_wrap.is_some(),
        })
    }

    /// Link a freshly verified provider identity to this profile. Requires
    /// the local unlock secret again (`how`); when the current binding
    /// demands a fresh sign-in, the proof must be for that same account —
    /// replacing it needs the recovery key (or unlinking first).
    pub fn link_identity(
        dir: &Path,
        how: Unlock<'_>,
        proof: VerifiedIdentity,
        require_fresh_login: bool,
        rotation: PolicyRotation<'_>,
    ) -> Result<LinkedIdentity> {
        Self::link_identity_at(dir, how, proof, require_fresh_login, anvil_domain::Timestamp::now(), rotation)
    }

    pub fn link_identity_at(
        dir: &Path,
        how: Unlock<'_>,
        proof: VerifiedIdentity,
        require_fresh_login: bool,
        now: anvil_domain::Timestamp,
        rotation: PolicyRotation<'_>,
    ) -> Result<LinkedIdentity> {
        identity::check_fresh(&proof, now)?;
        let recovery = matches!(how, Unlock::RecoveryKey(_));
        let current = identity::read_binding(dir).or_else(|e| if recovery { Ok(None) } else { Err(e) })?;
        let (h, k) = match &current {
            // Re-linking the same account (e.g. toggling the policy): the new
            // proof is also the fresh proof the current policy asks for.
            Some(b) if !recovery && b.provider() == proof.provider() && b.subject() == proof.subject() => {
                Self::unlock_checked_policy(dir, how, Some(&proof), now, true)?
            }
            _ => Self::unlock_checked_policy(dir, how, None, now, true)?,
        };
        rotation.check()?;
        let linked = LinkedIdentity {
            provider: proof.provider().to_string(),
            subject: proof.subject().to_string(),
            email: proof.email().map(str::to_string),
            require_fresh_login,
            linked_at: now,
        };
        let store = anvil_storage::Store::open_for_rotation(dir, k)?;
        rotation.rotate(&store, |current, _, new, _| {
            if !same_authorized_policy_header(current, &h) {
                return Err(vault::VaultError::HeaderTampered);
            }
            identity::sealed_binding(current, new, &linked).map(Some).map_err(|e| vault::VaultError::Header(e.to_string()))
        })?;
        Ok(linked)
    }

    /// Remove the linked identity. Under a fresh-login policy this needs a
    /// fresh proof for the linked account, or the recovery key.
    pub fn unlink_identity(dir: &Path, how: Unlock<'_>, proof: Option<VerifiedIdentity>, rotation: PolicyRotation<'_>) -> Result<()> {
        let recovery = matches!(how, Unlock::RecoveryKey(_));
        let current = identity::read_binding(dir).or_else(|e| if recovery { Ok(None) } else { Err(e) })?;
        if current.is_none() && !recovery {
            return Err(IdentityPolicyError::NotLinked.into());
        }
        let (h, key) = Self::unlock_checked_policy(dir, how, proof.as_ref(), anvil_domain::Timestamp::now(), true)?;
        Self::rotate_policy(dir, h, key, rotation)
    }

    /// Active product use requires canonical policy. Historical low-level
    /// recovery and explicit rotation remain available.
    pub fn require_enrolled_policy(header: &ProfileHeader) -> Result<()> {
        if !has_current_records(header) {
            return Err(IdentityPolicyError::PolicyEnrollmentRequired.into());
        }
        Ok(())
    }

    fn rotate_policy(dir: &Path, h: ProfileHeader, key: Key, rotation: PolicyRotation<'_>) -> Result<()> {
        rotation.check()?;
        let store = anvil_storage::Store::open_for_rotation(dir, key)?;
        rotation.rotate(&store, |current, _, _, _| {
            if !same_authorized_policy_header(current, &h) {
                return Err(vault::VaultError::HeaderTampered);
            }
            Ok(None)
        })?;
        Ok(())
    }

    /// The full linked identity (with e-mail), verified against its sealed
    /// copy. Needs the unlocked data key.
    pub fn linked_identity(dir: &Path, key: &Key) -> Result<Option<LinkedIdentity>> {
        let h = vault::read_header(dir)?;
        if h.rotation.is_some() {
            let binding = anvil_storage::rotation::binding(dir)?.ok_or(vault::VaultError::HeaderTampered)?;
            vault::verify_rotation_binding(&h, key, &binding)?;
        }
        match identity::read_binding(dir)? {
            Some(b) => Ok(Some(identity::verify_binding(&b, &h, key)?)),
            None => Ok(None),
        }
    }
}

fn check_new_passphrase(p: &str) -> Result<()> {
    if p.chars().count() < 8 {
        return Err(AppError::Invalid("the passphrase needs at least 8 characters".into()));
    }
    Ok(())
}

impl crate::App {
    /// Deliberately rotate the local data key and re-encrypt all active data.
    /// The new passphrase and new recovery key replace every old local unlock
    /// credential. Portable backups and raw historical copies remain historical.
    /// Success locks this App; reopen it with the new header/key before use.
    /// Save and acknowledge `recovery` before calling; success revokes the old one.
    pub fn rotate_data_key(
        &self,
        new_passphrase: &str,
        recovery: &vault::RotationRecoveryKey,
        kdf: KdfParams,
    ) -> Result<KeychainConversion> {
        check_new_passphrase(new_passphrase)?;
        let result = self.store.rotate_data_key(new_passphrase, recovery, kdf, |h, old, new, binding| {
            identity::rotate_binding(h, old, new, binding, &self.dir)
        })?;
        self.lock();
        identity::remove_legacy_sidecar(&self.dir);
        Ok(result)
    }

    /// Rotate the data key of an OS-keychain profile and keep it in the
    /// keychain: the new key goes to a new OS credential-store entry before
    /// the commit and the old entry is retired after it (retried at unlock if
    /// the OS refuses). Old OS entries, raw copies and checkpoints cannot
    /// decrypt the rotated data. A passphrase profile is refused; there is no
    /// recovery key. Success locks this App; reopen it before use.
    pub fn rotate_keychain_data_key(&self) -> Result<vault::KeychainRotation> {
        let h = vault::read_header(&self.dir)?;
        if h.protection != ProtectionMode::OsKeychain {
            return Err(AppError::Invalid("this profile uses a passphrase; change the passphrase instead".into()));
        }
        let result =
            self.store.rotate_keychain_data_key(|h, old, new, binding| identity::rotate_binding(h, old, new, binding, &self.dir))?;
        self.lock();
        identity::remove_legacy_sidecar(&self.dir);
        Ok(result)
    }

    /// Replace the passphrase and recovery credential by rotating every
    /// active ciphertext. Save and acknowledge `recovery` before calling.
    /// Success locks this App; reopening refreshes its key identity.
    pub fn change_passphrase(
        &self,
        new_passphrase: &str,
        recovery: &vault::RotationRecoveryKey,
        kdf: KdfParams,
    ) -> Result<KeychainConversion> {
        check_new_passphrase(new_passphrase)?;
        let h = vault::read_header(&self.dir)?;
        if h.protection != ProtectionMode::Passphrase {
            return Err(AppError::Invalid("this profile uses the OS keychain; convert it to passphrase protection instead".into()));
        }
        self.rotate_data_key(new_passphrase, recovery, kdf)
    }

    /// Convert an OS-keychain profile by rotating every active ciphertext.
    /// Save and acknowledge `recovery` first. Success locks this App. Credential
    /// cleanup failure does not roll back the durable rotation; it is reported
    /// and retried on unlock, and the old OS key cannot decrypt current data.
    pub fn convert_to_passphrase(
        &self,
        new_passphrase: &str,
        recovery: &vault::RotationRecoveryKey,
        kdf: KdfParams,
    ) -> Result<KeychainConversion> {
        check_new_passphrase(new_passphrase)?;
        let h = vault::read_header(&self.dir)?;
        if h.protection != ProtectionMode::OsKeychain {
            return Err(AppError::Invalid("this profile already uses a passphrase; change it instead".into()));
        }
        self.rotate_data_key(new_passphrase, recovery, kdf)
    }
}

/// Catalogue commits may change only the root and enclosing MAC without
/// changing the identity/credential snapshot already authorized by the owner.
fn has_current_records(h: &ProfileHeader) -> bool {
    h.rotation.as_ref().is_some_and(|p| p.manifest_root.is_some())
}

fn same_authorized_policy_header(current: &ProfileHeader, expected: &ProfileHeader) -> bool {
    let canonical = |h: &ProfileHeader| {
        let mut h = h.clone();
        h.protection_mac = None;
        if let Some(policy) = h.rotation.as_mut() {
            policy.manifest_root = None;
        }
        serde_json::to_value(h).expect("header serializes")
    };
    canonical(current) == canonical(expected)
}
