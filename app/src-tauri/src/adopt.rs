//! Starting a PKI folder from CAs that already live on YubiKeys.
//!
//! Adoption only reads the YubiKeys and needs no PIN: it copies the CA
//! certificates into a new folder so the app has somewhere to keep track
//! of what those CAs issue.

use serde::{Deserialize, Serialize};
use yca_core::device::{self, CaRole, Devices};
use yca_core::view::{self, DeviceView};
use yca_core::{Store, issuing_ca_belongs, sha256_fingerprint};

use crate::{KeyLock, PkiView, pki_view};

/// The CAs a workspace is started from: the one on the YubiKey with the
/// root CA, and the one on the YubiKey with its issuing CA where that comes
/// along. Each by the serial number of its YubiKey and the fingerprint of
/// its certificate, which is what holds a person's yes to what they saw:
/// a YubiKey can be given another CA while the question is up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Taken {
    root: u32,
    root_sha256: String,
    #[serde(default)]
    issuing: Option<u32>,
    #[serde(default)]
    issuing_sha256: Option<String>,
}

/// Starts a PKI folder at `path` from the root CA on a connected YubiKey,
/// and takes along the issuing CA if its YubiKey is connected too.
///
/// `shown` is for a workspace that a program asked for and a person agreed
/// to: the CAs the question named. Then exactly those CAs are taken and no
/// other, and the folder has to be named in full and be a new or an empty
/// one, because the program chose it.
#[tauri::command(async)]
pub fn adopt_pki(
    lock: tauri::State<'_, KeyLock>,
    path: String,
    shown: Option<Taken>,
) -> Result<PkiView, String> {
    let _keys = lock.wait();
    let found = device::list_devices().map_err(|e| e.to_string())?;
    let store = start(&path, &found, shown.as_ref(), &keep_attestation)?;
    pki_view(&store)
}

/// What a workspace would be started from if a program asked for one now:
/// the connected YubiKey with the root CA and the one with its issuing
/// CA, as the window shows them, and what the window hands back when the
/// person agrees. `root_device` and `issuing_device` name them by serial
/// number where the program did. Reads only.
#[tauri::command(async)]
pub fn adoption_keys(
    lock: tauri::State<'_, KeyLock>,
    root_device: Option<u32>,
    issuing_device: Option<u32>,
) -> Result<AdoptionKeys, String> {
    let _keys = lock.wait();
    let found = device::list_devices().map_err(|e| e.to_string())?;
    let taken = taken(&found, root_device, issuing_device)?;
    let mut shown = view::devices(found, None).usable;
    let mut key = |serial: u32| {
        let at = shown.iter().position(|device| device.serial == serial)?;
        Some(shown.swap_remove(at))
    };
    let root = key(taken.root).expect("it was found among them just now");
    let issuing = taken.issuing.and_then(key);
    Ok(AdoptionKeys {
        root,
        issuing,
        taken,
    })
}

/// The YubiKeys a workspace would be started from, as the window shows
/// them, and the CAs on them as the window hands them back.
#[derive(Serialize)]
pub struct AdoptionKeys {
    root: DeviceView,
    issuing: Option<DeviceView>,
    taken: Taken,
}

/// Which connected YubiKeys a workspace is started from: the one with
/// the root CA, by its serial number where that is given, and an issuing
/// CA of that root. The issuing CA is the one on the YubiKey that is
/// named, or else the first one connected that belongs to this root.
fn taken(found: &Devices, root: Option<u32>, issuing: Option<u32>) -> Result<Taken, String> {
    let device = found
        .select_ca(CaRole::Root, root)
        .map_err(|e| e.to_string())?;
    // A CA that could not be signed with is not worth a workspace.
    device.require_new_enough().map_err(|e| e.to_string())?;
    let root_der = &device
        .ca
        .as_ref()
        .expect("select_ca returns a key with a CA")
        .certificate_der;
    let issuing = match issuing {
        Some(serial) => {
            let named = found
                .select_ca(CaRole::Issuing, Some(serial))
                .map_err(|e| e.to_string())?;
            named.require_new_enough().map_err(|e| e.to_string())?;
            let ca = named
                .ca
                .as_ref()
                .expect("select_ca returns a key with a CA");
            issuing_ca_belongs(root_der, &ca.certificate_der).map_err(|e| e.to_string())?;
            Some((serial, sha256_fingerprint(&ca.certificate_der)))
        }
        None => found.usable.iter().find_map(|device| {
            let ca = device.ca.as_ref()?;
            (device.describes_its_keys
                && ca.role == CaRole::Issuing
                && issuing_ca_belongs(root_der, &ca.certificate_der).is_ok())
            .then(|| (device.serial, sha256_fingerprint(&ca.certificate_der)))
        }),
    };
    Ok(Taken {
        root: device.serial,
        root_sha256: sha256_fingerprint(root_der),
        issuing: issuing.as_ref().map(|(serial, _)| *serial),
        issuing_sha256: issuing.map(|(_, sha256)| sha256),
    })
}

/// What keeps a YubiKey's word that the key of a CA was made inside it:
/// [`keep_attestation`], which asks the YubiKey. Tests leave the YubiKeys
/// that may be connected alone.
type Attest<'a> = &'a dyn Fn(&Store, CaRole, u32);

/// Starts the workspace. Everything that can be wrong with the YubiKeys
/// and the folder is found out before the folder is made.
fn start(
    path: &str,
    found: &Devices,
    shown: Option<&Taken>,
    attest: Attest<'_>,
) -> Result<Store, String> {
    if Store::exists(path) {
        return Err("this folder already is a workspace; open it instead".to_owned());
    }
    let taken = match shown {
        // What the person was shown and agreed to, and nothing that
        // turned up since: an issuing CA that was not named stays out, and
        // a YubiKey that holds another CA by now is not taken at all.
        Some(shown) => {
            // A place a program named is taken as it is named, and not
            // from wherever the app happens to be running.
            if !std::path::Path::new(path).is_absolute() {
                return Err(format!(
                    "{path} does not name a folder in full; nothing was started"
                ));
            }
            Store::can_start_afresh_in(path).map_err(|e| e.to_string())?;
            let now = taken(found, Some(shown.root), shown.issuing)?;
            if now.root_sha256 != shown.root_sha256
                || (shown.issuing.is_some() && now.issuing_sha256 != shown.issuing_sha256)
            {
                return Err(
                    "the YubiKeys do not hold the CAs that were shown any more, so nothing was \
                     started. Look at them again"
                        .to_owned(),
                );
            }
            shown.clone()
        }
        None => {
            Store::can_start_in(path).map_err(|e| e.to_string())?;
            taken(found, None, None)?
        }
    };
    let certificate = |serial: u32| {
        found
            .usable
            .iter()
            .find(|device| device.serial == serial)
            .and_then(|device| device.ca.as_ref())
            .map(|ca| ca.certificate_der.as_slice())
            .ok_or_else(|| format!("YubiKey {serial} is not connected"))
    };

    let mut store =
        Store::create(path, certificate(taken.root)?, taken.root).map_err(|e| e.to_string())?;
    attest(&store, CaRole::Root, taken.root);
    if let Some(issuing) = taken.issuing {
        // Asked of the two certificates before the folder was made, and
        // asked once more by the workspace itself. Should the workspace
        // not take it now after all, it is started without it, as if the
        // YubiKey had not been connected: the window shows that, and
        // offers the issuing CA again.
        let entered = certificate(issuing)
            .is_ok_and(|der| store.set_issuing_in_place_of(der, issuing, None).is_ok());
        if entered {
            attest(&store, CaRole::Issuing, issuing);
        }
    }
    Ok(store)
}

/// Adds the issuing CA on the YubiKey with this serial number to a
/// workspace that has none. The window names the YubiKey it offered, so
/// what is taken is what the person saw, not whichever key happens to be
/// connected by now.
#[tauri::command(async)]
pub fn adopt_issuing(
    lock: tauri::State<'_, KeyLock>,
    path: String,
    serial: u32,
) -> Result<PkiView, String> {
    let _keys = lock.wait();
    let mut store = Store::open(&path).map_err(|e| e.to_string())?;
    if store.ca(CaRole::Issuing).is_some() {
        return Err(
            "this workspace has an issuing CA by now: another program gave it one. Look at \
             the workspace again"
                .to_owned(),
        );
    }
    let found = device::list_devices().map_err(|e| e.to_string())?;
    let device = found
        .select_ca(CaRole::Issuing, Some(serial))
        .map_err(|e| e.to_string())?;
    device.require_new_enough().map_err(|e| e.to_string())?;
    let ca = device
        .ca
        .as_ref()
        .expect("select_ca returns a key with a CA");
    // The store itself checks the signature against its root, and once
    // more, with the folder to itself, that there still is no issuing CA:
    // the look at the YubiKeys above may have waited for another program.
    store
        .set_issuing_in_place_of(&ca.certificate_der, device.serial, None)
        .map_err(|e| e.to_string())?;
    keep_attestation(&store, CaRole::Issuing, device.serial);
    pki_view(&store)
}

/// Keeps the YubiKey's proof that the CA key was generated inside it,
/// where there is one. A key that was imported, or firmware that cannot
/// attest, is no reason to refuse the CA.
pub(crate) fn keep_attestation(store: &Store, role: CaRole, serial: u32) {
    if let Ok(Some(attestation)) = yca_core::attest_ca_on_yubikey(serial) {
        let _ = store.save_attestation(role, &attestation);
    }
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;
    use yca_core::{Authority, KeyPair};

    use super::*;
    use crate::fixtures::{key, yubikey};

    /// Keeps no attestation. The real one asks the YubiKey with the serial
    /// number given, and finding out that none has it means opening every
    /// YubiKey that is connected: a test is not to go near them.
    fn unattested(_: &Store, _: CaRole, _: u32) {}

    // Serial numbers no real YubiKey has. The YubiKeys here are stand-ins,
    // and nothing is asked of a real one.
    const ROOT: u32 = 4_000_000_001;
    const ISSUING: u32 = 4_000_000_002;
    const STRANGER: u32 = 4_000_000_003;
    const OTHER_ROOT: u32 = 4_000_000_004;

    struct Cas {
        root: Authority<KeyPair>,
        issuing: Authority<KeyPair>,
        other_root: Authority<KeyPair>,
        other_issuing: Authority<KeyPair>,
    }

    fn cas() -> Cas {
        let at = OffsetDateTime::now_utc();
        let root = Authority::create_root("Root", key(), at).unwrap();
        let issuing = root.create_issuing("Issuing", key(), at).unwrap();
        let other_root = Authority::create_root("Other Root", key(), at).unwrap();
        let other_issuing = other_root
            .create_issuing("Other Issuing", key(), at)
            .unwrap();
        Cas {
            root,
            issuing,
            other_root,
            other_issuing,
        }
    }

    fn connected(keys: Vec<device::Device>) -> Devices {
        Devices {
            usable: keys,
            unusable: Vec::new(),
        }
    }

    /// What a question shows: the root CA on one YubiKey and, if any, an
    /// issuing CA on another.
    fn shown(
        root: (u32, &Authority<KeyPair>),
        issuing: Option<(u32, &Authority<KeyPair>)>,
    ) -> Taken {
        Taken {
            root: root.0,
            root_sha256: sha256_fingerprint(root.1.certificate_der()),
            issuing: issuing.map(|(serial, _)| serial),
            issuing_sha256: issuing.map(|(_, ca)| sha256_fingerprint(ca.certificate_der())),
        }
    }

    #[test]
    fn only_an_issuing_ca_of_this_pki_is_taken_along() {
        let cas = cas();
        let dir = tempfile::tempdir().unwrap();
        let folder = |name: &str| dir.path().join(name).to_string_lossy().into_owned();

        // Someone else's issuing CA is passed over.
        let unrelated = connected(vec![
            yubikey(STRANGER, CaRole::Issuing, &cas.other_issuing),
            yubikey(ROOT, CaRole::Root, &cas.root),
        ]);
        let store = start(&folder("alone"), &unrelated, None, &unattested).unwrap();
        assert_eq!(store.ca(CaRole::Root).unwrap().yubikey, ROOT);
        assert!(store.ca(CaRole::Issuing).is_none());

        // The one this root signed is found even behind the stranger.
        let both = connected(vec![
            yubikey(STRANGER, CaRole::Issuing, &cas.other_issuing),
            yubikey(ISSUING, CaRole::Issuing, &cas.issuing),
            yubikey(ROOT, CaRole::Root, &cas.root),
        ]);
        let store = start(&folder("both"), &both, None, &unattested).unwrap();
        assert_eq!(store.ca(CaRole::Issuing).unwrap().yubikey, ISSUING);
        assert_eq!(
            store.ca_certificate_der(CaRole::Issuing).unwrap(),
            cas.issuing.certificate_der()
        );
    }

    #[test]
    fn a_program_is_shown_which_yubikeys_its_workspace_would_start_from() {
        let cas = cas();
        let keys = connected(vec![
            yubikey(ISSUING, CaRole::Issuing, &cas.issuing),
            yubikey(ROOT, CaRole::Root, &cas.root),
        ]);
        assert_eq!(
            taken(&keys, None, None).unwrap(),
            shown((ROOT, &cas.root), Some((ISSUING, &cas.issuing)))
        );

        // With two roots connected, one has to be named, and only its own
        // issuing CA comes along.
        let two = connected(vec![
            yubikey(ISSUING, CaRole::Issuing, &cas.issuing),
            yubikey(ROOT, CaRole::Root, &cas.root),
            yubikey(OTHER_ROOT, CaRole::Root, &cas.other_root),
        ]);
        assert!(
            taken(&two, None, None)
                .unwrap_err()
                .contains("more than one")
        );
        assert_eq!(
            taken(&two, Some(OTHER_ROOT), None).unwrap(),
            shown((OTHER_ROOT, &cas.other_root), None)
        );
        // An issuing CA that is named has to be this root's.
        let said = taken(&two, Some(OTHER_ROOT), Some(ISSUING)).unwrap_err();
        assert!(said.contains("not signed by the root CA"), "{said}");
        // And a YubiKey that is named has to hold what it is named for.
        assert!(taken(&two, Some(ISSUING), None).is_err());
        assert!(taken(&two, Some(ROOT), Some(STRANGER)).is_err());
    }

    #[test]
    fn a_workspace_a_program_asked_for_takes_what_was_shown_and_nothing_else() {
        let cas = cas();
        let dir = tempfile::tempdir().unwrap();
        let folder = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
        let keys = connected(vec![
            yubikey(ROOT, CaRole::Root, &cas.root),
            yubikey(ISSUING, CaRole::Issuing, &cas.issuing),
        ]);
        let root_alone = shown((ROOT, &cas.root), None);
        let both = shown((ROOT, &cas.root), Some((ISSUING, &cas.issuing)));

        // Shown the root alone, the person agreed to the root alone: the
        // issuing CA that is connected by now stays out.
        let store = start(&folder("root"), &keys, Some(&root_alone), &unattested).unwrap();
        assert!(store.ca(CaRole::Issuing).is_none());
        // Shown both, both are taken.
        let store = start(&folder("both"), &keys, Some(&both), &unattested).unwrap();
        assert_eq!(store.ca(CaRole::Root).unwrap().yubikey, ROOT);
        assert_eq!(store.ca(CaRole::Issuing).unwrap().yubikey, ISSUING);

        // If the YubiKeys are not what was shown any more, nothing is
        // started, and no folder is made: the issuing YubiKey gone, another
        // root CA on the root's YubiKey with its own issuing CA, or with
        // nothing more than that, and another issuing CA of the same root
        // on the issuing YubiKey.
        let at = OffsetDateTime::now_utc();
        let second_issuing = cas.root.create_issuing("Issuing 2", key(), at).unwrap();
        let gone = connected(vec![yubikey(ROOT, CaRole::Root, &cas.root)]);
        let swapped = connected(vec![
            yubikey(ROOT, CaRole::Root, &cas.other_root),
            yubikey(ISSUING, CaRole::Issuing, &cas.other_issuing),
        ]);
        let root_swapped = connected(vec![yubikey(ROOT, CaRole::Root, &cas.other_root)]);
        let issuing_swapped = connected(vec![
            yubikey(ROOT, CaRole::Root, &cas.root),
            yubikey(ISSUING, CaRole::Issuing, &second_issuing),
        ]);
        for (changed, agreed) in [
            (&gone, &both),
            (&swapped, &both),
            (&root_swapped, &root_alone),
            (&issuing_swapped, &both),
        ] {
            let refused = start(&folder("changed"), changed, Some(agreed), &unattested);
            assert!(refused.is_err());
            assert!(!dir.path().join("changed").exists());
        }
        let said = start(
            &folder("changed"),
            &root_swapped,
            Some(&root_alone),
            &unattested,
        )
        .unwrap_err();
        assert!(
            said.contains("do not hold the CAs that were shown"),
            "{said}"
        );
        let refused = start(
            &folder("changed"),
            &keys,
            Some(&shown((OTHER_ROOT, &cas.other_root), None)),
            &unattested,
        );
        assert!(refused.is_err());
        assert!(!dir.path().join("changed").exists());

        // A folder a program names is named in full, not found from
        // wherever the app runs.
        for relative in ["", "Documents/a workspace"] {
            let said = start(relative, &keys, Some(&root_alone), &unattested).unwrap_err();
            assert!(said.contains("does not name a folder in full"), "{said}");
        }
    }

    #[test]
    fn a_workspace_a_program_asked_for_goes_into_a_folder_that_holds_nothing() {
        let cas = cas();
        let dir = tempfile::tempdir().unwrap();
        let keys = connected(vec![yubikey(ROOT, CaRole::Root, &cas.root)]);
        let agreed = shown((ROOT, &cas.root), None);
        let shown = Some(&agreed);

        // A folder with something in it: starting a workspace there would
        // write its own README over the one that is there.
        let taken_folder = dir.path().join("notes");
        std::fs::create_dir(&taken_folder).unwrap();
        std::fs::write(taken_folder.join("README.txt"), "mine").unwrap();
        let path = taken_folder.to_string_lossy().into_owned();
        let said = start(&path, &keys, shown, &unattested).unwrap_err();
        assert!(said.contains("is not empty"), "{said}");
        assert_eq!(
            std::fs::read_to_string(taken_folder.join("README.txt")).unwrap(),
            "mine"
        );
        assert!(!taken_folder.join("ca.toml").exists());

        // An empty folder, or one that is not there yet, is free.
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        start(&empty.to_string_lossy(), &keys, shown, &unattested).unwrap();
        start(
            &dir.path().join("new").to_string_lossy(),
            &keys,
            shown,
            &unattested,
        )
        .unwrap();

        // Where the person picked the folder themselves, it is theirs to
        // know what is in it, as before.
        start(&path, &keys, None, &unattested).unwrap();
        assert!(taken_folder.join("ca.toml").exists());
    }
}
