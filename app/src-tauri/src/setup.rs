//! Creating a certificate authority from the window: a root CA on one
//! YubiKey and an issuing CA, signed by that root, on another. Or, for
//! someone with a single YubiKey, the root CA alone, which then signs
//! every certificate itself, until an issuing CA is added on a second
//! YubiKey after all.
//!
//! And what a YubiKey's own PIN may need: a PIN and PUK in place of the
//! factory ones, another PIN, a new PIN by way of the PUK, and, when all
//! is lost or to start over, a reset.
//!
//! These are the only commands of the app that write to a YubiKey. They
//! write what the core writes and nothing else: slot 9c, the PIN, PUK and
//! management key of a key that still has its factory ones, and a PIN on
//! request. The reset is the one that goes further: it wipes the whole
//! PIV application of the key, and nothing outside it.

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use time::OffsetDateTime;
use yca_core::device::{self, CaRole};
use yca_core::{
    Authority, CaKeyType, Error, NewCa, Store, YubiKeySigner, change_pin, finish_protecting,
    protect_yubikey, reset_piv, unblock_pin,
};
use zeroize::{Zeroize, Zeroizing};

use crate::adopt::keep_attestation;
use crate::issue::{Failure, TOUCH_EVENT, locate_ca, other};
use crate::{KeyLock, PkiView, pki_view, timestamp};

/// One YubiKey and the CA it is to get.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeySetup {
    serial: u32,
    /// Name of the CA to create; becomes its common name.
    name: String,
    /// The PIN of the key. For a key that still has its factory PIN, the
    /// PIN it is to get instead.
    pin: String,
    /// The PUK a key with its factory PIN is to get.
    new_puk: Option<String>,
    /// Destroy what slot 9c holds now and put the new CA there.
    replace: bool,
}

impl Drop for KeySetup {
    /// The PIN and the PUK go with the request. They are copied out of it
    /// into wiped buffers only.
    fn drop(&mut self) {
        self.pin.zeroize();
        if let Some(puk) = &mut self.new_puk {
            puk.zeroize();
        }
    }
}

/// A root CA that now exists on its YubiKey.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RootCreated {
    not_after: String,
}

/// Creates a root CA on a YubiKey: the key is generated inside it and
/// signs its own certificate, which waits for a touch.
#[tauri::command]
pub async fn create_root(app: AppHandle, key: KeySetup) -> Result<RootCreated, Failure> {
    tauri::async_runtime::spawn_blocking(move || root(&app, key))
        .await
        .map_err(other)?
}

fn root(app: &AppHandle, key: KeySetup) -> Result<RootCreated, Failure> {
    let lock = app.state::<KeyLock>();
    let _keys = lock.wait();

    let authority = make_root(app, &key)?;
    Ok(RootCreated {
        not_after: timestamp(authority.not_after()),
    })
}

fn make_root(app: &AppHandle, key: &KeySetup) -> Result<Authority<YubiKeySigner>, Failure> {
    let pin = ready_key(app, key)?;
    let (authority, _) = Authority::create_root_on_yubikey(
        key.serial,
        &pin,
        &new_ca(key),
        OffsetDateTime::now_utc(),
        // The new key signs its own certificate, and for that it wants a
        // touch: said when it starts to blink, not while it is being made.
        || {
            let _ = app.emit(TOUCH_EVENT, key.serial);
        },
    )?;
    Ok(authority)
}

/// What the window asks for when one YubiKey is to hold the whole
/// certificate authority.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RootAloneSetup {
    key: KeySetup,
    /// Where the workspace folder of the new CA goes.
    workspace_path: String,
}

/// Creates a root CA on a YubiKey and starts a workspace folder with
/// nothing but that root, which signs every certificate itself. For
/// someone who has one YubiKey, or wants to use only one.
#[tauri::command]
pub async fn create_root_alone(
    app: AppHandle,
    request: RootAloneSetup,
) -> Result<PkiView, Failure> {
    tauri::async_runtime::spawn_blocking(move || root_alone(&app, request))
        .await
        .map_err(other)?
}

fn root_alone(app: &AppHandle, request: RootAloneSetup) -> Result<PkiView, Failure> {
    let lock = app.state::<KeyLock>();
    let _keys = lock.wait();

    // Settled before anything is written to the YubiKey.
    if Store::exists(&request.workspace_path) {
        return Err(other(
            "this folder already is a workspace; choose another place",
        ));
    }
    Store::can_start_in(&request.workspace_path)?;
    let root = make_root(app, &request.key)?;

    let store = Store::create(
        &request.workspace_path,
        root.certificate_der(),
        request.key.serial,
    )
    .map_err(folder_failed)?;
    keep_attestation(&store, CaRole::Root, request.key.serial);
    pki_view(&store).map_err(other)
}

/// What the window asks for when the issuing CA is to be created.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuingSetup {
    /// The YubiKey with the root CA, which signs the new issuing CA.
    root_serial: u32,
    root_pin: String,
    key: KeySetup,
    /// Where the workspace folder of the new CA goes.
    workspace_path: String,
}

/// Creates the issuing CA on a second YubiKey, signed by the root CA on
/// the first, and starts the workspace folder that keeps track of both.
#[tauri::command]
pub async fn create_issuing(app: AppHandle, request: IssuingSetup) -> Result<PkiView, Failure> {
    tauri::async_runtime::spawn_blocking(move || issuing(&app, request))
        .await
        .map_err(other)?
}

fn issuing(app: &AppHandle, mut request: IssuingSetup) -> Result<PkiView, Failure> {
    // Wiped however this ends, also where it ends before the root is opened.
    let root_pin = Zeroizing::new(std::mem::take(&mut request.root_pin));
    let lock = app.state::<KeyLock>();
    let _keys = lock.wait();

    // Everything that can be wrong without writing comes first.
    if request.root_serial == request.key.serial {
        return Err(other("the root CA and the issuing CA need a YubiKey each"));
    }
    if Store::exists(&request.workspace_path) {
        return Err(other(
            "this folder already is a workspace; choose another place",
        ));
    }
    Store::can_start_in(&request.workspace_path)?;
    let root = Authority::open_on_yubikey(request.root_serial, &root_pin)?;
    if !root.is_root() {
        return Err(other(format!(
            "YubiKey {} does not hold a root CA",
            request.root_serial
        )));
    }

    let issuing = make_issuing(app, &root, request.root_serial, &request.key)?;

    let mut store = Store::create(
        &request.workspace_path,
        root.certificate_der(),
        request.root_serial,
    )
    .map_err(folder_failed)?;
    store
        .set_issuing(issuing.certificate_der(), request.key.serial)
        .map_err(folder_failed)?;
    keep_attestation(&store, CaRole::Root, request.root_serial);
    keep_attestation(&store, CaRole::Issuing, request.key.serial);
    pki_view(&store).map_err(other)
}

/// Creates an issuing CA on its YubiKey and has the root CA, on the
/// other one, sign it.
fn make_issuing(
    app: &AppHandle,
    root: &Authority<YubiKeySigner>,
    root_serial: u32,
    key: &KeySetup,
) -> Result<Authority<YubiKeySigner>, Failure> {
    // Whether the root can sign a CA of that name is settled before the
    // YubiKey of the new CA is given so much as a PIN.
    yca_core::issuing_ca_fits(root.certificate_der(), &key.name, OffsetDateTime::now_utc())?;
    let pin = ready_key(app, key)?;
    let (issuing, _) = Authority::create_issuing_on_yubikey(
        root,
        key.serial,
        &pin,
        &new_ca(key),
        OffsetDateTime::now_utc(),
        // The root signs the new CA, so it is the root's key that blinks
        // and wants the touch. Said only once it does: while the new key
        // is being made, the other YubiKey flickers, and a window that
        // asked for a touch by then would have that one touched.
        || {
            if root.key().touch_required() {
                let _ = app.emit(TOUCH_EVENT, root_serial);
            }
        },
    )
    .map_err(|e| match (e, root.key().take_last_error()) {
        // The new key exists by now; say why the root did not sign.
        (yca_core::Error::SetupInterrupted(_), Some(cause)) => {
            yca_core::Error::SetupInterrupted(Box::new(cause))
        }
        (e, _) => e,
    })?;
    Ok(issuing)
}

/// What the window asks for when an open workspace is to get a new issuing
/// CA: its first, where the root CA has signed everything so far, or one
/// in place of the issuing CA it has.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuingAddition {
    workspace_path: String,
    /// The root CA the wizard showed as the one that signs: the SHA-256
    /// fingerprint of its certificate.
    root: String,
    /// PIN of the YubiKey with that root CA.
    root_pin: String,
    key: KeySetup,
    /// The issuing CA the wizard showed as the one to be replaced, by the
    /// SHA-256 fingerprint of its certificate; none where the workspace
    /// has no issuing CA yet. Named outright, so that a window that is
    /// behind the folder cannot replace, or have revoked, an issuing CA
    /// other than the one the person saw.
    #[serde(default)]
    replacing: Option<String>,
    /// Have the root CA revoke the replaced issuing CA: for a YubiKey that
    /// was stolen rather than lost or broken.
    #[serde(default)]
    revoke_replaced: bool,
}

/// Creates an issuing CA on another YubiKey, signed by the root CA of an
/// existing workspace, and enters it there: as the first issuing CA of a
/// workspace whose root signed everything so far, or in place of the one
/// it has. From then on the new issuing CA signs from day to day; what was
/// issued before stays valid.
#[tauri::command]
pub async fn add_issuing(app: AppHandle, request: IssuingAddition) -> Result<PkiView, Failure> {
    tauri::async_runtime::spawn_blocking(move || added_issuing(&app, request))
        .await
        .map_err(other)?
}

fn added_issuing(app: &AppHandle, mut request: IssuingAddition) -> Result<PkiView, Failure> {
    // Wiped however this ends, also where it ends before the root is opened.
    let root_pin = Zeroizing::new(std::mem::take(&mut request.root_pin));
    let lock = app.state::<KeyLock>();
    let _keys = lock.wait();

    // Everything that can be wrong without writing comes first.
    let mut store = Store::open(&request.workspace_path)?;
    let current = match store.ca(CaRole::Issuing) {
        Some(_) => Some(store.ca_fingerprints(CaRole::Issuing)?.sha256),
        None => None,
    };
    match (&current, &request.replacing) {
        (Some(_), None) => return Err(other("this workspace already has an issuing CA")),
        (None, Some(_)) => return Err(other("this workspace has no issuing CA to replace")),
        // Before a key is made for the new one. It is asked once more
        // when the new CA is entered, by which time minutes may have
        // passed at the YubiKeys.
        (Some(now), Some(shown)) if now != shown => {
            return Err(other(
                "the issuing CA of this workspace is not the one that was shown: another \
                 program changed the workspace. Close this and look at it again",
            ));
        }
        _ => {}
    }
    let root_serial = store
        .ca(CaRole::Root)
        .ok_or_else(|| other("the workspace folder has no root CA"))?
        .yubikey;
    let new_serial = request.key.serial;
    if root_serial == new_serial {
        return Err(other(
            "the issuing CA needs a YubiKey of its own, not the one with the root CA",
        ));
    }
    // Two PINs are asked for here, so a refused one names its YubiKey.
    // Opened without a word to the window: the root signs last, once the
    // new key is made, and only then wants its touch.
    let root = locate_ca(&store, CaRole::Root, &request.root)
        .and_then(|key| key.open(root_pin))
        .map_err(|failure| failure.on_key(root_serial))?;

    let issuing = make_issuing(app, &root, root_serial, &request.key)
        .map_err(|failure| failure.on_key(new_serial))?;

    let replaced = store
        .set_issuing_in_place_of(
            issuing.certificate_der(),
            new_serial,
            request.replacing.as_deref(),
        )
        .map_err(|e| {
            other(if request.replacing.is_some() {
                format!(
                    "the issuing CA was created on its YubiKey, but could not be entered into \
                     the workspace: {e}"
                )
            } else {
                // The sidebar offers a connected issuing CA of this root
                // to a workspace that has none, and another program may
                // have given it one meanwhile.
                format!(
                    "the issuing CA was created on its YubiKey, but could not be entered into \
                     the workspace: {e}. Cancel; while the workspace has no issuing CA, the \
                     sidebar offers to use this one"
                )
            })
        })?;
    keep_attestation(&store, CaRole::Issuing, new_serial);
    // The one that was replaced, which is the one the wizard showed: not
    // whichever CA was retired last.
    if request.revoke_replaced
        && let Some(old) = replaced
    {
        store
            .revoke_retired(&old.serial, OffsetDateTime::now_utc())
            .map_err(|e| {
                other(format!(
                    "the new issuing CA is in place, but the old one could not be marked as \
                     revoked: {e}"
                ))
            })?;
    }
    pki_view(&store).map_err(other)
}

/// What the window asks for when a YubiKey is to get a PIN of its own.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Protection {
    serial: u32,
    new_pin: String,
    new_puk: String,
}

/// What protecting a YubiKey changed besides its PIN.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectedView {
    /// The PUK is the one that was typed. Not where another tool, or an
    /// attempt that did not get as far as the PIN, changed it before.
    puk_changed: bool,
    /// The serial number of the YubiKey, for the wizard to tell which.
    serial: u32,
}

/// Said to the wizard the moment a new YubiKey has the PIN and PUK typed
/// for it: whatever fails after that, they are on the key, and the next
/// attempt cannot choose them again.
pub(crate) const PROTECTED_EVENT: &str = "yca://protected";

/// Replaces the factory PIN and PUK of a YubiKey with the user's own, and
/// its factory management key with a random one kept on the key behind
/// the PIN. Keys and certificates are left alone: a CA that is there keeps
/// working, with the new PIN.
#[tauri::command]
pub async fn protect_key(app: AppHandle, request: Protection) -> Result<ProtectedView, Failure> {
    tauri::async_runtime::spawn_blocking(move || {
        let lock = app.state::<KeyLock>();
        let _keys = lock.wait();
        let pin = Zeroizing::new(request.new_pin);
        let puk = Zeroizing::new(request.new_puk);
        let changed = protect_yubikey(request.serial, &pin, &puk)?;
        Ok(ProtectedView {
            puk_changed: changed.puk_changed,
            serial: request.serial,
        })
    })
    .await
    .map_err(other)?
}

/// What the window asks for when a YubiKey that has a PIN of its own is to
/// lose what is left of its factory state.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Completion {
    serial: u32,
    /// The PIN the key has.
    pin: String,
    /// The PUK it is to get, where the one it has is the factory one.
    #[serde(default)]
    new_puk: Option<String>,
}

/// Gives a YubiKey that has a PIN of its own a PUK of its own as well,
/// and a random management key kept on the key behind the PIN, whichever
/// of the two is still the factory one. Keys and certificates are left
/// alone. A wrong PIN costs one of the key's attempts, and is not tried
/// with its last.
#[tauri::command]
pub async fn finish_protecting_key(app: AppHandle, request: Completion) -> Result<(), Failure> {
    tauri::async_runtime::spawn_blocking(move || {
        let lock = app.state::<KeyLock>();
        let _keys = lock.wait();
        let pin = Zeroizing::new(request.pin);
        let puk = request.new_puk.map(Zeroizing::new);
        let found = device::list_devices()?;
        let device = found
            .usable
            .iter()
            .find(|device| device.serial == request.serial)
            .ok_or_else(|| other(format!("YubiKey {} is not connected", request.serial)))?;
        match device.pin_attempts_left {
            0 => return Err(Failure::PinLocked { serial: None }),
            1 => return Err(Failure::LastAttempt { serial: None }),
            _ => {}
        }
        finish_protecting(request.serial, &pin, puk.as_deref().map(String::as_str))?;
        Ok(())
    })
    .await
    .map_err(other)?
}

/// What the window asks for when a YubiKey's PIN is to be changed.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinChange {
    serial: u32,
    current_pin: String,
    new_pin: String,
}

/// Changes the PIN of a YubiKey; the CA on it keeps working, with the
/// new one. A wrong current PIN costs one of the key's attempts.
#[tauri::command]
pub async fn change_key_pin(app: AppHandle, request: PinChange) -> Result<(), Failure> {
    with_keys(app, move || {
        let current = Zeroizing::new(request.current_pin);
        let new = Zeroizing::new(request.new_pin);
        change_pin(request.serial, &current, &new)
    })
    .await
}

/// What the window asks for when a PIN is to be set anew with the PUK.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinUnblock {
    serial: u32,
    puk: String,
    new_pin: String,
}

/// Sets a new PIN with the PUK, for a PIN that is forgotten or locked. A
/// wrong PUK costs one of the PUK's attempts.
#[tauri::command]
pub async fn unblock_key_pin(app: AppHandle, request: PinUnblock) -> Result<(), Failure> {
    with_keys(app, move || {
        let puk = Zeroizing::new(request.puk);
        let new = Zeroizing::new(request.new_pin);
        unblock_pin(request.serial, &puk, &new)
    })
    .await
}

/// Resets the PIV application of a YubiKey to its factory state: every
/// PIV key and certificate on it is destroyed, the CA included. Needs
/// neither PIN nor PUK; the window has its user type the serial number.
#[tauri::command]
pub async fn reset_key(app: AppHandle, serial: u32) -> Result<(), Failure> {
    with_keys(app, move || reset_piv(serial)).await
}

/// What a reset of a YubiKey destroys beyond what the look at the keys
/// tells: keys without a certificate and certificates that cannot be read,
/// in the slots other than 9c.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetInventory {
    keys: Vec<String>,
    certificates: Vec<String>,
    /// Whether the YubiKey could say which slots hold a key: firmware
    /// older than 5.3 cannot.
    keys_told: bool,
}

/// Asked for once, as a reset is put to its user, so that the question
/// comes up whole. Reads only. Not waited for: while something else talks
/// to the YubiKeys, `None`, and the question says what it knows.
#[tauri::command(async)]
pub fn reset_inventory(
    lock: tauri::State<'_, KeyLock>,
    serial: u32,
) -> Result<Option<ResetInventory>, String> {
    // The window's own look at the keys has them for a moment every few
    // seconds. That is waited out, briefly; a signature is not.
    let started = std::time::Instant::now();
    let _idle = loop {
        if let Some(idle) = lock.now() {
            break idle;
        }
        if started.elapsed() > std::time::Duration::from_secs(2) {
            return Ok(None);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let found = device::unlisted_contents_unless_busy(serial).map_err(|e| e.to_string())?;
    Ok(found.map(|unlisted| ResetInventory {
        keys: unlisted.keys,
        certificates: unlisted.certificates,
        keys_told: unlisted.keys_told,
    }))
}

/// Runs something that talks to a YubiKey while nothing else does, and
/// off the thread the window lives on.
async fn with_keys(
    app: AppHandle,
    work: impl FnOnce() -> Result<(), Error> + Send + 'static,
) -> Result<(), Failure> {
    tauri::async_runtime::spawn_blocking(move || {
        let lock = app.state::<KeyLock>();
        let _keys = lock.wait();
        Ok(work()?)
    })
    .await
    .map_err(other)?
}

/// The CA is on its YubiKey by now and only the folder is missing. That
/// is not a setup to run again: the start screen makes a workspace from
/// the CAs the connected YubiKeys hold.
fn folder_failed(error: yca_core::Error) -> Failure {
    other(format!(
        "the CA was created on its YubiKey, but the workspace folder could not be made: {error}. \
         Cancel, then choose Start from connected YubiKeys… (under Switch, where a workspace is \
         open): they hold the new CA"
    ))
}

/// Makes sure the YubiKey is connected and fit to get a CA, gives a key
/// that still has its factory PIN the PIN and PUK chosen for it, and
/// returns the PIN to go on with.
fn ready_key(app: &AppHandle, key: &KeySetup) -> Result<Zeroizing<String>, Failure> {
    let pin = Zeroizing::new(key.pin.clone());
    let found = device::list_devices()?;
    let device = found
        .usable
        .iter()
        .find(|device| device.serial == key.serial)
        .ok_or_else(|| other(format!("YubiKey {} is not connected", key.serial)))?;

    if device.factory.pin == Some(true) {
        // A CA behind the PIN every YubiKey ships with protects nothing.
        let puk = key
            .new_puk
            .as_deref()
            .ok_or_else(|| other("a new YubiKey needs a PUK as well as a PIN"))?;
        let changed = protect_yubikey(key.serial, &pin, puk)?;
        let _ = app.emit(
            PROTECTED_EVENT,
            ProtectedView {
                puk_changed: changed.puk_changed,
                serial: key.serial,
            },
        );
    } else {
        // A PIN of its own over the PUK every YubiKey ships with: said
        // before the PIN is used, as the CA would be refused after it.
        if device.factory.puk == Some(true) || device.factory.management_key == Some(true) {
            return Err(Error::FactoryPukOrKey.into());
        }
        match device.pin_attempts_left {
            0 => return Err(Failure::PinLocked { serial: None }),
            1 => return Err(Failure::LastAttempt { serial: None }),
            _ => {}
        }
    }
    Ok(pin)
}

fn new_ca(key: &KeySetup) -> NewCa<'_> {
    NewCa {
        name: key.name.trim(),
        key_type: CaKeyType::default(),
        replace_existing: key.replace,
    }
}
