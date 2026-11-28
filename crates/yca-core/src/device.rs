//! Discovery of connected YubiKeys.
//!
//! Everything here only reads from the device and needs no PIN. Nothing in
//! this module can change a PIN, generate a key or overwrite a slot.

use std::fmt;

use der::Encode;
use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PublicKeyData, SignatureAlgorithm};
use time::OffsetDateTime;
use x509_parser::prelude::{FromDer, X509Certificate};
use yubikey::piv::{self, AlgorithmId, Key, ManagementSlotId, Origin, SlotAlgorithmId, SlotId};
use yubikey::reader::Context;
use yubikey::{PinPolicy, TouchPolicy, YubiKey};

use crate::authority::signs_certificates;
use crate::{Error, Turn};

/// The PIV slot yca keeps a CA key in: 9c, "Digital Signature".
pub(crate) const CA_SLOT: SlotId = SlotId::Signature;

/// A connected YubiKey with a usable PIV application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Serial number printed on the key; tells the root key from the
    /// issuing key.
    pub serial: u32,
    /// Firmware version as (major, minor, patch).
    pub firmware: (u8, u8, u8),
    /// Name of the PC/SC reader the key shows up as.
    pub reader: String,
    /// How many wrong PINs the key still tolerates before it locks.
    pub pin_attempts_left: u8,
    /// Which of the key's credentials are still the ones every YubiKey
    /// leaves the factory with.
    pub factory: FactoryCredentials,
    /// PIV slots that already hold a certificate.
    pub occupied_slots: Vec<OccupiedSlot>,
    /// Slot 9c holds a key and no certificate: what a CA that was not
    /// finished leaves behind, or a key some other tool made there.
    /// Firmware older than 5.3 cannot tell, and then this is `false`.
    pub key_without_certificate: bool,
    /// Whether the YubiKey says what is in its slots and whether its PIN
    /// is still the factory one, which firmware 5.3 and newer does. One
    /// that does not is neither given a CA nor signed with: it may hold a
    /// key nobody is told about, behind the PIN every YubiKey ships with.
    pub describes_its_keys: bool,
    /// The CA held in slot 9c, if there is one.
    pub ca: Option<StoredCa>,
}

impl Device {
    /// RSA 3072 and 4096 keys need firmware 5.7 or newer; older keys stop
    /// at RSA 2048.
    pub fn supports_large_rsa(&self) -> bool {
        self.firmware >= (5, 7, 0)
    }

    /// Refuses a YubiKey whose firmware does not say what is in its
    /// slots, before a CA on it is taken over or anything is written to
    /// it.
    pub fn require_new_enough(&self) -> Result<(), Error> {
        if self.describes_its_keys {
            Ok(())
        } else {
            Err(Error::Device(FIRMWARE_TOO_OLD.to_owned()))
        }
    }

    /// Whether the slot yca uses for a CA key (9c) already holds something:
    /// a certificate, or a key that never got one. Setting up a new CA on
    /// such a key would overwrite it.
    pub fn signature_slot_in_use(&self) -> bool {
        self.key_without_certificate || self.signature_slot_holds_certificate()
    }

    /// Whether slot 9c holds a certificate, of a CA or of anything else.
    pub fn signature_slot_holds_certificate(&self) -> bool {
        self.occupied_slots
            .iter()
            .any(|slot| slot.is_signature_slot)
    }
}

/// Whether a YubiKey still has the PIN, PUK and management key it was
/// made with. Those are public knowledge, so a key in this state protects
/// nothing. `None` means the firmware (older than 5.3) cannot tell.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FactoryCredentials {
    /// The PIN is the factory one.
    pub pin: Option<bool>,
    /// The PUK is the factory one.
    pub puk: Option<bool>,
    /// The management key is the factory one.
    pub management_key: Option<bool>,
}

impl FactoryCredentials {
    /// Whether anything is known to still be at its factory value.
    pub fn any(&self) -> bool {
        [self.pin, self.puk, self.management_key].contains(&Some(true))
    }

    pub(crate) fn read(yubikey: &mut YubiKey) -> Self {
        let mut is_factory = |slot| {
            piv::metadata(yubikey, SlotId::Management(slot))
                .ok()
                .and_then(|metadata| metadata.default)
        };
        Self {
            pin: is_factory(ManagementSlotId::Pin),
            puk: is_factory(ManagementSlotId::Puk),
            management_key: is_factory(ManagementSlotId::Management),
        }
    }
}

/// A PIV slot that holds a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OccupiedSlot {
    /// Slot name as used by Yubico's tools, for example `9c`.
    pub slot: String,
    /// Whether this is slot 9c, the one yca uses for a CA key.
    pub is_signature_slot: bool,
    /// Subject of the certificate stored in the slot.
    pub subject: String,
    /// Issuer of the certificate stored in the slot.
    pub issuer: String,
    /// Whether the certificate could be read. One that cannot, such as one
    /// stored compressed, has no subject or issuer here.
    pub readable: bool,
}

/// Which of the two CAs a YubiKey holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaRole {
    /// The self-signed root, normally kept in a safe.
    Root,
    /// The CA signed by the root that issues everyday certificates.
    Issuing,
}

impl fmt::Display for CaRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CaRole::Root => "root CA",
            CaRole::Issuing => "issuing CA",
        })
    }
}

/// A CA whose certificate and key live in slot 9c of a YubiKey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCa {
    /// Subject of the CA certificate.
    pub subject: String,
    /// Root or issuing CA.
    pub role: CaRole,
    /// When the CA certificate expires.
    pub not_after: OffsetDateTime,
    /// The CA certificate itself.
    pub certificate_der: Vec<u8>,
    /// Facts about the private key, as reported by the YubiKey. Firmware
    /// older than 5.3 cannot report them.
    pub key: Option<CaKeyInfo>,
}

impl StoredCa {
    /// Whether the CA with the certificate `root_certificate_der` signed
    /// this one, which makes this the issuing CA of that root's PKI. A
    /// root CA is signed by nothing but itself, so for a root this is
    /// always `false`.
    pub fn is_signed_by(&self, root_certificate_der: &[u8]) -> bool {
        if self.role != CaRole::Issuing {
            return false;
        }
        let (Ok((_, own)), Ok((_, root))) = (
            X509Certificate::from_der(&self.certificate_der),
            X509Certificate::from_der(root_certificate_der),
        ) else {
            return false;
        };
        own.verify_signature(Some(root.public_key())).is_ok()
    }
}

/// What the YubiKey reports about the key in slot 9c.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaKeyInfo {
    /// Key type, for example `ECC P-384`.
    pub algorithm: &'static str,
    /// `Some(true)` if the key was generated inside the YubiKey and so has
    /// never existed anywhere else; `Some(false)` if it was imported.
    pub generated_on_device: Option<bool>,
    /// Whether every signature needs the PIN.
    pub pin_for_every_signature: bool,
    /// Whether signing needs a touch.
    pub touch_required: bool,
    /// Whether every signature needs a touch of its own. A key made by
    /// yca does. One that another tool made may want none, or remember
    /// a touch for a while and sign again within it.
    pub touch_every_time: bool,
    /// Whether the key in the slot is the one the CA certificate names. If
    /// it is not, the slot was only half overwritten at some point and
    /// nothing signed with it would validate.
    pub matches_certificate: bool,
}

/// A smart card reader that is present but could not be opened as a
/// YubiKey with PIV, for example a FIDO-only Security Key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnusableReader {
    /// Name of the PC/SC reader.
    pub reader: String,
    /// Why it could not be used.
    pub reason: String,
}

/// What is plugged in right now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Devices {
    /// YubiKeys yca can work with.
    pub usable: Vec<Device>,
    /// Readers that are present but not usable.
    pub unusable: Vec<UnusableReader>,
}

impl Devices {
    /// Picks the YubiKey to sign with.
    ///
    /// Without a serial number this is the one connected key holding a CA
    /// of the wanted role, so with both keys plugged in everyday issuing
    /// still goes to the issuing CA. A serial number names the key
    /// explicitly; it must then hold a CA of that role.
    pub fn select_ca(&self, role: CaRole, serial: Option<u32>) -> Result<&Device, Error> {
        let has_role = |device: &&Device| device.ca.as_ref().is_some_and(|ca| ca.role == role);

        if let Some(serial) = serial {
            let device = self
                .usable
                .iter()
                .find(|device| device.serial == serial)
                .ok_or_else(|| Error::Device(format!("YubiKey {serial} is not connected")))?;
            return Some(device).filter(has_role).ok_or_else(|| {
                Error::Device(format!("YubiKey {serial} does not hold the {role}"))
            });
        }

        let mut matching = self.usable.iter().filter(has_role);
        match (matching.next(), matching.next()) {
            (Some(device), None) => Ok(device),
            (None, _) => Err(Error::Device(format!(
                "no connected YubiKey holds the {role}"
            ))),
            (Some(_), Some(_)) => Err(Error::Device(format!(
                "more than one connected YubiKey holds a {role}; pick one by serial number"
            ))),
        }
    }
}

/// Lists connected YubiKeys without changing anything on them. Waits
/// for another program that is talking to them: a look in the middle of
/// its work would spoil it.
pub fn list_devices() -> Result<Devices, Error> {
    let _turn = Turn::wait()?;
    look()
}

/// Lists connected YubiKeys if no other program is talking to them at
/// this moment, and says `None` if one is: for whoever looks every few
/// seconds anyway and can keep what it saw the last time.
pub fn list_devices_unless_busy() -> Result<Option<Devices>, Error> {
    match Turn::now() {
        Some(_turn) => look().map(Some),
        None => Ok(None),
    }
}

/// What is connected. The caller has the turn at the YubiKeys.
fn look() -> Result<Devices, Error> {
    let mut context = match Context::open() {
        Ok(context) => context,
        // PC/SC reports "no readers" as an error rather than an empty list.
        Err(e) if is_no_readers(&e) => return Ok(Devices::default()),
        Err(e) => return Err(device_error(e)),
    };
    let readers = match context.iter() {
        Ok(readers) => readers,
        Err(e) if is_no_readers(&e) => return Ok(Devices::default()),
        Err(e) => return Err(device_error(e)),
    };

    let mut devices = Devices::default();
    for reader in readers {
        let name = reader.name().into_owned();
        let mut yubikey = match reader.open() {
            Ok(yubikey) => yubikey,
            Err(e) => {
                devices.unusable.push(UnusableReader {
                    reader: name,
                    reason: e.to_string(),
                });
                continue;
            }
        };
        let described = describe(&mut yubikey, name.clone());
        release(yubikey);
        take_in(&mut devices, name, described);
    }
    Ok(devices)
}

/// Puts a YubiKey that was looked at among the others: as one to use, or,
/// if it could not be described, as one that cannot be used, and why.
/// One odd YubiKey does not take the whole list down with it, and with
/// it every signature with any other YubiKey.
fn take_in(devices: &mut Devices, reader: String, described: Result<Device, Error>) {
    match described {
        Ok(device) => devices.usable.push(device),
        Err(error) => devices.unusable.push(UnusableReader {
            reader,
            reason: error.to_string(),
        }),
    }
}

/// Lets go of a YubiKey that was only looked at.
///
/// A connection that is simply dropped resets the card, and that cuts off
/// every other connection to the same YubiKey: a root CA that was opened
/// with its PIN and is about to sign would find its card "reset" and
/// refuse. Looking must not do that, so the card is left as it is.
pub(crate) fn release(yubikey: YubiKey) {
    let _ = yubikey.disconnect(pcsc::Disposition::LeaveCard);
}

/// What one connected YubiKey holds. Reads only.
fn describe(yubikey: &mut YubiKey, reader: String) -> Result<Device, Error> {
    let version = yubikey.version();
    let keys: Vec<Key> = Key::list(yubikey)
        .map_err(device_error)?
        .into_iter()
        .filter(|key| is_slot(key.slot()))
        .collect();
    let mut occupied_slots: Vec<OccupiedSlot> = keys
        .iter()
        .map(|key| OccupiedSlot {
            slot: slot_name(key.slot()),
            is_signature_slot: key.slot() == CA_SLOT,
            subject: key.certificate().subject(),
            issuer: key.certificate().issuer(),
            readable: true,
        })
        .collect();
    // A certificate the library cannot read, a compressed one for example,
    // is left out of its list as if the slot were empty. In slot 9c that
    // would be taken for room for a CA, or for a key that lost its
    // certificate.
    if !keys.iter().any(|key| key.slot() == CA_SLOT)
        && yubikey
            .fetch_object(object_id(CA_SLOT))
            .is_ok_and(|object| !object.is_empty())
    {
        occupied_slots.push(OccupiedSlot {
            slot: slot_name(CA_SLOT),
            is_signature_slot: true,
            subject: String::new(),
            issuer: String::new(),
            readable: false,
        });
    }

    let ca = match keys.iter().find(|key| key.slot() == CA_SLOT) {
        Some(key) => {
            let der = key
                .certificate()
                .cert
                .to_der()
                .map_err(|e| Error::Parse(format!("certificate in slot 9c: {e}")))?;
            stored_ca(der, yubikey)?
        }
        None => None,
    };
    // A key that was made for a CA and never got its certificate is in no
    // list of certificates, and still in the way of the next CA.
    let in_slot = key_in_slot(yubikey);
    let key_without_certificate =
        !occupied_slots.iter().any(|slot| slot.is_signature_slot) && in_slot == KeyInSlot::Yes;
    let pin_attempts_left = yubikey.get_pin_retries().map_err(device_error)?;
    let factory = FactoryCredentials::read(yubikey);

    Ok(Device {
        serial: yubikey.serial().into(),
        firmware: (version.major, version.minor, version.patch),
        reader,
        pin_attempts_left,
        factory,
        occupied_slots,
        key_without_certificate,
        describes_its_keys: in_slot != KeyInSlot::Untold,
        ca,
    })
}

/// Whether something the library lists among the slots is one. Its list
/// also holds three objects of its own, under the names of the PIN, the
/// PUK and the management key, and one of them is the certificate of slot
/// 9d again: taken for slots, they named slots that do not exist, and 9d
/// twice.
fn is_slot(slot: SlotId) -> bool {
    !matches!(slot, SlotId::Management(_))
}

/// The number of the data object that holds the certificate of a slot,
/// as NIST SP 800-73 gives it.
pub(crate) fn object_id(slot: SlotId) -> u32 {
    match slot {
        SlotId::Authentication => 0x005f_c105,
        SlotId::Signature => 0x005f_c10a,
        SlotId::KeyManagement => 0x005f_c10b,
        SlotId::CardAuthentication => 0x005f_c101,
        SlotId::Attestation => 0x005f_ff01,
        SlotId::Retired(retired) => 0x005f_c10d + u32::from(u8::from(retired) - 0x82),
        // Not slots, and never asked for here.
        SlotId::Management(_) => 0,
    }
}

/// What a reset destroys that a [`Device`] does not tell of: keys without
/// a certificate, and certificates that cannot be read, in the slots other
/// than 9c (which it tells of) and f9 (which a reset leaves).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Unlisted {
    /// Slots that hold a key and no certificate.
    pub keys: Vec<String>,
    /// Slots that hold a certificate the library cannot read.
    pub certificates: Vec<String>,
    /// Whether the YubiKey could say which slots hold a key. Firmware
    /// older than 5.3 cannot.
    pub keys_told: bool,
}

/// Asks every slot of a YubiKey what it holds that a [`Device`] leaves
/// out. That takes a moment, so it is for a reset that is about to destroy
/// it, not for every look at the keys. Reads only.
pub fn unlisted_contents(serial: u32) -> Result<Unlisted, Error> {
    let _turn = Turn::wait()?;
    unlisted_on(serial)
}

/// The same, unless another program is talking to the YubiKeys at this
/// moment: `None` then, for a window that must not wait for it.
pub fn unlisted_contents_unless_busy(serial: u32) -> Result<Option<Unlisted>, Error> {
    match Turn::now() {
        Some(_turn) => unlisted_on(serial).map(Some),
        None => Ok(None),
    }
}

/// The caller has the turn at the YubiKeys.
fn unlisted_on(serial: u32) -> Result<Unlisted, Error> {
    let mut yubikey = crate::signer::open_device(serial)?;
    let found = unlisted_in(&mut yubikey);
    release(yubikey);
    found
}

fn unlisted_in(yubikey: &mut YubiKey) -> Result<Unlisted, Error> {
    let listed: Vec<SlotId> = Key::list(yubikey)
        .map_err(device_error)?
        .iter()
        .map(Key::slot)
        .collect();
    let mut unlisted = Unlisted {
        keys_told: true,
        ..Unlisted::default()
    };
    for slot in piv::SLOTS.into_iter().filter(|slot| is_slot(*slot)) {
        if slot == SlotId::Attestation || slot == CA_SLOT {
            continue;
        }
        if listed.contains(&slot) {
            continue;
        }
        // A certificate that cannot be read is named for it, and the key
        // behind it goes with it: a slot is named once.
        if yubikey
            .fetch_object(object_id(slot))
            .is_ok_and(|object| !object.is_empty())
        {
            unlisted.certificates.push(slot_name(slot));
            continue;
        }
        if !unlisted.keys_told {
            continue;
        }
        // Firmware older than 5.3 does not know the question; then no
        // slot is asked again.
        match piv::metadata(yubikey, slot) {
            Ok(_) => unlisted.keys.push(slot_name(slot)),
            Err(yubikey::Error::NotFound) => {}
            Err(_) => unlisted.keys_told = false,
        }
    }
    Ok(unlisted)
}

/// What is said to someone whose YubiKey cannot describe its keys.
pub(crate) const FIRMWARE_TOO_OLD: &str = "this YubiKey's firmware is too old to describe its \
                                           keys (5.3 or newer is needed)";

/// What a YubiKey answers when asked whether slot 9c holds a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyInSlot {
    Yes,
    No,
    /// It did not say. Firmware older than 5.3 has no answer to the
    /// question, and no answer is not a no: the slot may hold a key all
    /// the same.
    Untold,
}

/// Asks whether slot 9c holds a key, with a certificate or without. Needs
/// no PIN.
pub(crate) fn key_in_slot(yubikey: &mut YubiKey) -> KeyInSlot {
    match piv::metadata(yubikey, CA_SLOT) {
        Ok(_) => KeyInSlot::Yes,
        Err(yubikey::Error::NotFound) => KeyInSlot::No,
        Err(_) => KeyInSlot::Untold,
    }
}

/// Describes the certificate in slot 9c, or `None` if it is not a CA
/// certificate.
fn stored_ca(certificate_der: Vec<u8>, yubikey: &mut YubiKey) -> Result<Option<StoredCa>, Error> {
    let (_, cert) = X509Certificate::from_der(&certificate_der)
        .map_err(|e| Error::Parse(format!("certificate in slot 9c: {e}")))?;
    // Marked as a CA's, and not kept from signing certificates by its key
    // usage: one that is, is a CA in name only, and nothing to sign with.
    if !signs_certificates(&cert)? {
        return Ok(None);
    }

    let role = if cert.subject().as_raw() == cert.issuer().as_raw() {
        CaRole::Root
    } else {
        CaRole::Issuing
    };
    let subject = cert.subject().to_string();
    let not_after = cert.validity().not_after.to_datetime();
    let key = match read_slot_key(yubikey) {
        Ok(key) => {
            let public_key = cert.public_key();
            Some(key.info(public_key.raw, public_key.subject_public_key.data.as_ref()))
        }
        Err(SlotKeyError::NotReported) => None,
        Err(SlotKeyError::Other(e)) => return Err(e),
    };

    Ok(Some(StoredCa {
        subject,
        role,
        not_after,
        certificate_der,
        key,
    }))
}

/// The key in slot 9c as the YubiKey describes it.
pub(crate) struct SlotKey {
    pub(crate) algorithm: AlgorithmId,
    /// The public key as it appears inside a SubjectPublicKeyInfo.
    pub(crate) public_key: Vec<u8>,
    pub(crate) touch_required: bool,
    touch_every_time: bool,
    pin_for_every_signature: bool,
    generated_on_device: Option<bool>,
}

impl SlotKey {
    /// A key yca has just generated in slot 9c, which always asks for the
    /// PIN and a touch.
    pub(crate) fn generated(algorithm: AlgorithmId, public_key: Vec<u8>) -> Self {
        Self {
            algorithm,
            public_key,
            touch_required: true,
            touch_every_time: true,
            pin_for_every_signature: true,
            generated_on_device: Some(true),
        }
    }

    /// The signature algorithm yca uses with this key, or `None` for a key
    /// type it cannot sign with yet.
    pub(crate) fn signature_algorithm(&self) -> Option<&'static SignatureAlgorithm> {
        match self.algorithm {
            AlgorithmId::EccP256 => Some(&PKCS_ECDSA_P256_SHA256),
            AlgorithmId::EccP384 => Some(&PKCS_ECDSA_P384_SHA384),
            // A CA key of another kind can be looked at but not used.
            _ => None,
        }
    }

    /// `certificate_spki` is the certificate's whole SubjectPublicKeyInfo,
    /// `certificate_key` just the key inside it.
    fn info(&self, certificate_spki: &[u8], certificate_key: &[u8]) -> CaKeyInfo {
        let matches_certificate = match self.signature_algorithm() {
            // The same comparison `Authority::load` makes.
            Some(algorithm) => {
                let slot = SlotPublicKey {
                    key: &self.public_key,
                    algorithm,
                };
                slot.subject_public_key_info() == certificate_spki
            }
            None => self.public_key == certificate_key,
        };
        CaKeyInfo {
            algorithm: algorithm_name(self.algorithm),
            generated_on_device: self.generated_on_device,
            pin_for_every_signature: self.pin_for_every_signature,
            touch_required: self.touch_required,
            touch_every_time: self.touch_every_time,
            matches_certificate,
        }
    }
}

struct SlotPublicKey<'a> {
    key: &'a [u8],
    algorithm: &'static SignatureAlgorithm,
}

impl PublicKeyData for SlotPublicKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.key
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.algorithm
    }
}

pub(crate) enum SlotKeyError {
    /// The firmware is too old to describe its keys.
    NotReported,
    Other(Error),
}

/// Asks the YubiKey about the key in slot 9c. Needs no PIN.
pub(crate) fn read_slot_key(yubikey: &mut YubiKey) -> Result<SlotKey, SlotKeyError> {
    let metadata = match piv::metadata(yubikey, CA_SLOT) {
        Ok(metadata) => metadata,
        Err(yubikey::Error::NotSupported) => return Err(SlotKeyError::NotReported),
        // Asked where a certificate says there is a CA.
        Err(yubikey::Error::NotFound) => {
            return Err(SlotKeyError::Other(Error::Device(
                "slot 9c holds the certificate of a CA, but no key".to_owned(),
            )));
        }
        Err(e) => return Err(SlotKeyError::Other(device_error(e))),
    };
    let SlotAlgorithmId::Asymmetric(algorithm) = metadata.algorithm else {
        return Err(SlotKeyError::Other(Error::Device(
            "slot 9c does not hold a signing key".to_owned(),
        )));
    };
    let public_key = metadata
        .public
        .ok_or(SlotKeyError::NotReported)?
        .subject_public_key
        .raw_bytes()
        .to_vec();
    let (pin_policy, touch_policy) = metadata.policy.ok_or(SlotKeyError::NotReported)?;

    Ok(SlotKey {
        algorithm,
        public_key,
        touch_required: touch_policy != TouchPolicy::Never,
        // Nothing but "always" is a touch for every signature: a key that
        // remembers a touch signs again without one.
        touch_every_time: touch_policy == TouchPolicy::Always,
        pin_for_every_signature: pin_policy == PinPolicy::Always,
        generated_on_device: metadata.origin.map(|origin| origin == Origin::Generated),
    })
}

pub(crate) fn algorithm_name(algorithm: AlgorithmId) -> &'static str {
    match algorithm {
        AlgorithmId::Rsa1024 => "RSA 1024",
        AlgorithmId::Rsa2048 => "RSA 2048",
        AlgorithmId::Rsa3072 => "RSA 3072",
        AlgorithmId::Rsa4096 => "RSA 4096",
        AlgorithmId::EccP256 => "ECC P-256",
        AlgorithmId::EccP384 => "ECC P-384",
        AlgorithmId::Ed25519 => "Ed25519",
        _ => "of a kind yca does not know",
    }
}

pub(crate) fn device_error(error: yubikey::Error) -> Error {
    match error {
        yubikey::Error::WrongPin { tries } => Error::WrongPin {
            attempts_left: tries,
        },
        yubikey::Error::PinLocked => Error::PinLocked,
        other => Error::Device(other.to_string()),
    }
}

fn is_no_readers(error: &yubikey::Error) -> bool {
    matches!(
        error,
        yubikey::Error::PcscError {
            inner: Some(pcsc::Error::NoReadersAvailable)
        }
    )
}

fn slot_name(slot: SlotId) -> String {
    format!("{:02x}", u8::from(slot))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_slot_is_named_once_with_a_certificate_of_its_own() {
        let slots: Vec<SlotId> = piv::SLOTS
            .into_iter()
            .filter(|slot| is_slot(*slot))
            .collect();
        let mut names: Vec<String> = slots.iter().map(|slot| slot_name(*slot)).collect();
        names.sort();
        let mut expected: Vec<String> = ["9a", "9c", "9d", "9e", "f9"]
            .into_iter()
            .map(String::from)
            .chain((0x82..=0x95).map(|slot: u8| format!("{slot:02x}")))
            .collect();
        expected.sort();
        assert_eq!(names, expected);

        let mut objects: Vec<u32> = slots.iter().map(|slot| object_id(*slot)).collect();
        objects.sort();
        objects.dedup();
        assert_eq!(objects.len(), slots.len(), "two slots share an object");
        assert_eq!(object_id(SlotId::Signature), 0x005f_c10a);
        assert_eq!(object_id(SlotId::KeyManagement), 0x005f_c10b);
        assert_eq!(
            object_id(SlotId::Retired(piv::RetiredSlotId::R1)),
            0x005f_c10d
        );
        assert_eq!(
            object_id(SlotId::Retired(piv::RetiredSlotId::R20)),
            0x005f_c120
        );
    }

    /// Reads only, but needs a YubiKey, so it is run by hand:
    /// `cargo test -p yca-core -- --ignored looking_at`.
    ///
    /// Before looking left the card alone, the second look reset it, and a
    /// root CA that had been opened to sign an issuing CA on another
    /// YubiKey found its connection cut off.
    #[test]
    #[ignore = "needs a connected YubiKey"]
    fn looking_at_the_keys_leaves_other_connections_alone() {
        let found = list_devices().unwrap();
        assert!(!found.usable.is_empty(), "connect a YubiKey first");
        for device in &found.usable {
            let mut held = crate::signer::open_device(device.serial).unwrap();
            list_devices().unwrap();
            // A card that was reset refuses with "the smart card has been
            // reset, so any shared state information is invalid".
            held.get_pin_retries()
                .unwrap_or_else(|e| panic!("YubiKey {}: {e}", device.serial));
        }
    }

    #[test]
    fn a_yubikey_that_cannot_be_described_does_not_take_the_others_with_it() {
        let mut devices = Devices::default();
        take_in(&mut devices, "first".to_owned(), Ok(device(1, None)));
        take_in(
            &mut devices,
            "second".to_owned(),
            Err(Error::Device(
                "slot 9c holds the certificate of a CA, but no key".to_owned(),
            )),
        );
        take_in(&mut devices, "third".to_owned(), Ok(device(3, None)));
        let serials: Vec<u32> = devices.usable.iter().map(|device| device.serial).collect();
        assert_eq!(serials, [1, 3]);
        assert_eq!(devices.unusable.len(), 1);
        assert_eq!(devices.unusable[0].reader, "second");
        assert!(devices.unusable[0].reason.contains("but no key"));
    }

    fn device(serial: u32, role: Option<CaRole>) -> Device {
        Device {
            serial,
            firmware: (5, 7, 4),
            reader: "test".to_owned(),
            pin_attempts_left: 3,
            factory: FactoryCredentials::default(),
            occupied_slots: Vec::new(),
            key_without_certificate: false,
            describes_its_keys: true,
            ca: role.map(|role| StoredCa {
                subject: "CN=Test".to_owned(),
                role,
                not_after: OffsetDateTime::UNIX_EPOCH,
                certificate_der: Vec::new(),
                key: None,
            }),
        }
    }

    fn devices(list: Vec<Device>) -> Devices {
        Devices {
            usable: list,
            unusable: Vec::new(),
        }
    }

    #[test]
    fn everyday_issuing_picks_the_issuing_ca_even_with_the_root_plugged_in() {
        let both = devices(vec![
            device(1, Some(CaRole::Root)),
            device(2, Some(CaRole::Issuing)),
        ]);
        assert_eq!(both.select_ca(CaRole::Issuing, None).unwrap().serial, 2);
        assert_eq!(both.select_ca(CaRole::Root, None).unwrap().serial, 1);
    }

    #[test]
    fn a_missing_ca_is_an_error() {
        let only_root = devices(vec![device(1, Some(CaRole::Root)), device(3, None)]);
        assert!(only_root.select_ca(CaRole::Issuing, None).is_err());
        assert!(devices(Vec::new()).select_ca(CaRole::Root, None).is_err());
    }

    #[test]
    fn two_cas_of_the_same_role_need_a_serial_number() {
        let two = devices(vec![
            device(1, Some(CaRole::Issuing)),
            device(2, Some(CaRole::Issuing)),
        ]);
        assert!(two.select_ca(CaRole::Issuing, None).is_err());
        assert_eq!(two.select_ca(CaRole::Issuing, Some(2)).unwrap().serial, 2);
    }

    #[test]
    fn a_serial_number_never_overrides_the_role() {
        let both = devices(vec![
            device(1, Some(CaRole::Root)),
            device(2, Some(CaRole::Issuing)),
        ]);
        // Asking for everyday issuing must not end up signing with the root.
        assert!(both.select_ca(CaRole::Issuing, Some(1)).is_err());
        assert!(both.select_ca(CaRole::Issuing, Some(9)).is_err());
    }

    #[test]
    fn a_yubikey_that_does_not_describe_its_keys_is_not_used() {
        let current = device(1, Some(CaRole::Root));
        assert!(current.require_new_enough().is_ok());
        // Firmware before 5.3: what it holds is anybody's guess.
        let old = Device {
            firmware: (5, 2, 7),
            describes_its_keys: false,
            ..device(2, None)
        };
        assert!(matches!(old.require_new_enough(), Err(Error::Device(_))));
    }

    #[test]
    fn a_key_that_never_got_its_certificate_is_in_the_way_of_a_new_ca() {
        // Left by a CA that was given up between its key and its
        // certificate: nothing to list, and a slot that is not free.
        let empty = device(1, None);
        assert!(!empty.signature_slot_in_use());

        let unfinished = Device {
            key_without_certificate: true,
            ..device(2, None)
        };
        assert!(unfinished.signature_slot_in_use());
        assert!(!unfinished.signature_slot_holds_certificate());

        let other_certificate = Device {
            occupied_slots: vec![OccupiedSlot {
                slot: "9c".to_owned(),
                is_signature_slot: true,
                subject: "CN=Somebody".to_owned(),
                issuer: "CN=Some CA".to_owned(),
                readable: true,
            }],
            ..device(3, None)
        };
        assert!(other_certificate.signature_slot_in_use());
        assert!(other_certificate.signature_slot_holds_certificate());
    }

    #[test]
    fn an_issuing_ca_belongs_only_to_the_root_that_signed_it() {
        use crate::Authority;
        use rcgen::KeyPair;

        let key = || KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let stored = |role, certificate_der: &[u8]| StoredCa {
            subject: "CN=Test".to_owned(),
            role,
            not_after: OffsetDateTime::UNIX_EPOCH,
            certificate_der: certificate_der.to_vec(),
            key: None,
        };
        let at = OffsetDateTime::now_utc();
        let root = Authority::create_root("Root", key(), at).unwrap();
        let other_root = Authority::create_root("Other Root", key(), at).unwrap();
        let issuing = root.create_issuing("Issuing", key(), at).unwrap();
        let issuing = stored(CaRole::Issuing, issuing.certificate_der());

        assert!(issuing.is_signed_by(root.certificate_der()));
        assert!(!issuing.is_signed_by(other_root.certificate_der()));
        // A root is nobody's issuing CA, not even its own.
        let root_on_key = stored(CaRole::Root, root.certificate_der());
        assert!(!root_on_key.is_signed_by(root.certificate_der()));
        // Something that is no certificate at all signed nothing.
        assert!(!issuing.is_signed_by(b"not a certificate"));
    }
}
