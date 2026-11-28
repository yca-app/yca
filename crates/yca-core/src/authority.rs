//! A certificate authority: a CA certificate together with the key that
//! signs for it.

use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyUsagePurpose, PKCS_RSA_SHA256,
    PKCS_RSA_SHA384, PKCS_RSA_SHA512, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
};
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::Error;
use crate::profile::{LeafRequest, common_name};

/// Validity of a new root CA: 20 years, counted in days so leap years do
/// not matter.
const ROOT_VALIDITY: Duration = Duration::days(20 * 365 + 5);

/// Certificates start a little in the past so that a device whose clock
/// runs slightly behind does not reject a freshly issued certificate.
const BACKDATE: Duration = Duration::minutes(5);

/// A root or issuing CA that can sign certificates.
///
/// `S` is the signing key: a YubiKey in production, an in-memory key in
/// tests. The private key itself is never visible here.
pub struct Authority<S> {
    pub(crate) cert_der: Vec<u8>,
    /// From when the CA certificate is valid. One that another tool made
    /// may be dated ahead.
    not_before: OffsetDateTime,
    pub(crate) not_after: OffsetDateTime,
    is_root: bool,
    pub(crate) issuer: Issuer<'static, S>,
}

impl<S: SigningKey> Authority<S> {
    /// Opens an existing CA from its stored certificate and its signing key.
    ///
    /// Fails if the certificate is not a CA certificate or if the key does
    /// not belong to it, which is what happens when the wrong YubiKey is
    /// plugged in.
    pub fn load(cert_der: &[u8], key: S) -> Result<Self, Error> {
        let (rest, cert) =
            X509Certificate::from_der(cert_der).map_err(|e| Error::Parse(e.to_string()))?;
        if !rest.is_empty() {
            return Err(Error::Parse("trailing data after certificate".to_owned()));
        }

        if !signs_certificates(&cert)? {
            return Err(Error::NotCa);
        }
        if cert.public_key().raw != key.subject_public_key_info().as_slice() {
            return Err(Error::KeyMismatch);
        }
        if !name_copied_whole(&cert) {
            return Err(Error::CaNameNotCopied);
        }

        let not_before = cert.validity().not_before.to_datetime();
        let not_after = cert.validity().not_after.to_datetime();
        let is_root = cert.subject().as_raw() == cert.issuer().as_raw();
        let issuer = Issuer::from_ca_cert_der(&cert_der.into(), key)?;

        Ok(Self {
            cert_der: cert_der.to_vec(),
            not_before,
            not_after,
            is_root,
            issuer,
        })
    }

    /// Creates a new self-signed root CA.
    pub fn create_root(name: &str, key: S, now: OffsetDateTime) -> Result<Self, Error> {
        let not_before = start_of_validity(now);
        let params = ca_params(
            name,
            BasicConstraints::Constrained(1),
            not_before,
            not_before + ROOT_VALIDITY,
        )?;
        let cert = params.self_signed(&key)?;
        let root = Self::load(cert.der(), key)?;
        root.check_signed_by_this_ca(root.certificate_der())?;
        Ok(root)
    }

    /// Creates an issuing CA signed by this CA. It is valid for as long as
    /// this CA is and cannot have CAs below it.
    pub fn create_issuing<K: SigningKey>(
        &self,
        name: &str,
        key: K,
        now: OffsetDateTime,
    ) -> Result<Authority<K>, Error> {
        issuing_ca_fits(&self.cert_der, name, now)?;
        let mut params = ca_params(
            name,
            BasicConstraints::Constrained(0),
            start_of_validity(now),
            self.not_after,
        )?;
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&key, &self.issuer)?;
        self.check_signed_by_this_ca(cert.der())?;
        Authority::load(cert.der(), key)
    }

    /// Issues an end-entity certificate for `public_key`.
    ///
    /// The certificate is valid for as long as its profile and this CA
    /// allow, whichever ends first.
    pub fn issue(
        &self,
        request: &LeafRequest,
        public_key: &impl PublicKeyData,
        now: OffsetDateTime,
    ) -> Result<IssuedCertificate, Error> {
        self.ensure_valid_at(now)?;

        let not_before = start_of_validity(now);
        let not_after = match request.max_validity() {
            // X.509 validity includes both end points, hence the second. A
            // limit that reaches past the last date there is, as millions of
            // days asked for do, limits nothing: the CA's own end does.
            Some(max) => not_before
                .checked_add(max - Duration::seconds(1))
                .map_or(self.not_after, |end| self.not_after.min(end)),
            None => self.not_after,
        };

        let mut params = request.params(is_rsa(public_key.algorithm()))?;
        params.not_before = not_before;
        params.not_after = not_after;
        params.serial_number = Some(random_serial()?);

        let cert = params.signed_by(public_key, &self.issuer)?;
        self.check_signed_by_this_ca(cert.der())?;
        Ok(IssuedCertificate {
            der: cert.der().to_vec(),
            not_after,
            // A certificate issued directly by the root has no intermediate
            // to send along.
            intermediate_der: (!self.is_root).then(|| self.cert_der.clone()),
        })
    }

    /// Issues a certificate for the key of an earlier certificate.
    ///
    /// Changing a name or extending the validity needs only the public
    /// key, which the earlier certificate carries. The private key stays
    /// wherever it is, typically on the device, which then only needs the
    /// new certificate. The earlier certificate remains valid until it
    /// expires or is revoked.
    pub fn reissue(
        &self,
        request: &LeafRequest,
        previous_certificate_der: &[u8],
        now: OffsetDateTime,
    ) -> Result<IssuedCertificate, Error> {
        let (_, previous) = X509Certificate::from_der(previous_certificate_der)
            .map_err(|e| Error::Parse(e.to_string()))?;
        let public_key = rcgen::SubjectPublicKeyInfo::from_der(previous.public_key().raw)?;
        self.issue(request, &public_key, now)
    }

    /// The CA certificate in DER form.
    pub fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// The CA certificate in PEM form.
    pub fn certificate_pem(&self) -> String {
        encode_pem(&self.cert_der)
    }

    /// The moment this CA expires. Nothing it issues can outlive it.
    pub fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }

    /// Whether this is a self-signed root rather than an issuing CA.
    pub fn is_root(&self) -> bool {
        self.is_root
    }

    /// The signing key of this CA.
    pub fn key(&self) -> &S {
        self.issuer.key()
    }

    /// Confirms that a freshly signed certificate verifies against this
    /// CA's certificate, and names this CA as its CA certificate does.
    ///
    /// `load` can only compare public keys. This is the proof that the
    /// private key which actually signed is the one the CA certificate
    /// names, and it keeps a certificate nobody could validate from ever
    /// leaving the library.
    fn check_signed_by_this_ca(&self, issued_der: &[u8]) -> Result<(), Error> {
        let parse = |der| {
            X509Certificate::from_der(der)
                .map(|(_, cert)| cert)
                .map_err(|e| Error::Parse(e.to_string()))
        };
        let ca = parse(&self.cert_der)?;
        let issued = parse(issued_der)?;
        issued
            .verify_signature(Some(ca.public_key()))
            .map_err(|_| Error::KeyMismatch)?;
        if issued.issuer().as_raw() != ca.subject().as_raw() {
            return Err(Error::CaNameNotCopied);
        }
        Ok(())
    }

    /// Refuses to sign at a moment the CA certificate is not valid: before
    /// it begins, as well as after it ends. What a CA signs then is refused
    /// by devices, and would be reported as done.
    pub(crate) fn ensure_valid_at(&self, now: OffsetDateTime) -> Result<(), Error> {
        valid_at(self.not_before, self.not_after, now)
    }
}

/// Whether the CA with this certificate can sign a new issuing CA called
/// `name` at this moment: whether what [`Authority::create_issuing`] would
/// make of it is a CA that works.
///
/// It takes the certificate alone, so that it can be asked before anything
/// is made for the new CA. On a YubiKey that is its key, which takes the
/// place of whatever the slot held, and before that the PIN and PUK a new
/// YubiKey is given. A refusal after those is one CA too late.
pub fn issuing_ca_fits(
    root_certificate_der: &[u8],
    name: &str,
    now: OffsetDateTime,
) -> Result<(), Error> {
    let (_, root) =
        X509Certificate::from_der(root_certificate_der).map_err(|e| Error::Parse(e.to_string()))?;
    valid_at(
        root.validity().not_before.to_datetime(),
        root.validity().not_after.to_datetime(),
        now,
    )?;
    if !signs_certificates(&root)? {
        return Err(Error::NotCa);
    }
    // The new CA's certificate names its root as the issuer, and a name
    // that is not copied whole names another root.
    if !name_copied_whole(&root) {
        return Err(Error::CaNameNotCopied);
    }
    // yca gives its roots room for one CA below them. A root from another
    // tool may have none, and a CA made below it all the same would be
    // signed, entered and reported as done, while every device refused
    // what it signs.
    if !allows_a_ca_below(&root)? {
        return Err(Error::InvalidRequest(NO_CA_BELOW.to_owned()));
    }
    // A certificate is found under its CA by that CA's name, and a CA
    // whose own name is the name of the one that signed it is taken for a
    // root, by devices and by yca alike. Under the name of its root, the
    // new CA would be a second root nobody trusts, and every certificate
    // it signed would be looked for under the real one.
    if lone_common_name(&root)
        .is_some_and(|root_name| same_name(&root_name, name) && !name.trim().is_empty())
    {
        return Err(Error::InvalidRequest(format!(
            "an issuing CA cannot have the name of its root CA, \"{}\": devices find the CA \
             of a certificate by its name. Choose another name",
            name.trim()
        )));
    }
    Ok(())
}

/// Whether the library yca signs with copies the name of this CA whole
/// into what the CA signs. It keeps one part of each kind, the last one,
/// where the name has two (two OU, say, or `DC=home,DC=example`), and does
/// not take a name with more than one part in one place.
fn name_copied_whole(certificate: &X509Certificate<'_>) -> bool {
    let mut kinds = Vec::new();
    for place in certificate.subject().iter() {
        let mut parts = place.iter();
        let (Some(part), None) = (parts.next(), parts.next()) else {
            return false;
        };
        if kinds.contains(&part.attr_type()) {
            return false;
        }
        kinds.push(part.attr_type());
    }
    true
}

/// Whether a CA certificate valid from `not_before` until `not_after` is
/// valid at `now`, and if not, why not.
fn valid_at(
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    now: OffsetDateTime,
) -> Result<(), Error> {
    if now < not_before {
        return Err(Error::CaNotYetValid(not_before));
    }
    if now >= not_after {
        return Err(Error::CaExpired);
    }
    Ok(())
}

/// What is said of a root whose certificate has no room for a CA below it.
pub(crate) const NO_CA_BELOW: &str = "this root CA cannot have an issuing CA below it: its own \
                                      certificate allows no CA under it (path length 0). It can \
                                      still sign certificates itself";

/// Whether a certificate is one a CA signs certificates with: marked as a
/// CA's, and not kept from signing certificates by its key usage. One that
/// lists what its key is for and leaves the signing of certificates out is
/// refused by whoever checks a chain, whatever else it says of itself.
pub(crate) fn signs_certificates(certificate: &X509Certificate<'_>) -> Result<bool, Error> {
    let marked = certificate
        .basic_constraints()
        .map_err(|e| Error::Parse(e.to_string()))?
        .is_some_and(|ext| ext.value.ca);
    // What is no CA's is not looked at any further: a certificate of any
    // kind may be in slot 9c of a YubiKey, and one whose key usage cannot
    // be read must not take the list of all YubiKeys down with it.
    if !marked {
        return Ok(false);
    }
    // A key usage that cannot be read says nothing to rely on, and so it
    // is no CA to sign with.
    let kept_from_it = certificate.key_usage().map_or(true, |usage| {
        usage.is_some_and(|ext| !ext.value.key_cert_sign())
    });
    Ok(!kept_from_it)
}

/// Whether the certificate of a CA has room for a CA below it. A path
/// length of zero says that it signs the certificates of devices and of
/// nobody else; no path length at all sets no bound.
pub(crate) fn allows_a_ca_below(certificate: &X509Certificate<'_>) -> Result<bool, Error> {
    Ok(certificate
        .basic_constraints()
        .map_err(|e| Error::Parse(e.to_string()))?
        .is_none_or(|ext| ext.value.path_len_constraint != Some(0)))
}

/// [`allows_a_ca_below`] for a certificate as it is kept: what a window
/// asks before it offers to make an issuing CA under a root.
pub fn ca_allows_a_ca_below(ca_certificate_der: &[u8]) -> Result<bool, Error> {
    let (_, certificate) =
        X509Certificate::from_der(ca_certificate_der).map_err(|e| Error::Parse(e.to_string()))?;
    allows_a_ca_below(&certificate)
}

/// The name of a CA whose whole name is a common name, as yca makes them.
/// `None` for one that has more to its name: nothing yca makes can then
/// be called the same.
fn lone_common_name(certificate: &X509Certificate<'_>) -> Option<String> {
    let mut parts = certificate.subject().iter().flat_map(|part| part.iter());
    let only = parts.next()?;
    if parts.next().is_some()
        || only.attr_type() != &x509_parser::oid_registry::OID_X509_COMMON_NAME
    {
        return None;
    }
    text_of(only)
}

/// The text of a part of a name, in whichever of the string types it was
/// written. The parser reads four of them as text; a root from another
/// tool may have its name in one of the others, and whoever compares
/// names of certificates compares the text, not how it was written.
fn text_of(part: &x509_parser::x509::AttributeTypeAndValue<'_>) -> Option<String> {
    use x509_parser::asn1_rs::Tag;

    if let Ok(text) = part.as_str() {
        return Some(text.to_owned());
    }
    let bytes = part.as_slice();
    match part.attr_value().tag() {
        // UCS-2, two bytes to a character, the high one first.
        Tag::BmpString if bytes.len().is_multiple_of(2) => char::decode_utf16(
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair)),
        )
        .collect::<Result<String, _>>()
        .ok(),
        // UCS-4, four bytes to a character, the high one first.
        Tag::UniversalString if bytes.len().is_multiple_of(4) => bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|four| char::from_u32(u32::from_be_bytes(*four)))
            .collect(),
        // One byte to a character. What tools write as T.61 is in
        // practice Latin-1, and a visible string is ASCII.
        Tag::TeletexString | Tag::VisibleString => {
            Some(bytes.iter().map(|&byte| char::from(byte)).collect())
        }
        _ => None,
    }
}

/// Whether two names are one name to whoever compares names of
/// certificates: without regard to upper and lower case, or to how many
/// spaces stand where.
fn same_name(one: &str, other: &str) -> bool {
    let plain = |name: &str| {
        name.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    };
    plain(one) == plain(other)
}

/// An end-entity certificate together with what its holder has to present
/// alongside it.
#[derive(Debug, Clone)]
pub struct IssuedCertificate {
    der: Vec<u8>,
    not_after: OffsetDateTime,
    intermediate_der: Option<Vec<u8>>,
}

impl IssuedCertificate {
    /// A certificate that was issued earlier, put back together with the
    /// CA certificate that has to travel with it, for writing its files
    /// again.
    pub fn from_der(der: Vec<u8>, intermediate_der: Option<Vec<u8>>) -> Result<Self, Error> {
        let (_, certificate) =
            X509Certificate::from_der(&der).map_err(|e| Error::Parse(e.to_string()))?;
        let not_after = certificate.validity().not_after.to_datetime();
        Ok(Self {
            der,
            not_after,
            intermediate_der,
        })
    }

    /// The certificate in DER form.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The certificate alone, in PEM form.
    pub fn pem(&self) -> String {
        encode_pem(&self.der)
    }

    /// The serial number, in lowercase hexadecimal.
    pub fn serial(&self) -> Result<String, Error> {
        let (_, certificate) =
            X509Certificate::from_der(&self.der).map_err(|e| Error::Parse(e.to_string()))?;
        Ok(certificate
            .raw_serial()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }

    /// The certificate followed by the issuing CA certificate, in PEM form.
    /// This is what a server sends to its peers; the root is left out
    /// because peers already have it.
    pub fn fullchain_pem(&self) -> String {
        let mut out = self.pem();
        if let Some(intermediate) = &self.intermediate_der {
            out.push_str(&encode_pem(intermediate));
        }
        out
    }

    /// The moment this certificate expires.
    pub fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }

    /// The issuing CA certificate that has to travel with this one, or
    /// `None` if the root signed it directly.
    pub fn intermediate_der(&self) -> Option<&[u8]> {
        self.intermediate_der.as_deref()
    }
}

fn ca_params(
    name: &str,
    path_len: BasicConstraints,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
) -> Result<CertificateParams, Error> {
    let name = name.trim();
    if name.is_empty() {
        return Err(Error::InvalidRequest("a CA name is required".to_owned()));
    }
    let mut params = CertificateParams::default();
    params.distinguished_name = common_name(name);
    params.is_ca = IsCa::Ca(path_len);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = not_before;
    params.not_after = not_after;
    params.serial_number = Some(random_serial()?);
    Ok(params)
}

pub(crate) fn start_of_validity(now: OffsetDateTime) -> OffsetDateTime {
    // Certificates carry whole seconds only.
    (now - BACKDATE)
        .replace_nanosecond(0)
        .expect("zero is a valid nanosecond")
}

/// A random 127-bit positive serial number. rcgen would otherwise derive
/// the serial from the public key, which repeats when a key is reused.
fn random_serial() -> Result<SerialNumber, Error> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| Error::Random(e.to_string()))?;
    bytes[0] &= 0x7f;
    if bytes[0] == 0 {
        bytes[0] = 1;
    }
    Ok(SerialNumber::from_slice(&bytes))
}

fn is_rsa(algorithm: &SignatureAlgorithm) -> bool {
    [&PKCS_RSA_SHA256, &PKCS_RSA_SHA384, &PKCS_RSA_SHA512].contains(&algorithm)
}

pub(crate) fn encode_pem(cert_der: &[u8]) -> String {
    encode_pem_as("CERTIFICATE", cert_der)
}

pub(crate) fn encode_pem_as(label: &str, der: &[u8]) -> String {
    pem::encode_config(
        &pem::Pem::new(label, der),
        pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
    )
}
