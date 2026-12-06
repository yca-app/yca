//! Certificate profiles: the user says what a certificate is for, and the
//! profile decides key usage, extended key usage, SAN and maximum validity.

use std::net::IpAddr;
use std::str::FromStr;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P384_SHA384, PKCS_RSA_SHA256, RsaKeySize, SanType,
};
use time::Duration;

use crate::Error;

/// id-kp-ipsecIKE (RFC 4945), expected by some IKEv2 implementations.
const EKU_IPSEC_IKE: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 17];

/// Apple platforms reject TLS server certificates valid for more than 825
/// days, even when they chain to a privately installed root.
const TLS_SERVER_MAX_DAYS: i64 = 825;

/// The kind of key a new certificate gets. A renewed certificate keeps the
/// key it has.
///
/// ECDSA P-256 is no longer made: since December 2026 the NSA and Chrome
/// advise P-384 or RSA of at least 3072 bits instead, and 256-bit curves are
/// suspected to be weaker than was thought. No device was found that takes
/// P-256 but neither P-384 nor RSA 2048.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum KeyKind {
    /// RSA 2048: for an older device that refuses a larger key, such as
    /// some printers, server management cards and UPS network cards.
    #[serde(rename = "rsa-2048", alias = "rsa")]
    Rsa2048,
    /// RSA 3072: what most devices take, and as strong as is advised now.
    #[default]
    #[serde(rename = "rsa-3072")]
    Rsa3072,
    /// ECDSA P-384: smaller and faster, but many devices cannot use it.
    /// Before 1.0.6 "ecdsa" was P-256; it now means this.
    #[serde(rename = "ecdsa-p384", alias = "ecdsa")]
    EcdsaP384,
}

impl KeyKind {
    /// Makes a new key of this kind.
    pub fn generate(self) -> Result<KeyPair, Error> {
        Ok(match self {
            KeyKind::Rsa2048 => KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048)?,
            KeyKind::Rsa3072 => KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_3072)?,
            KeyKind::EcdsaP384 => KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?,
        })
    }

    /// Whether iPhones, iPads and Android phones refuse a VPN certificate
    /// with this key. With a VPN set up by hand in Settings, iOS does not
    /// connect to an IPsec gateway (IKEv2) whose certificate has an ECDSA
    /// key, and gives no reason; Android's built-in client verifies and
    /// makes RSA signatures only. Windows and macOS connect.
    pub fn refused_by_phones(self, profile: LeafProfile) -> bool {
        self == KeyKind::EcdsaP384
            && matches!(
                profile,
                LeafProfile::IpsecGateway | LeafProfile::IpsecClient
            )
    }
}

/// What an end-entity certificate is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LeafProfile {
    /// A web server or any other TLS server.
    TlsServer,
    /// A TLS client authenticating with a certificate.
    TlsClient,
    /// An IPsec/IKEv2 gateway such as a FortiGate or a MikroTik router.
    IpsecGateway,
    /// An IPsec/IKEv2 client such as a laptop or a phone.
    IpsecClient,
}

impl LeafProfile {
    /// The longest validity the target platforms accept, if they limit it.
    /// `None` means the certificate may live as long as its CA.
    pub(crate) fn max_validity(self) -> Option<Duration> {
        match self {
            LeafProfile::TlsServer => Some(Duration::days(TLS_SERVER_MAX_DAYS)),
            LeafProfile::TlsClient | LeafProfile::IpsecGateway | LeafProfile::IpsecClient => None,
        }
    }

    fn is_server(self) -> bool {
        matches!(self, LeafProfile::TlsServer | LeafProfile::IpsecGateway)
    }
}

/// A request for an end-entity certificate: a profile and the one or two
/// values the user fills in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafRequest {
    profile: LeafProfile,
    names: Vec<String>,
    validity_limit: Option<Duration>,
}

impl LeafRequest {
    /// A TLS server reachable under the given host names or IP addresses.
    pub fn tls_server<I, T>(hosts: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        Self::new(LeafProfile::TlsServer, hosts)
    }

    /// A TLS client identified by a name.
    pub fn tls_client(name: impl Into<String>) -> Result<Self, Error> {
        Self::new(LeafProfile::TlsClient, [name])
    }

    /// An IPsec gateway reachable under the given host names or IP addresses.
    pub fn ipsec_gateway<I, T>(hosts: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        Self::new(LeafProfile::IpsecGateway, hosts)
    }

    /// An IPsec client identified by a name or an e-mail address.
    pub fn ipsec_client(name_or_email: impl Into<String>) -> Result<Self, Error> {
        Self::new(LeafProfile::IpsecClient, [name_or_email])
    }

    /// A request for the given profile. Servers and gateways take one or
    /// more host names or IP addresses, clients exactly one name.
    pub fn for_profile<I, T>(profile: LeafProfile, names: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        let request = Self::new(profile, names)?;
        if !profile.is_server() && request.names.len() != 1 {
            return Err(Error::InvalidRequest(
                "a client certificate takes exactly one name".to_owned(),
            ));
        }
        Ok(request)
    }

    fn new<I, T>(profile: LeafProfile, names: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        let names: Vec<String> = names
            .into_iter()
            .map(|name| name.into().trim().to_owned())
            .collect();
        if names.is_empty() || names.iter().any(String::is_empty) {
            let what = if profile.is_server() {
                "at least one host name or IP address is required"
            } else {
                "a name is required"
            };
            return Err(Error::InvalidRequest(what.to_owned()));
        }
        // What the person reads is to be what is signed. A character that
        // cannot be seen, or that turns the text around it the other way,
        // makes a name read as another one: in the dialog, on a terminal,
        // and on the device that shows the certificate.
        if let Some(name) = names.iter().find(|name| name.chars().any(is_hidden)) {
            return Err(Error::InvalidRequest(format!(
                "the name \"{}\" holds a character that cannot be seen, or that changes how the \
                 text around it is shown; type it again without it",
                with_hidden_shown(name)
            )));
        }
        // And each name is one that a certificate for this purpose can hold,
        // settled before anything is signed: a device accepts a certificate
        // by these names, and one it can never match is of no use to it.
        for name in &names {
            fits(profile, name)?;
        }
        Ok(Self {
            profile,
            names,
            validity_limit: None,
        })
    }

    /// Asks for a certificate that expires sooner than the longest the
    /// profile and the CA allow, which is the default.
    pub fn valid_for(mut self, limit: Duration) -> Result<Self, Error> {
        if limit <= Duration::ZERO {
            return Err(Error::InvalidRequest(
                "the validity must be longer than zero".to_owned(),
            ));
        }
        self.validity_limit = Some(limit);
        Ok(self)
    }

    /// The profile this request uses.
    pub fn profile(&self) -> LeafProfile {
        self.profile
    }

    /// The names the certificate is asked for.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// The longest this certificate may live regardless of its CA: the
    /// shorter of the profile's platform limit and the requested limit.
    pub(crate) fn max_validity(&self) -> Option<Duration> {
        match (self.profile.max_validity(), self.validity_limit) {
            (Some(profile), Some(requested)) => Some(profile.min(requested)),
            (profile, requested) => profile.or(requested),
        }
    }

    /// Certificate contents for this request, apart from validity and serial
    /// number, which depend on the issuing CA.
    pub(crate) fn params(&self, key_is_rsa: bool) -> Result<CertificateParams, Error> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        params.distinguished_name = common_name(&self.names[0]);

        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        if key_is_rsa && self.profile.is_server() {
            // Lets older peers that still use RSA key transport connect.
            params.key_usages.push(KeyUsagePurpose::KeyEncipherment);
        }

        params.extended_key_usages = match self.profile {
            LeafProfile::TlsServer => vec![ExtendedKeyUsagePurpose::ServerAuth],
            LeafProfile::TlsClient | LeafProfile::IpsecClient => {
                vec![ExtendedKeyUsagePurpose::ClientAuth]
            }
            LeafProfile::IpsecGateway => vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::Other(EKU_IPSEC_IKE.to_vec()),
            ],
        };

        params.subject_alt_names = match self.profile {
            LeafProfile::TlsServer | LeafProfile::IpsecGateway => self
                .names
                .iter()
                .map(|name| host_san(name))
                .collect::<Result<_, _>>()?,
            LeafProfile::IpsecClient if self.names[0].contains('@') => {
                vec![SanType::Rfc822Name(ia5(&self.names[0])?)]
            }
            LeafProfile::TlsClient | LeafProfile::IpsecClient => Vec::new(),
        };

        Ok(params)
    }
}

/// Whether a character cannot be seen, or changes how the text around it
/// is shown: control characters, the marks that set or turn the direction
/// of writing, line and paragraph separators, and the characters Unicode
/// means to be ignored, such as zero-width spaces, joiners and variation
/// selectors. A name with one of them reads as something it is not.
pub fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            u32::from(c),
            0x00AD
                | 0x034F
                | 0x061C
                | 0x115F..=0x1160
                | 0x17B4..=0x17B5
                | 0x180B..=0x180F
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x206F
                | 0x3164
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xFFA0
                | 0xFFF0..=0xFFF8
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0000..=0xE0FFF
        )
}

/// A text with every hidden character written out by its number, so that
/// what is printed or shown is all that is there.
pub fn with_hidden_shown(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for c in text.chars() {
        if is_hidden(c) {
            shown.push_str(&format!("\\u{{{:04x}}}", u32::from(c)));
        } else {
            shown.push(c);
        }
    }
    shown
}

/// A subject with only a common name. Organisation and the other X.500
/// fields are deliberately not offered.
pub(crate) fn common_name(name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    dn
}

/// Whether a certificate for `profile` can hold `name`, and if not, why.
///
/// A server or a gateway is reached under host names and IP addresses,
/// which go into the certificate as such. A VPN client's name with an @ in
/// it goes in as an e-mail address. Any other name of a client is a name
/// and nothing more: it may be written as its owner likes.
fn fits(profile: LeafProfile, name: &str) -> Result<(), Error> {
    if profile.is_server() {
        // Written as IPv6, an IPv4 address is sixteen bytes in the
        // certificate, and a device reached at the address compares four.
        if let Ok(IpAddr::V6(address)) = IpAddr::from_str(name)
            && let Some(ipv4) = address.to_ipv4_mapped()
        {
            return Err(Error::InvalidRequest(format!(
                "\"{name}\" is not matched by devices: write the address as {ipv4}"
            )));
        }
        // Devices match a * only with two labels after it at least, so
        // that it cannot stand for every name under a top-level domain.
        if let Some(below) = name.strip_prefix("*.")
            && !below.contains('.')
            && host_name(below, false)
        {
            return Err(Error::InvalidRequest(format!(
                "\"{name}\" is not matched by devices: a * needs two parts after it, such as \
                 *.home.lan"
            )));
        }
        if IpAddr::from_str(name).is_ok() || host_name(name, true) {
            return Ok(());
        }
        return Err(Error::InvalidRequest(if name.is_ascii() {
            format!(
                "\"{name}\" is not a host name or an IP address: write one such as \
                 nas.example.com, *.example.com or 192.168.1.20, without https://, a port or a \
                 path"
            )
        } else {
            format!(
                "\"{name}\" has letters that a host name in a certificate cannot have; write an \
                 international name in its xn-- form"
            )
        }));
    }
    if profile == LeafProfile::IpsecClient && name.contains('@') {
        let fine = match name.split_once('@') {
            Some((mailbox, host)) => {
                !mailbox.is_empty()
                    && mailbox.chars().all(|c| c.is_ascii_graphic() && c != '@')
                    && host_name(host, false)
            }
            None => false,
        };
        if !fine {
            return Err(Error::InvalidRequest(format!(
                "\"{name}\" is not an e-mail address a certificate can hold: one @ with a host \
                 name after it, such as alice@example.com"
            )));
        }
    }
    Ok(())
}

/// Whether `name` is a host name as a certificate holds one: labels of
/// letters, digits, hyphens and underscores, none longer than 63 and none
/// beginning or ending with a hyphen, between dots, 253 at most in all.
/// With `wildcard`, the first label may be `*`, for every name directly
/// below the two or more after it. A last label of digits alone is an IP
/// address gone wrong, such as 192.168.1.300, not a name.
fn host_name(name: &str, wildcard: bool) -> bool {
    if !name.is_ascii() || name.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = name.split('.').collect();
    let (first, rest) = labels.split_first().expect("split gives one part at least");
    let named_from = if wildcard && *first == "*" && rest.len() >= 2 {
        rest
    } else {
        &labels[..]
    };
    let label_fits = |label: &&str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    named_from.iter().all(label_fits)
        && !labels
            .last()
            .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()))
}

fn host_san(host: &str) -> Result<SanType, Error> {
    match IpAddr::from_str(host) {
        Ok(ip) => Ok(SanType::IpAddress(ip)),
        Err(_) => Ok(SanType::DnsName(ia5(host)?)),
    }
}

fn ia5(value: &str) -> Result<rcgen::string::Ia5String, Error> {
    value.try_into().map_err(|_| {
        Error::InvalidRequest(format!(
            "'{value}' contains characters that are not allowed in a certificate name"
        ))
    })
}

#[cfg(test)]
mod tests {
    use rcgen::PublicKeyData;
    use x509_parser::prelude::FromDer;
    use x509_parser::public_key::PublicKey;
    use x509_parser::x509::SubjectPublicKeyInfo;

    use super::*;

    #[test]
    fn a_new_certificate_gets_rsa_3072_unless_another_key_is_chosen() {
        assert_eq!(KeyKind::default(), KeyKind::Rsa3072);
        for (kind, spelled) in [
            (KeyKind::Rsa2048, "rsa-2048"),
            (KeyKind::Rsa3072, "rsa-3072"),
            (KeyKind::EcdsaP384, "ecdsa-p384"),
        ] {
            assert_eq!(serde_json::to_value(kind).unwrap(), spelled);
            assert_eq!(
                serde_json::from_value::<KeyKind>(spelled.into()).unwrap(),
                kind
            );
        }
        // What the names meant before P-256 went: RSA is 2048 bits, as it
        // always was, and ECDSA is now P-384.
        assert_eq!(
            serde_json::from_value::<KeyKind>("rsa".into()).unwrap(),
            KeyKind::Rsa2048
        );
        assert_eq!(
            serde_json::from_value::<KeyKind>("ecdsa".into()).unwrap(),
            KeyKind::EcdsaP384
        );
        assert!(serde_json::from_value::<KeyKind>("ecdsa-p256".into()).is_err());
    }

    #[test]
    fn each_kind_of_key_is_made_as_it_says() {
        let bits = |key: &rcgen::KeyPair| {
            let der = key.subject_public_key_info();
            let (_, info) = SubjectPublicKeyInfo::from_der(&der).unwrap();
            match info.parsed().unwrap() {
                PublicKey::RSA(rsa) => rsa.key_size(),
                PublicKey::EC(point) => point.key_size(),
                _ => 0,
            }
        };
        let rsa = KeyKind::Rsa2048.generate().unwrap();
        assert!(rsa.algorithm() == &PKCS_RSA_SHA256);
        assert_eq!(bits(&rsa), 2048);
        let rsa = KeyKind::Rsa3072.generate().unwrap();
        assert!(rsa.algorithm() == &PKCS_RSA_SHA256);
        assert_eq!(bits(&rsa), 3072);
        let ecdsa = KeyKind::EcdsaP384.generate().unwrap();
        assert!(ecdsa.algorithm() == &PKCS_ECDSA_P384_SHA384);
        assert_eq!(bits(&ecdsa), 384);
    }

    #[test]
    fn phones_refuse_an_ecdsa_key_for_a_vpn_and_only_there() {
        for profile in [LeafProfile::IpsecGateway, LeafProfile::IpsecClient] {
            assert!(KeyKind::EcdsaP384.refused_by_phones(profile));
            assert!(!KeyKind::Rsa2048.refused_by_phones(profile));
            assert!(!KeyKind::Rsa3072.refused_by_phones(profile));
        }
        for profile in [LeafProfile::TlsServer, LeafProfile::TlsClient] {
            assert!(!KeyKind::EcdsaP384.refused_by_phones(profile));
        }
    }
}
