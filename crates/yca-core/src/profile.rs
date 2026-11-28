//! Certificate profiles: the user says what a certificate is for, and the
//! profile decides key usage, extended key usage, SAN and maximum validity.

use std::net::IpAddr;
use std::str::FromStr;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose,
    SanType,
};
use time::Duration;

use crate::Error;

/// id-kp-ipsecIKE (RFC 4945), expected by some IKEv2 implementations.
const EKU_IPSEC_IKE: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 17];

/// Apple platforms reject TLS server certificates valid for more than 825
/// days, even when they chain to a privately installed root.
const TLS_SERVER_MAX_DAYS: i64 = 825;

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
