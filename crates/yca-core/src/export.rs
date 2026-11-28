//! The files that take a certificate to where it is used.
//!
//! The user says what the upload form of the device asks for; the form
//! decides which files that takes and what is in each, so nobody has to
//! think about the certificate chain. A folder gets exactly the files of
//! one form, each named after the field it goes into, and nothing else to
//! pick the right one from.

use p12_keystore::{
    Certificate, EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm, Pkcs12ImportPolicy,
    PrivateKey, PrivateKeyChain,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::authority::encode_pem;
use crate::{Error, IssuedCertificate};

/// The certificate on its own, or the only certificate file where the
/// root CA signed and there is no chain to speak of.
pub const CERTIFICATE_FILE: &str = "certificate.crt";
/// The certificate followed by the intermediate CA.
pub const FULLCHAIN_FILE: &str = "fullchain.crt";
/// The intermediate CA: the issuing CA that signed the certificate.
pub const INTERMEDIATE_FILE: &str = "intermediate-ca.crt";
/// The private key of the certificate.
pub const KEY_FILE: &str = "private-key.key";
/// Certificate, intermediate CA and private key in one file that opens
/// with a password.
pub const P12_FILE: &str = "certificate.p12";

/// What the upload form of the device asks for, and so which files a
/// certificate is handed over as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExportForm {
    /// A field for the certificate and one for the private key. The
    /// certificate file holds the intermediate CA as well: the full chain.
    #[default]
    Fullchain,
    /// A field each for the certificate, the intermediate CA and the
    /// private key.
    Separate,
    /// One file that opens with a password: certificate, intermediate CA
    /// and private key together, as PKCS #12. What a form with a single
    /// file and a password takes, and what a laptop or a phone imports.
    #[serde(rename = "p12")]
    Pkcs12,
}

impl ExportForm {
    /// The name the form goes by outside the program.
    pub fn name(self) -> &'static str {
        match self {
            ExportForm::Fullchain => "fullchain",
            ExportForm::Separate => "separate",
            ExportForm::Pkcs12 => "p12",
        }
    }
}

/// How the `.p12` file is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum P12Encryption {
    /// AES-256 with SHA-256. What current systems expect.
    #[default]
    Modern,
    /// Triple DES with SHA-1. Weaker, but older systems import nothing
    /// else.
    Compatible,
}

/// One file of a certificate's folder. One that holds a private key is
/// wiped when it goes, and is not printed for debugging.
#[derive(Clone, PartialEq, Eq)]
pub struct ExportFile {
    /// File name, without a directory.
    pub name: String,
    /// What to write into it.
    pub contents: Vec<u8>,
    /// Whether the file holds a private key and deserves care.
    pub holds_private_key: bool,
    /// One line on what the file is for.
    pub purpose: &'static str,
}

impl Drop for ExportFile {
    fn drop(&mut self) {
        if self.holds_private_key {
            self.contents.zeroize();
        }
    }
}

impl std::fmt::Debug for ExportFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let contents = if self.holds_private_key {
            "<private key>".to_owned()
        } else {
            format!("<{} bytes>", self.contents.len())
        };
        f.debug_struct("ExportFile")
            .field("name", &self.name)
            .field("contents", &contents)
            .field("holds_private_key", &self.holds_private_key)
            .field("purpose", &self.purpose)
            .finish()
    }
}

/// What the files are made from.
#[derive(Clone, Copy)]
pub struct ExportSource<'a> {
    /// The certificate to install.
    pub issued: &'a IssuedCertificate,
    /// The certificate's private key in PKCS#8 form, if yca generated it.
    /// A certificate issued for a device's own request has none.
    pub private_key_der: Option<&'a [u8]>,
}

impl std::fmt::Debug for ExportSource<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportSource")
            .field("issued", &self.issued)
            .field(
                "private_key_der",
                &self.private_key_der.map(|_| "<private key>"),
            )
            .finish()
    }
}

/// Password and encryption of a `.p12` file.
#[derive(Clone, Copy)]
pub struct P12Options<'a> {
    /// The password that opens the file. Must not be empty; phones refuse
    /// a `.p12` without one.
    pub password: &'a str,
    /// How to encrypt it.
    pub encryption: P12Encryption,
    /// The name the certificate shows up under after import.
    pub label: &'a str,
}

impl std::fmt::Debug for P12Options<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P12Options")
            .field("password", &"<password>")
            .field("encryption", &self.encryption)
            .field("label", &self.label)
            .finish()
    }
}

/// Builds the files of one form. [`ExportForm::Pkcs12`] needs the private
/// key and `p12`; the other forms ignore `p12` and leave the key file out
/// if there is no key.
///
/// The root CA certificate is never among them. A device does not send
/// it, and whoever has to trust it gets it from one place, the workspace.
pub fn export(
    form: ExportForm,
    source: ExportSource<'_>,
    p12: Option<P12Options<'_>>,
) -> Result<Vec<ExportFile>, Error> {
    let issued = source.issued;
    let mut files = match (form, issued.intermediate_der()) {
        (ExportForm::Pkcs12, _) => {
            let options = p12
                .ok_or_else(|| Error::InvalidRequest("a .p12 file needs a password".to_owned()))?;
            let key_der = source.private_key_der.ok_or_else(|| {
                Error::InvalidRequest(
                    "a .p12 file holds the private key, which only exists for a certificate \
                     yca generated the key for"
                        .to_owned(),
                )
            })?;
            return Ok(vec![ExportFile {
                name: P12_FILE.to_owned(),
                contents: pkcs12(issued, key_der, options)?,
                holds_private_key: true,
                purpose: "certificate, intermediate CA and private key; opens with the password",
            }]);
        }
        // Signed by the root itself: there is no chain, and both forms
        // come to the same one file.
        (_, None) => vec![public(
            CERTIFICATE_FILE,
            issued.pem(),
            "certificate; the root CA signed it directly, so there is no intermediate CA",
        )],
        (ExportForm::Fullchain, Some(_)) => vec![public(
            FULLCHAIN_FILE,
            issued.fullchain_pem(),
            "certificate followed by the intermediate CA; goes where the certificate is asked for",
        )],
        (ExportForm::Separate, Some(intermediate)) => vec![
            public(CERTIFICATE_FILE, issued.pem(), "certificate"),
            public(
                INTERMEDIATE_FILE,
                encode_pem(intermediate),
                "intermediate CA certificate",
            ),
        ],
    };
    files.extend(source.private_key_der.map(|der| ExportFile {
        name: KEY_FILE.to_owned(),
        contents: std::mem::take(&mut *private_key_pem(der)),
        holds_private_key: true,
        purpose: "private key of the certificate",
    }));
    Ok(files)
}

/// Takes the private key out of a `.p12` file, in PKCS#8 form. For packing
/// a certificate anew whose key is nowhere else.
pub fn key_from_p12(contents: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let keystore = KeyStore::from_pkcs12(contents, password, Pkcs12ImportPolicy::Relaxed)
        .map_err(|_| Error::WrongP12Password)?;
    let (_, chain) = keystore
        .private_key_chain()
        .ok_or_else(|| Error::Export("the .p12 file holds no private key".to_owned()))?;
    Ok(Zeroizing::new(chain.key().as_der().to_vec()))
}

/// How a `.p12` file is encrypted, told by the digest of its MAC: yca
/// protects a file for older systems with SHA-1 and any other with
/// SHA-256. A file that cannot be read that way is taken for a current
/// one.
pub fn p12_encryption(contents: &[u8]) -> P12Encryption {
    use x509_parser::der_parser::parse_der;
    use x509_parser::oid_registry::OID_HASH_SHA1;

    // PFX: version, the contents, and the MAC; the MAC's first part names
    // its digest algorithm.
    let digest = parse_der(contents).ok().and_then(|(_, pfx)| {
        let pfx = pfx.as_sequence().ok()?;
        let mac = pfx.get(2)?.as_sequence().ok()?;
        let digest_info = mac.first()?.as_sequence().ok()?;
        let algorithm = digest_info.first()?.as_sequence().ok()?;
        algorithm.first()?.as_oid().ok().cloned()
    });
    if digest == Some(OID_HASH_SHA1) {
        P12Encryption::Compatible
    } else {
        P12Encryption::Modern
    }
}

/// A private key as the text of its PEM file. Made in buffers that are
/// wiped when they go: the PEM library leaves the key, and its Base64,
/// behind in memory that is freed as it is.
pub(crate) fn private_key_pem(der: &[u8]) -> Zeroizing<Vec<u8>> {
    use base64::Engine;
    const BEGIN: &[u8] = b"-----BEGIN PRIVATE KEY-----\n";
    const END: &[u8] = b"-----END PRIVATE KEY-----\n";
    let length = base64::encoded_len(der.len(), true).expect("a private key is small");
    let mut encoded = Zeroizing::new(vec![0; length]);
    base64::engine::general_purpose::STANDARD
        .encode_slice(der, &mut encoded)
        .expect("the buffer is as long as the Base64");
    // Room for all of it from the start: a buffer that has to grow leaves
    // what it held where it was.
    let mut pem = Zeroizing::new(Vec::with_capacity(
        BEGIN.len() + length + length.div_ceil(64) + END.len(),
    ));
    pem.extend_from_slice(BEGIN);
    for line in encoded.chunks(64) {
        pem.extend_from_slice(line);
        pem.push(b'\n');
    }
    pem.extend_from_slice(END);
    pem
}

/// The private key in the text of a PEM file, read in buffers that are
/// wiped when they go. `None` where the text holds no PEM block.
pub(crate) fn private_key_from_pem(text: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    use base64::Engine;
    let text = std::str::from_utf8(text).ok()?;
    let begin = "-----BEGIN ";
    let after_begin = &text[text.find(begin)? + begin.len()..];
    let label_ends = after_begin.find("-----")?;
    let label = &after_begin[..label_ends];
    let body = &after_begin[label_ends + "-----".len()..];
    let body = &body[..body.find(&format!("-----END {label}-----"))?];
    let mut encoded = Zeroizing::new(Vec::with_capacity(body.len()));
    encoded.extend(body.bytes().filter(|byte| !byte.is_ascii_whitespace()));
    let mut der = Zeroizing::new(vec![0; base64::decoded_len_estimate(encoded.len())]);
    let length = base64::engine::general_purpose::STANDARD
        .decode_slice(&*encoded, &mut der)
        .ok()?;
    der.truncate(length);
    Some(der)
}

fn public(name: &str, pem: String, purpose: &'static str) -> ExportFile {
    ExportFile {
        name: name.to_owned(),
        contents: pem.into_bytes(),
        holds_private_key: false,
        purpose,
    }
}

fn pkcs12(
    issued: &IssuedCertificate,
    key_der: &[u8],
    options: P12Options<'_>,
) -> Result<Vec<u8>, Error> {
    if options.password.is_empty() {
        return Err(Error::InvalidRequest(
            "the .p12 password must not be empty".to_owned(),
        ));
    }
    let failed = |e: p12_keystore::error::Error| Error::Export(e.to_string());

    // The leaf first, then the issuing CA. The root stays out: whoever
    // imports the file must trust it separately anyway.
    let mut chain = vec![Certificate::from_der(issued.der()).map_err(failed)?];
    if let Some(intermediate) = issued.intermediate_der() {
        chain.push(Certificate::from_der(intermediate).map_err(failed)?);
    }
    // Ties the key to its certificate inside the file.
    let key_id = Sha256::digest(issued.der())[..20].to_vec();

    let mut keystore = KeyStore::new();
    keystore.add_entry(
        options.label,
        KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(
            key_id,
            PrivateKey::from_der(key_der).map_err(failed)?,
            chain,
        )),
    );
    let (encryption, mac) = match options.encryption {
        P12Encryption::Modern => (
            EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
            MacAlgorithm::HmacSha256,
        ),
        P12Encryption::Compatible => (
            EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc,
            MacAlgorithm::HmacSha1,
        ),
    };
    keystore
        .writer(options.password)
        .encryption_algorithm(encryption)
        .mac_algorithm(mac)
        .write()
        .map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::encode_pem_as;

    #[test]
    fn a_private_key_is_written_and_read_as_the_pem_library_would() {
        let samples: [Vec<u8>; 5] = [
            Vec::new(),
            vec![1],
            vec![1, 2],
            (0..=255).collect(),
            (0..1217_u32).map(|n| (n * 7) as u8).collect(),
        ];
        for der in samples {
            let ours = private_key_pem(&der);
            assert_eq!(&ours[..], encode_pem_as("PRIVATE KEY", &der).as_bytes());
            // Made in the room it was given, which never had to grow.
            assert_eq!(ours.capacity(), ours.len());
            assert_eq!(private_key_from_pem(&ours).as_deref(), Some(&der));
            // As another tool may write it: other line ends, another label.
            let theirs = pem::encode_config(
                &pem::Pem::new("EC PRIVATE KEY", der.clone()),
                pem::EncodeConfig::new().set_line_ending(pem::LineEnding::CRLF),
            );
            assert_eq!(
                private_key_from_pem(theirs.as_bytes()).as_deref(),
                Some(&der)
            );
        }
        for text in [
            "no key here",
            "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END OTHER KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n",
        ] {
            assert!(private_key_from_pem(text.as_bytes()).is_none(), "{text}");
        }
    }

    #[test]
    fn what_is_printed_for_debugging_holds_no_key_and_no_password() {
        let der = vec![0x5a; 48];
        let pem = private_key_pem(&der);
        let file = ExportFile {
            name: KEY_FILE.to_owned(),
            contents: pem.to_vec(),
            holds_private_key: true,
            purpose: "private key of the certificate",
        };
        // A derived `Debug` printed the contents as bytes, the PEM header
        // `-----B` among them.
        let printed = format!("{file:?}");
        assert!(printed.contains("<private key>"), "{printed}");
        assert!(!printed.contains("45, 45, 45, 45, 45, 66"), "{printed}");
        let key_text = std::str::from_utf8(&pem).unwrap().lines().nth(1).unwrap();
        assert!(!printed.contains(key_text), "{printed}");
        let at = time::OffsetDateTime::now_utc();
        let key = || rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let root = crate::Authority::create_root("Test Root CA", key(), at).unwrap();
        let request = crate::LeafRequest::tls_client("laptop").unwrap();
        let issued = root.issue(&request, &key(), at).unwrap();
        let source = format!(
            "{:?}",
            ExportSource {
                issued: &issued,
                private_key_der: Some(&der),
            }
        );
        assert!(source.contains("<private key>"), "{source}");
        assert!(!source.contains("90, 90"), "{source}");
        let repack = format!(
            "{:?}",
            crate::store::Repack {
                form: ExportForm::Pkcs12,
                opens: Some("battery staple"),
                password: Some("correct horse"),
                encryption: P12Encryption::Modern,
            }
        );
        assert!(!repack.contains("battery staple"), "{repack}");
        assert!(!repack.contains("correct horse"), "{repack}");

        let options = P12Options {
            password: "correct horse",
            encryption: P12Encryption::Modern,
            label: "nas",
        };
        assert!(!format!("{options:?}").contains("correct horse"));
    }
}
