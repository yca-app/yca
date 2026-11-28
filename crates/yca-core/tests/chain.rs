//! Builds complete chains with in-memory keys and checks that every
//! certificate has the shape its profile promises.

use time::{Duration, OffsetDateTime};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
use yca_core::{
    Authority, Error, KeyPair, LeafRequest, PKCS_ECDSA_P256_SHA256, PKCS_RSA_SHA256, RsaKeySize,
};

const IPSEC_IKE_OID: &str = "1.3.6.1.5.5.7.3.17";

fn ec_key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
}

fn rsa_key() -> KeyPair {
    KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048).unwrap()
}

fn parse(der: &[u8]) -> X509Certificate<'_> {
    let (rest, cert) = X509Certificate::from_der(der).unwrap();
    assert!(rest.is_empty());
    cert
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// A root and an issuing CA below it.
fn two_tier(
    new_key: fn() -> KeyPair,
    at: OffsetDateTime,
) -> (Authority<KeyPair>, Authority<KeyPair>) {
    let root = Authority::create_root("Test Root CA", new_key(), at).unwrap();
    let issuing = root
        .create_issuing("Test Issuing CA", new_key(), at)
        .unwrap();
    (root, issuing)
}

fn check_full_chain(new_key: fn() -> KeyPair) {
    let at = now();
    let (root, issuing) = two_tier(new_key, at);
    let leaf_key = new_key();
    let leaf = issuing
        .issue(
            &LeafRequest::tls_server(["foo.example", "192.0.2.10"]).unwrap(),
            &leaf_key,
            at,
        )
        .unwrap();

    let root_cert = parse(root.certificate_der());
    let issuing_cert = parse(issuing.certificate_der());
    let leaf_cert = parse(leaf.der());

    // Signatures chain leaf -> issuing -> root -> root.
    root_cert
        .verify_signature(Some(root_cert.public_key()))
        .unwrap();
    issuing_cert
        .verify_signature(Some(root_cert.public_key()))
        .unwrap();
    leaf_cert
        .verify_signature(Some(issuing_cert.public_key()))
        .unwrap();
    assert!(
        leaf_cert
            .verify_signature(Some(root_cert.public_key()))
            .is_err()
    );

    // Root: CA with one level below it, valid for 20 years.
    assert!(root.is_root());
    let bc = root_cert.basic_constraints().unwrap().unwrap().value;
    assert!(bc.ca);
    assert_eq!(bc.path_len_constraint, Some(1));
    let ku = root_cert.key_usage().unwrap().unwrap().value;
    assert!(ku.key_cert_sign() && ku.crl_sign() && !ku.digital_signature());
    let root_lifetime = root.not_after() - root_cert.validity().not_before.to_datetime();
    assert_eq!(root_lifetime, Duration::days(20 * 365 + 5));

    // Issuing CA: no CAs below it, lives exactly as long as the root.
    assert!(!issuing.is_root());
    let bc = issuing_cert.basic_constraints().unwrap().unwrap().value;
    assert!(bc.ca);
    assert_eq!(bc.path_len_constraint, Some(0));
    assert_eq!(issuing.not_after(), root.not_after());
    assert_eq!(issuing_cert.issuer().as_raw(), root_cert.subject().as_raw());

    // Leaf: not a CA, server auth, both names in SAN, at most 825 days.
    let bc = leaf_cert.basic_constraints().unwrap().unwrap().value;
    assert!(!bc.ca);
    let eku = leaf_cert.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.server_auth && !eku.client_auth);
    let san = leaf_cert.subject_alternative_name().unwrap().unwrap().value;
    assert!(
        san.general_names
            .contains(&GeneralName::DNSName("foo.example"))
    );
    assert!(
        san.general_names
            .contains(&GeneralName::IPAddress(&[192, 0, 2, 10]))
    );
    let validity = leaf_cert.validity();
    let lifetime = validity.not_after.to_datetime() - validity.not_before.to_datetime();
    assert_eq!(lifetime, Duration::days(825) - Duration::seconds(1));
    assert_eq!(leaf.not_after(), validity.not_after.to_datetime());
    assert_eq!(leaf_cert.issuer().as_raw(), issuing_cert.subject().as_raw());
}

#[test]
fn full_chain_with_ecdsa_keys() {
    check_full_chain(ec_key);
}

#[test]
fn full_chain_with_rsa_keys() {
    check_full_chain(rsa_key);
    // RSA servers additionally get keyEncipherment.
    let at = now();
    let (_, issuing) = two_tier(rsa_key, at);
    let leaf = issuing
        .issue(
            &LeafRequest::tls_server(["foo.example"]).unwrap(),
            &rsa_key(),
            at,
        )
        .unwrap();
    let cert = parse(leaf.der());
    let ku = cert.key_usage().unwrap().unwrap().value;
    assert!(ku.digital_signature() && ku.key_encipherment());
}

#[test]
fn ecdsa_server_has_no_key_encipherment() {
    let at = now();
    let (_, issuing) = two_tier(ec_key, at);
    let leaf = issuing
        .issue(
            &LeafRequest::tls_server(["foo.example"]).unwrap(),
            &ec_key(),
            at,
        )
        .unwrap();
    let cert = parse(leaf.der());
    let ku = cert.key_usage().unwrap().unwrap().value;
    assert!(ku.digital_signature() && !ku.key_encipherment());
}

#[test]
fn tls_server_never_outlives_its_ca() {
    // A root created almost 20 years ago has about 100 days left.
    let at = now();
    let created = at - Duration::days(20 * 365 + 5 - 100);
    let root = Authority::create_root("Old Root", ec_key(), created).unwrap();
    let issuing = root.create_issuing("Issuing", ec_key(), at).unwrap();
    let leaf = issuing
        .issue(
            &LeafRequest::tls_server(["foo.example"]).unwrap(),
            &ec_key(),
            at,
        )
        .unwrap();
    assert_eq!(leaf.not_after(), root.not_after());
    assert!(leaf.not_after() - at < Duration::days(101));
}

#[test]
fn profiles_without_platform_limit_live_as_long_as_the_ca() {
    let at = now();
    let (_, issuing) = two_tier(ec_key, at);
    for request in [
        LeafRequest::tls_client("laptop").unwrap(),
        LeafRequest::ipsec_gateway(["vpn.example"]).unwrap(),
        LeafRequest::ipsec_client("alice@example.com").unwrap(),
    ] {
        let leaf = issuing.issue(&request, &ec_key(), at).unwrap();
        assert_eq!(leaf.not_after(), issuing.not_after(), "{request:?}");
    }
}

#[test]
fn ipsec_gateway_profile() {
    let at = now();
    let (_, issuing) = two_tier(ec_key, at);
    let leaf = issuing
        .issue(
            &LeafRequest::ipsec_gateway(["vpn.example", "2001:db8::1"]).unwrap(),
            &ec_key(),
            at,
        )
        .unwrap();
    let cert = parse(leaf.der());
    let eku = cert.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.server_auth);
    assert!(
        eku.other
            .iter()
            .any(|oid| oid.to_id_string() == IPSEC_IKE_OID)
    );
    let san = cert.subject_alternative_name().unwrap().unwrap().value;
    assert_eq!(san.general_names.len(), 2);
    assert!(
        san.general_names
            .contains(&GeneralName::DNSName("vpn.example"))
    );
}

#[test]
fn client_profiles() {
    let at = now();
    let (_, issuing) = two_tier(ec_key, at);

    let with_email = issuing
        .issue(
            &LeafRequest::ipsec_client("alice@example.com").unwrap(),
            &ec_key(),
            at,
        )
        .unwrap();
    let cert = parse(with_email.der());
    let eku = cert.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.client_auth && !eku.server_auth);
    let san = cert.subject_alternative_name().unwrap().unwrap().value;
    assert_eq!(
        san.general_names,
        vec![GeneralName::RFC822Name("alice@example.com")]
    );

    let with_name = issuing
        .issue(&LeafRequest::tls_client("laptop").unwrap(), &ec_key(), at)
        .unwrap();
    let cert = parse(with_name.der());
    assert!(cert.subject_alternative_name().unwrap().is_none());
    let cn = cert.subject().iter_common_name().next().unwrap();
    assert_eq!(cn.as_str().unwrap(), "laptop");
}

#[test]
fn fullchain_carries_the_intermediate_but_never_the_root() {
    let at = now();
    let (root, issuing) = two_tier(ec_key, at);
    let request = LeafRequest::tls_server(["foo.example"]).unwrap();

    let via_issuing = issuing.issue(&request, &ec_key(), at).unwrap();
    let chain = via_issuing.fullchain_pem();
    assert_eq!(chain.matches("BEGIN CERTIFICATE").count(), 2);
    assert!(chain.starts_with(&via_issuing.pem()));
    assert!(chain.ends_with(&issuing.certificate_pem()));

    // For a device that cannot handle a chain the root signs directly.
    let via_root = root.issue(&request, &ec_key(), at).unwrap();
    assert_eq!(via_root.fullchain_pem(), via_root.pem());
}

#[test]
fn serial_numbers_do_not_repeat_for_the_same_key() {
    let at = now();
    let (_, issuing) = two_tier(ec_key, at);
    let request = LeafRequest::tls_server(["foo.example"]).unwrap();
    let key = ec_key();
    let first = issuing.issue(&request, &key, at).unwrap();
    let second = issuing.issue(&request, &key, at).unwrap();
    assert_ne!(parse(first.der()).serial, parse(second.der()).serial);
}

#[test]
fn load_rejects_a_key_that_does_not_belong_to_the_certificate() {
    let root = Authority::create_root("Root", ec_key(), now()).unwrap();
    let result = Authority::load(root.certificate_der(), ec_key());
    assert!(matches!(result, Err(Error::KeyMismatch)));
}

#[test]
fn load_rejects_a_certificate_that_is_not_a_ca() {
    let at = now();
    let (_, issuing) = two_tier(ec_key, at);
    let leaf_key = ec_key();
    let leaf = issuing
        .issue(
            &LeafRequest::tls_server(["foo.example"]).unwrap(),
            &leaf_key,
            at,
        )
        .unwrap();
    assert!(matches!(
        Authority::load(leaf.der(), leaf_key),
        Err(Error::NotCa)
    ));
}

#[test]
fn load_reopens_a_stored_ca() {
    let at = now();
    let key = ec_key();
    let key_copy = KeyPair::try_from(key.serialize_der()).unwrap();
    let root = Authority::create_root("Root", key, at).unwrap();

    let reopened = Authority::load(root.certificate_der(), key_copy).unwrap();
    assert!(reopened.is_root());
    assert_eq!(reopened.not_after(), root.not_after());
    let leaf = reopened
        .issue(&LeafRequest::tls_client("laptop").unwrap(), &ec_key(), at)
        .unwrap();
    parse(leaf.der())
        .verify_signature(Some(parse(root.certificate_der()).public_key()))
        .unwrap();
}

#[test]
fn an_issuing_ca_cannot_have_the_name_of_its_root() {
    let at = now();
    let root = Authority::create_root("Home Root CA", ec_key(), at).unwrap();

    // The same name, however it is typed: whoever compares the names of
    // certificates does not tell upper case from lower, or one space from
    // two. A CA called like the one that signed it is taken for a root.
    for name in [
        "Home Root CA",
        " Home Root CA ",
        "home root ca",
        "Home  Root   CA",
    ] {
        let refused = root.create_issuing(name, ec_key(), at);
        assert!(
            matches!(&refused, Err(Error::InvalidRequest(why)) if why.contains("cannot have the name of its root")),
            "{name:?}: {:?}",
            refused.err()
        );
        // And asked before a key is made for it, with the certificate
        // of the root alone.
        assert!(matches!(
            yca_core::issuing_ca_fits(root.certificate_der(), name, at),
            Err(Error::InvalidRequest(_))
        ));
    }

    // Any other name is its own.
    yca_core::issuing_ca_fits(root.certificate_der(), "Home Root CA 2", at).unwrap();
    let issuing = root
        .create_issuing("Home Issuing CA", ec_key(), at)
        .unwrap();
    assert!(!issuing.is_root());
    // A root that can sign no more is told apart from a name that will
    // not do.
    assert!(matches!(
        yca_core::issuing_ca_fits(
            root.certificate_der(),
            "Home Issuing CA",
            root.not_after() + Duration::days(1)
        ),
        Err(Error::CaExpired)
    ));
}

#[test]
fn a_root_named_in_another_string_type_has_its_name_all_the_same() {
    use rcgen::string::{BmpString, TeletexString, UniversalString};
    use rcgen::{BasicConstraints, DnType, DnValue, IsCa, KeyUsagePurpose};

    // A root from another tool, whose name was written in one of the
    // string types the parser does not read as text. Whoever compares
    // names compares the text: an issuing CA of the same name would be
    // taken for a root of its own all the same.
    let at = now();
    for written in [
        DnValue::BmpString(BmpString::try_from("Old Root CA").unwrap()),
        DnValue::UniversalString(UniversalString::try_from("Old Root CA").unwrap()),
        DnValue::TeletexString(TeletexString::try_from("Old Root CA").unwrap()),
    ] {
        let key = ec_key();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(DnType::CommonName, written.clone());
        params.not_before = at - Duration::minutes(5);
        params.not_after = at + Duration::days(3650);
        let der = params.self_signed(&key).unwrap().der().to_vec();
        // The parser itself has no text for it.
        assert!(
            parse(&der)
                .subject()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str()
                .is_err()
        );

        for name in ["Old Root CA", "old  root ca"] {
            assert!(
                matches!(
                    yca_core::issuing_ca_fits(&der, name, at),
                    Err(Error::InvalidRequest(_))
                ),
                "{written:?}, {name:?}"
            );
        }
        yca_core::issuing_ca_fits(&der, "Old Issuing CA", at).unwrap();
    }
}

#[test]
fn a_root_with_more_to_its_name_shares_no_name_with_a_ca_below_it() {
    // A root from another tool, named by more than a common name. A CA
    // yca makes below it has a common name and nothing else, so the two
    // names differ even where the common names are the same.
    let at = now();
    let key = ec_key();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(1));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "Example Ltd");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Example CA");
    params.not_before = at - Duration::minutes(5);
    params.not_after = at + Duration::days(3650);
    let certificate = params.self_signed(&key).unwrap();
    let root = Authority::load(certificate.der(), key).unwrap();
    assert!(root.is_root());

    let issuing = root.create_issuing("Example CA", ec_key(), at).unwrap();
    assert!(!issuing.is_root());
    parse(issuing.certificate_der())
        .verify_signature(Some(parse(root.certificate_der()).public_key()))
        .unwrap();
}

/// A root as another tool may have made it: with this much room for CAs
/// below it, and a key that is for these things.
fn foreign_root(
    room: rcgen::BasicConstraints,
    key_is_for: Vec<rcgen::KeyUsagePurpose>,
    at: OffsetDateTime,
) -> (Vec<u8>, KeyPair) {
    let key = ec_key();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(room);
    params.key_usages = key_is_for;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Foreign Root CA");
    params.not_before = at - Duration::minutes(5);
    params.not_after = at + Duration::days(3650);
    let certificate = params.self_signed(&key).unwrap();
    (certificate.der().to_vec(), key)
}

#[test]
fn a_root_with_no_room_for_a_ca_below_it_gets_no_issuing_ca() {
    use rcgen::{BasicConstraints, KeyUsagePurpose};

    let at = now();
    let signs = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    // Path length zero: this root signs certificates of devices, and no CA.
    let (der, key) = foreign_root(BasicConstraints::Constrained(0), signs.clone(), at);
    assert!(!yca_core::ca_allows_a_ca_below(&der).unwrap());
    // Asked before a key is made for the new CA, with the root's
    // certificate alone, and once more where the root would sign.
    let refused = yca_core::issuing_ca_fits(&der, "Foreign Issuing CA", at);
    assert!(
        matches!(&refused, Err(Error::InvalidRequest(why)) if why.contains("cannot have an issuing CA below it")),
        "{refused:?}"
    );
    let root = Authority::load(&der, key).unwrap();
    assert!(matches!(
        root.create_issuing("Foreign Issuing CA", ec_key(), at),
        Err(Error::InvalidRequest(_))
    ));
    // It goes on signing certificates itself.
    let leaf = root
        .issue(
            &LeafRequest::tls_server(["nas.example"]).unwrap(),
            &ec_key(),
            at,
        )
        .unwrap();
    parse(leaf.der())
        .verify_signature(Some(parse(&der).public_key()))
        .unwrap();

    // Room for one, or no bound at all, is room enough.
    for room in [
        BasicConstraints::Constrained(1),
        BasicConstraints::Unconstrained,
    ] {
        let (der, key) = foreign_root(room, signs.clone(), at);
        assert!(yca_core::ca_allows_a_ca_below(&der).unwrap());
        let root = Authority::load(&der, key).unwrap();
        root.create_issuing("Foreign Issuing CA", ec_key(), at)
            .unwrap();
    }

    // The issuing CA yca makes has no room below it either: nothing is
    // made under it.
    let (_, issuing) = two_tier(ec_key, at);
    assert!(!yca_core::ca_allows_a_ca_below(issuing.certificate_der()).unwrap());
    assert!(matches!(
        issuing.create_issuing("One Too Many CA", ec_key(), at),
        Err(Error::InvalidRequest(_))
    ));
}

#[test]
fn a_ca_whose_key_is_not_for_signing_certificates_is_no_ca() {
    use rcgen::{BasicConstraints, KeyUsagePurpose};

    // Marked as a CA, with a key usage that leaves the signing of
    // certificates out: whoever checks a chain refuses what it signs.
    let at = now();
    let (der, key) = foreign_root(
        BasicConstraints::Constrained(1),
        vec![KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature],
        at,
    );
    assert!(matches!(Authority::load(&der, key), Err(Error::NotCa)));
    assert!(matches!(
        yca_core::issuing_ca_fits(&der, "Foreign Issuing CA", at),
        Err(Error::NotCa)
    ));

    // A CA that says nothing of what its key is for may sign anything.
    let (der, key) = foreign_root(BasicConstraints::Constrained(1), Vec::new(), at);
    assert!(parse(&der).key_usage().unwrap().is_none());
    let root = Authority::load(&der, key).unwrap();
    root.create_issuing("Foreign Issuing CA", ec_key(), at)
        .unwrap();
}

#[test]
fn a_key_usage_that_cannot_be_read_makes_no_ca_and_no_error_of_one_that_is_none() {
    use rcgen::{BasicConstraints, CustomExtension, IsCa, KeyUsagePurpose};

    // Two key usages in one certificate: the parser reads neither. Slot 9c
    // of a YubiKey may hold such a certificate, of any kind.
    let at = now();
    let twice = |ca: bool| {
        let key = ec_key();
        let mut params = rcgen::CertificateParams::new(vec!["thing.example".to_owned()]).unwrap();
        params.is_ca = if ca {
            IsCa::Ca(BasicConstraints::Constrained(1))
        } else {
            IsCa::ExplicitNoCa
        };
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        // keyUsage again, with digitalSignature alone.
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[2, 5, 29, 15],
                vec![0x03, 0x02, 0x07, 0x80],
            ));
        params.not_before = at - Duration::minutes(5);
        params.not_after = at + Duration::days(365);
        let certificate = params.self_signed(&key).unwrap();
        assert!(parse(certificate.der()).key_usage().is_err());
        (certificate.der().to_vec(), key)
    };

    // A certificate that is no CA's is told to be none, not an error that
    // would stop whoever looks at all the YubiKeys at once.
    let (der, key) = twice(false);
    assert!(matches!(Authority::load(&der, key), Err(Error::NotCa)));
    // One that says it is a CA but whose key usage cannot be read is no CA
    // to sign with either.
    let (der, key) = twice(true);
    assert!(matches!(Authority::load(&der, key), Err(Error::NotCa)));
    assert!(matches!(
        yca_core::issuing_ca_fits(&der, "Issuing CA", at),
        Err(Error::NotCa)
    ));
}

#[test]
fn a_validity_longer_than_the_calendar_limits_nothing() {
    // A program may ask for any number of days, up to millions, which end
    // after the last date there is. Signing does not fall over for it: the
    // certificate lives as long as its CA, as with no limit at all.
    let at = now();
    let (_, issuing) = two_tier(ec_key, at);
    for profile in [
        LeafRequest::tls_client("alice").unwrap(),
        LeafRequest::ipsec_gateway(["vpn.example"]).unwrap(),
        LeafRequest::ipsec_client("bob@example.com").unwrap(),
    ] {
        for days in [3_000_000, i64::from(u32::MAX)] {
            let request = profile.clone().valid_for(Duration::days(days)).unwrap();
            let issued = issuing.issue(&request, &ec_key(), at).unwrap();
            assert_eq!(issued.not_after(), issuing.not_after());
        }
    }
    // A web server is cut to 825 days whatever is asked.
    let request = LeafRequest::tls_server(["nas.example"])
        .unwrap()
        .valid_for(Duration::days(i64::from(u32::MAX)))
        .unwrap();
    let issued = issuing.issue(&request, &ec_key(), at).unwrap();
    assert!(issued.not_after() - at <= Duration::days(825));
}

#[test]
fn a_name_with_a_character_that_cannot_be_seen_is_refused() {
    // Each reads as an ordinary name, and is not one: a zero-width space,
    // a mark that turns the text after it the other way, a soft hyphen, a
    // variation selector, an invisible tag, a line break, a terminal's
    // escape sequence.
    for name in [
        "nas\u{200b}.example",
        "admin\u{202e}elpmaxe.nas",
        "na\u{ad}s.example",
        "nas.example\u{fe0f}",
        "nas.example\u{e0041}",
        // At the end, a line break is white space and trimmed like a space.
        "nas\u{2028}.example",
        "nas.example\u{1b}[2K",
    ] {
        for request in [
            LeafRequest::tls_server([name]),
            LeafRequest::tls_server(["fine.example", name]),
            LeafRequest::tls_client(name),
            LeafRequest::ipsec_client(name),
        ] {
            let said = match request {
                Err(Error::InvalidRequest(said)) => said,
                other => panic!("{name:?} was taken: {other:?}"),
            };
            // The message shows what is there, where it cannot be seen.
            assert!(said.contains("cannot be seen"), "{said}");
            assert!(said.contains("\\u{"), "{said}");
            assert!(!said.chars().any(yca_core::is_hidden), "{said:?}");
        }
    }
    // Letters of any script are seen, and stay a client's name.
    assert_eq!(
        LeafRequest::tls_client("Jiří Novák").unwrap().names(),
        ["Jiří Novák"]
    );
    assert_eq!(
        yca_core::with_hidden_shown("a\u{200b}b\u{202e}c"),
        "a\\u{200b}b\\u{202e}c"
    );
}

#[test]
fn a_server_is_named_by_host_names_and_addresses_alone() {
    for name in [
        "nas.example.com",
        "*.example.com",
        "*.home.lan",
        "nas",
        "my_nas.lan",
        "a-b.example",
        "xn--bcher-kva.example",
        "192.168.1.20",
        "2001:db8::1",
        "::1",
    ] {
        LeafRequest::tls_server([name]).unwrap_or_else(|e| panic!("{name}: {e}"));
        LeafRequest::ipsec_gateway([name]).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    // What a person may well type, and a certificate cannot be matched
    // by: a web address, a port, brackets, a network, an address with a
    // number too large, an e-mail address, a space, hyphens at the ends,
    // a wildcard anywhere but at the start, dots out of place, a label or
    // a name too long.
    let long_label = format!("{}.example", "a".repeat(64));
    let long_name = format!("{}.example", vec!["a".repeat(60); 5].join("."));
    for name in [
        "https://nas.example",
        "nas.example:8443",
        "192.168.1.20:8443",
        "[fd00::1]",
        "192.168.1.0/24",
        "192.168.1.300",
        "alice@nas.example",
        "nas example",
        "-nas.example",
        "nas-.example",
        "*",
        "*.*.example",
        "foo.*.example",
        "nas..example",
        ".nas.example",
        "nas.example.",
        &long_label,
        &long_name,
    ] {
        let said = match LeafRequest::tls_server(["fine.example", name]) {
            Err(Error::InvalidRequest(said)) => said,
            other => panic!("{name} was taken: {other:?}"),
        };
        assert!(
            said.contains("is not a host name or an IP address"),
            "{said}"
        );
    }
    // A name with letters outside ASCII is told how it can be written.
    let said = match LeafRequest::ipsec_gateway(["bücher.example"]) {
        Err(Error::InvalidRequest(said)) => said,
        other => panic!("taken: {other:?}"),
    };
    assert!(said.contains("xn--"), "{said}");
    // Devices take a * over one label for no name at all, and an IPv4
    // address written as IPv6 for another address than the one they
    // reached. Both are told how to write it so that it matches.
    for (name, told) in [
        ("*.lan", "a * needs two parts after it"),
        ("*.localhost", "a * needs two parts after it"),
        ("::ffff:192.168.1.20", "write the address as 192.168.1.20"),
        ("::FFFF:C0A8:0114", "write the address as 192.168.1.20"),
    ] {
        for refused in [
            LeafRequest::tls_server([name]),
            LeafRequest::ipsec_gateway([name]),
        ] {
            match refused {
                Err(Error::InvalidRequest(said)) => assert!(said.contains(told), "{said}"),
                other => panic!("{name} was taken: {other:?}"),
            }
        }
    }
}

#[test]
fn a_vpn_client_with_an_at_sign_is_an_e_mail_address() {
    for name in ["alice@example.com", "a.b+c@sub.example"] {
        LeafRequest::ipsec_client(name).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    for name in [
        "@example.com",
        "alice@",
        "a@b@example.com",
        "alice@exa mple.com",
        "alice smith@example.com",
        "alice@*.example.com",
        "jiří@example.com",
    ] {
        let said = match LeafRequest::ipsec_client(name) {
            Err(Error::InvalidRequest(said)) => said,
            other => panic!("{name} was taken: {other:?}"),
        };
        assert!(said.contains("not an e-mail address"), "{said}");
    }
    // Other names of clients are names, written as their owners like.
    for name in ["alice", "Jiří Novák", "laptop of alice"] {
        LeafRequest::ipsec_client(name).unwrap();
        LeafRequest::tls_client(name).unwrap();
    }
    // A TLS client's name is never an e-mail address in the certificate.
    LeafRequest::tls_client("a@b").unwrap();
}

#[test]
fn an_expired_ca_issues_nothing() {
    let at = now();
    let (root, issuing) = two_tier(ec_key, at);
    let later = root.not_after() + Duration::seconds(1);
    let request = LeafRequest::tls_client("laptop").unwrap();
    assert!(matches!(
        issuing.issue(&request, &ec_key(), later),
        Err(Error::CaExpired)
    ));
    assert!(matches!(
        root.create_issuing("Late", ec_key(), later),
        Err(Error::CaExpired)
    ));
}

#[test]
fn a_ca_whose_name_has_a_part_twice_signs_nothing() {
    // A root from another tool whose name has two parts of one kind, two
    // OU here. The library yca signs with keeps one part of each kind, so
    // whatever it signed would name a CA with one OU: another CA to a
    // device. Such a CA is not opened to sign, and none is made below it.
    let at = now();
    let key = ec_key();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(1));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.distinguished_name = rcgen::DistinguishedName::new();
    for (kind, value) in [
        (rcgen::DnType::OrganizationName, "Lab"),
        (rcgen::DnType::OrganizationalUnitName, "Lab"),
        (rcgen::DnType::CommonName, "Lab Root CA"),
    ] {
        params.distinguished_name.push(kind, value);
    }
    params.not_before = at - Duration::minutes(5);
    params.not_after = at + Duration::days(3650);
    let made = params.self_signed(&key).unwrap().der().to_vec();
    // rcgen cannot write a part twice either. The O becomes a second OU
    // where it stands, in the subject and in the issuer, which leaves the
    // certificate as long as it was. Its own signature no longer holds,
    // and nothing here looks at it.
    const O: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x0a];
    const OU: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x0b];
    let places: Vec<usize> = made
        .windows(O.len())
        .enumerate()
        .filter(|(_, bytes)| *bytes == O)
        .map(|(at, _)| at)
        .collect();
    assert_eq!(places.len(), 2);
    let mut der = made;
    for at in places {
        der[at..at + OU.len()].copy_from_slice(&OU);
    }
    assert_eq!(parse(&der).subject().iter_organizational_unit().count(), 2);

    assert!(matches!(
        Authority::load(&der, key),
        Err(Error::CaNameNotCopied)
    ));
    assert!(matches!(
        yca_core::issuing_ca_fits(&der, "Lab Issuing CA", at),
        Err(Error::CaNameNotCopied)
    ));
}

#[test]
fn a_ca_whose_validity_has_not_begun_signs_nothing_yet() {
    // A root from another tool that is valid from tomorrow on, or one on a
    // computer whose clock is behind. Devices refuse what it signs until
    // then, so it signs nothing before: no certificate, no list and no CA
    // below it. The error says from when.
    let at = now();
    let starts = at + Duration::days(1);
    let key = ec_key();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(1));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Future Root CA");
    params.not_before = starts;
    params.not_after = starts + Duration::days(3650);
    let der = params.self_signed(&key).unwrap().der().to_vec();
    let root = Authority::load(&der, key).unwrap();

    let request = LeafRequest::tls_client("laptop").unwrap();
    let refused = root.issue(&request, &ec_key(), at);
    assert!(
        matches!(&refused, Err(Error::CaNotYetValid(_))),
        "{refused:?}"
    );
    let said = refused.unwrap_err().to_string();
    assert!(said.contains(&starts.date().to_string()), "{said}");
    assert!(matches!(
        root.revocation_list(&[], 1, at),
        Err(Error::CaNotYetValid(_))
    ));
    assert!(matches!(
        root.create_issuing("Future Issuing CA", ec_key(), at),
        Err(Error::CaNotYetValid(_))
    ));
    // Asked before a key is made for a CA below it, too.
    assert!(matches!(
        yca_core::issuing_ca_fits(&der, "Future Issuing CA", at),
        Err(Error::CaNotYetValid(_))
    ));

    // From then on it signs.
    let later = starts + Duration::minutes(1);
    root.issue(&request, &ec_key(), later).unwrap();
    root.revocation_list(&[], 1, later).unwrap();
    root.create_issuing("Future Issuing CA", ec_key(), later)
        .unwrap();
}

#[test]
fn requests_need_a_name() {
    assert!(matches!(
        LeafRequest::tls_server(Vec::<String>::new()),
        Err(Error::InvalidRequest(_))
    ));
    assert!(matches!(
        LeafRequest::tls_client("  "),
        Err(Error::InvalidRequest(_))
    ));
    assert!(matches!(
        Authority::create_root(" ", ec_key(), now()),
        Err(Error::InvalidRequest(_))
    ));
}

/// A signer that claims one public key but signs with another, like a CA
/// certificate paired with the wrong YubiKey slot.
struct MismatchedKey {
    claimed: KeyPair,
    actual: KeyPair,
}

impl yca_core::PublicKeyData for MismatchedKey {
    fn der_bytes(&self) -> &[u8] {
        self.claimed.der_bytes()
    }

    fn algorithm(&self) -> &'static yca_core::SignatureAlgorithm {
        self.claimed.algorithm()
    }
}

impl yca_core::SigningKey for MismatchedKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.actual.sign(msg)
    }
}

#[test]
fn a_signature_from_the_wrong_private_key_never_leaves_the_library() {
    use yca_core::PublicKeyData;

    let at = now();
    let mismatched = || MismatchedKey {
        claimed: ec_key(),
        actual: ec_key(),
    };

    // A root whose own signature does not verify is refused.
    assert!(matches!(
        Authority::create_root("Root", mismatched(), at),
        Err(Error::KeyMismatch)
    ));

    // So is everything signed by a CA opened with such a key. `load` alone
    // cannot tell, because the public keys do match.
    let honest = ec_key();
    let root = Authority::create_root("Root", &honest, at).unwrap();
    let claimed = KeyPair::try_from(honest.serialize_der()).unwrap();
    assert_eq!(claimed.der_bytes(), honest.der_bytes());
    let impostor = Authority::load(
        root.certificate_der(),
        MismatchedKey {
            claimed,
            actual: ec_key(),
        },
    )
    .unwrap();
    assert!(matches!(
        impostor.issue(&LeafRequest::tls_client("laptop").unwrap(), &ec_key(), at),
        Err(Error::KeyMismatch)
    ));
    assert!(matches!(
        impostor.create_issuing("Issuing", ec_key(), at),
        Err(Error::KeyMismatch)
    ));
}

#[test]
fn full_chain_with_p384_keys() {
    // The curve of the CA keys already in use on the YubiKeys.
    check_full_chain(|| KeyPair::generate_for(&yca_core::PKCS_ECDSA_P384_SHA384).unwrap());
}

#[test]
fn a_requested_validity_shortens_but_never_extends() {
    let at = now();
    let (_, issuing) = two_tier(ec_key, at);
    let lifetime = |request: LeafRequest| {
        let leaf = issuing.issue(&request, &ec_key(), at).unwrap();
        let cert = parse(leaf.der());
        let validity = cert.validity();
        validity.not_after.to_datetime() - validity.not_before.to_datetime()
    };
    let one_second = Duration::seconds(1);

    let short = LeafRequest::tls_client("laptop")
        .unwrap()
        .valid_for(Duration::days(1))
        .unwrap();
    assert_eq!(lifetime(short), Duration::days(1) - one_second);

    // Asking for more than the platform accepts still gives 825 days.
    let long = LeafRequest::tls_server(["foo.example"])
        .unwrap()
        .valid_for(Duration::days(5000))
        .unwrap();
    assert_eq!(lifetime(long), Duration::days(825) - one_second);

    // Asking for more than the CA has left gives what the CA has left.
    let beyond_ca = LeafRequest::tls_client("laptop")
        .unwrap()
        .valid_for(Duration::days(365 * 100))
        .unwrap();
    let leaf = issuing.issue(&beyond_ca, &ec_key(), at).unwrap();
    assert_eq!(leaf.not_after(), issuing.not_after());

    assert!(matches!(
        LeafRequest::tls_client("laptop")
            .unwrap()
            .valid_for(Duration::ZERO),
        Err(Error::InvalidRequest(_))
    ));
}
