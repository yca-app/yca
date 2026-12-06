//! The workspace folder and its register, exercised with in-memory keys.

use std::fs;

use time::{Duration, OffsetDateTime};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
use yca_core::device::CaRole;
use yca_core::{
    Attestation, Authority, Error, ExportFile, ExportForm, ExportSource, KeyKind, KeyPair,
    LeafProfile, LeafRequest, P12Encryption, PKCS_ECDSA_P256_SHA256, Repack, Status, Store, export,
};

const ROOT_KEY: u32 = 1001;
const ISSUING_KEY: u32 = 1002;

fn key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn parse(der: &[u8]) -> X509Certificate<'_> {
    X509Certificate::from_der(der).unwrap().1
}

struct Pki {
    root: Authority<KeyPair>,
    issuing: Authority<KeyPair>,
    store: Store,
    _dir: tempfile::TempDir,
}

/// A root, an issuing CA and a folder that knows both.
fn pki() -> Pki {
    let at = now();
    let root = Authority::create_root("Test Root CA", key(), at).unwrap();
    let issuing = root.create_issuing("Test Issuing CA", key(), at).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut store =
        Store::create(dir.path().join("pki"), root.certificate_der(), ROOT_KEY).unwrap();
    store
        .set_issuing(issuing.certificate_der(), ISSUING_KEY)
        .unwrap();
    Pki {
        root,
        issuing,
        store,
        _dir: dir,
    }
}

#[test]
fn a_new_folder_knows_its_cas() {
    let pki = pki();
    let root = pki.store.ca(CaRole::Root).unwrap();
    assert_eq!(root.subject, "CN=Test Root CA");
    assert_eq!(root.yubikey, ROOT_KEY);
    assert_eq!(root.not_after, pki.root.not_after());
    let issuing = pki.store.ca(CaRole::Issuing).unwrap();
    assert_eq!(issuing.subject, "CN=Test Issuing CA");
    assert_eq!(issuing.yubikey, ISSUING_KEY);

    assert_eq!(
        pki.store.ca_certificate_der(CaRole::Root).unwrap(),
        pki.root.certificate_der()
    );
    assert_eq!(
        pki.store.ca_certificate_der(CaRole::Issuing).unwrap(),
        pki.issuing.certificate_der()
    );
    assert!(pki.store.records().is_empty());
}

#[test]
fn a_root_with_no_room_for_a_ca_below_it_keeps_its_workspace_to_itself() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyUsagePurpose};

    // A root and an issuing CA from another tool, which made the issuing
    // CA although the root's certificate has no room for one (path length
    // zero). Devices refuse what that issuing CA signs.
    let at = now();
    let ca = |name: &str, room: u8| {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(room));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.distinguished_name.push(DnType::CommonName, name);
        params.not_before = at - Duration::minutes(5);
        params.not_after = at + Duration::days(3650);
        params
    };
    let root_key = key();
    let root_der = ca("Foreign Root CA", 0)
        .self_signed(&root_key)
        .unwrap()
        .der()
        .to_vec();
    let signer = Issuer::from_ca_cert_der(&root_der.clone().into(), &root_key).unwrap();
    let issuing_der = ca("Foreign Issuing CA", 0)
        .signed_by(&key(), &signer)
        .unwrap()
        .der()
        .to_vec();

    // The root is taken over, and signs certificates itself.
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::create(dir.path().join("pki"), &root_der, ROOT_KEY).unwrap();
    assert_eq!(store.everyday_ca(), CaRole::Root);
    // The window is told, so that it offers no issuing CA for this root.
    assert!(
        !yca_core::view::workspace(&store)
            .unwrap()
            .root
            .allows_ca_below
    );

    // The issuing CA is not entered, though the root signed it.
    let refused = store.set_issuing(&issuing_der, ISSUING_KEY);
    assert!(
        matches!(&refused, Err(Error::Store(why)) if why.contains("cannot have an issuing CA below it")),
        "{refused:?}"
    );
    assert!(store.ca(CaRole::Issuing).is_none());
    assert!(
        Store::open(store.dir())
            .unwrap()
            .ca(CaRole::Issuing)
            .is_none()
    );

    // A root that yca made has room for its issuing CA, and says so.
    let own = pki();
    let shown = yca_core::view::workspace(&own.store).unwrap();
    assert!(shown.root.allows_ca_below);
    assert!(!shown.issuing.unwrap().allows_ca_below);
}

#[test]
fn a_certificate_that_cannot_sign_certificates_starts_no_workspace() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyUsagePurpose};

    // Marked as a CA, but its key usage leaves certificate signing out.
    let at = now();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    params.key_usages = vec![KeyUsagePurpose::CrlSign];
    params
        .distinguished_name
        .push(DnType::CommonName, "CA In Name Only");
    params.not_before = at - Duration::minutes(5);
    params.not_after = at + Duration::days(3650);
    let der = params.self_signed(&key()).unwrap().der().to_vec();

    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        Store::create(dir.path().join("pki"), &der, ROOT_KEY),
        Err(Error::NotCa)
    ));
    assert!(!dir.path().join("pki/ca.toml").exists());
}

#[test]
fn a_workspace_a_program_asks_for_starts_only_where_nothing_is() {
    let dir = tempfile::tempdir().unwrap();
    // Not there yet, or there and empty: free.
    Store::can_start_afresh_in(dir.path().join("new")).unwrap();
    let empty = dir.path().join("empty");
    fs::create_dir(&empty).unwrap();
    Store::can_start_afresh_in(&empty).unwrap();
    // What Finder leaves in a folder that was looked at is nothing.
    fs::write(empty.join(".DS_Store"), "").unwrap();
    Store::can_start_afresh_in(&empty).unwrap();

    // Anything else in it is somebody's, and a workspace started there
    // would write its own files of the same names over it.
    let notes = dir.path().join("notes");
    fs::create_dir(&notes).unwrap();
    fs::write(notes.join("README.txt"), "mine").unwrap();
    let refused = Store::can_start_afresh_in(&notes);
    assert!(
        matches!(&refused, Err(Error::Store(why)) if why.contains("is not empty")),
        "{refused:?}"
    );
    // A person who picks such a folder themselves may have it, as before.
    Store::can_start_in(&notes).unwrap();

    // A workspace is no place to start another one, either way.
    let pki = pki();
    assert!(Store::can_start_afresh_in(pki.store.dir()).is_err());
    assert!(Store::can_start_in(pki.store.dir()).is_err());
}

#[test]
fn an_issuing_ca_is_told_to_belong_before_there_is_a_workspace() {
    let at = now();
    let root = Authority::create_root("Test Root CA", key(), at).unwrap();
    let issuing = root.create_issuing("Test Issuing CA", key(), at).unwrap();
    let other = Authority::create_root("Other Root CA", key(), at).unwrap();

    yca_core::issuing_ca_belongs(root.certificate_der(), issuing.certificate_der()).unwrap();
    // Another root did not sign it, and a root is nobody's issuing CA.
    for (root_der, issuing_der) in [
        (other.certificate_der(), issuing.certificate_der()),
        (root.certificate_der(), root.certificate_der()),
        (root.certificate_der(), other.certificate_der()),
    ] {
        assert!(matches!(
            yca_core::issuing_ca_belongs(root_der, issuing_der),
            Err(Error::Store(_))
        ));
    }
}

/// Opens a workspace on a thread of its own, and gives up on it if that
/// takes longer than any reading of a few files can.
fn opened_in_time(dir: &std::path::Path) -> Result<Store, Error> {
    let (tell, told) = std::sync::mpsc::channel();
    let dir = dir.to_owned();
    std::thread::spawn(move || {
        let _ = tell.send(Store::open(dir));
    });
    told.recv_timeout(std::time::Duration::from_secs(10))
        .expect("opening the workspace waits on something")
}

#[test]
fn a_workspace_file_that_is_no_file_is_refused_and_not_waited_on() {
    // An agent names the workspace of its request, and the window opens it
    // before the person sees anything. What is in the folder is not
    // yca's alone: a link to a device without end, or a pipe nothing
    // writes to, put where a file of the workspace is expected, would
    // stop whoever reads it.
    let pki = pki();
    let dir = pki.store.dir().to_owned();
    for name in ["ca.toml", "index.toml", "root.pem"] {
        let file = dir.join(name);
        let kept = fs::read(&file).unwrap();

        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink("/dev/zero", &file).unwrap();
        let refused = opened_in_time(&dir);
        assert!(
            matches!(&refused, Err(Error::Store(why)) if why.contains("is not an ordinary file")),
            "{name}: {:?}",
            refused.err()
        );

        fs::remove_file(&file).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&file)
                .status()
                .unwrap()
                .success()
        );
        let refused = opened_in_time(&dir);
        assert!(
            matches!(&refused, Err(Error::Store(why)) if why.contains("is not an ordinary file")),
            "{name}: {:?}",
            refused.err()
        );

        fs::remove_file(&file).unwrap();
        fs::write(&file, kept).unwrap();
    }
    opened_in_time(&dir).unwrap();

    // The root certificate for devices is written again in place of
    // whatever stands where it goes, instead of being read from it.
    let for_devices = pki.store.root_for_devices().unwrap();
    let kept = fs::read(&for_devices).unwrap();
    fs::remove_file(&for_devices).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&for_devices)
            .status()
            .unwrap()
            .success()
    );
    let (tell, told) = std::sync::mpsc::channel();
    let store = Store::open(&dir).unwrap();
    std::thread::spawn(move || {
        let _ = tell.send(store.root_for_devices().map(|_| ()));
    });
    told.recv_timeout(std::time::Duration::from_secs(10))
        .expect("the root certificate for devices waits on a pipe")
        .unwrap();
    assert_eq!(fs::read(&for_devices).unwrap(), kept);
}

#[test]
fn a_folder_with_the_root_alone_signs_with_it() {
    // The whole authority on one YubiKey: no issuing CA, so the root is
    // what signs from day to day.
    let at = now();
    let root = Authority::create_root("Lone Root CA", key(), at).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut store =
        Store::create(dir.path().join("pki"), root.certificate_der(), ROOT_KEY).unwrap();
    assert_eq!(store.everyday_ca(), CaRole::Root);

    let request = LeafRequest::tls_server(["nas.example"]).unwrap();
    let issued = root.issue(&request, &key(), at).unwrap();
    store
        .record(&issued, &request, store.everyday_ca(), None, at)
        .unwrap();
    let reopened = Store::open(store.dir()).unwrap();
    assert_eq!(reopened.everyday_ca(), CaRole::Root);
    assert_eq!(reopened.records()[0].issued_by, CaRole::Root);

    // An issuing CA added later, on a second YubiKey, takes over.
    let issuing = root.create_issuing("Later Issuing CA", key(), at).unwrap();
    store
        .set_issuing(issuing.certificate_der(), ISSUING_KEY)
        .unwrap();
    assert_eq!(store.everyday_ca(), CaRole::Issuing);
}

#[test]
fn issued_certificates_survive_closing_and_reopening() {
    let mut pki = pki();
    let at = now();
    let request = LeafRequest::tls_server(["foo.example", "192.0.2.10"]).unwrap();
    let issued = pki.issuing.issue(&request, &key(), at).unwrap();
    let serial = issued.serial().unwrap();
    pki.store
        .record(&issued, &request, CaRole::Issuing, None, at)
        .unwrap();

    let reopened = Store::open(pki.store.dir()).unwrap();
    assert_eq!(reopened.records(), pki.store.records());
    let record = &reopened.records()[0];
    assert_eq!(record.serial, serial);
    assert_eq!(record.profile, LeafProfile::TlsServer);
    assert_eq!(record.names, ["foo.example", "192.0.2.10"]);
    assert_eq!(record.issued_by, CaRole::Issuing);
    assert_eq!(record.not_after, issued.not_after());
    assert_eq!(record.revoked_at, None);
    assert_eq!(reopened.certificate_der(record).unwrap(), issued.der());
    assert_eq!(reopened.ca(CaRole::Issuing), pki.store.ca(CaRole::Issuing));
}

#[test]
fn the_folder_is_plain_files_other_tools_can_read() {
    let mut pki = pki();
    let at = now();
    let request = LeafRequest::ipsec_client("alice@example.com").unwrap();
    let issued = pki.issuing.issue(&request, &key(), at).unwrap();
    pki.store
        .record(&issued, &request, CaRole::Issuing, None, at)
        .unwrap();
    let dir = pki.store.dir();

    let meta = fs::read_to_string(dir.join("ca.toml")).unwrap();
    assert!(meta.contains("[root]") && meta.contains("[issuing]"));
    assert!(meta.contains(&format!("yubikey = {ROOT_KEY}")));

    let index = fs::read_to_string(dir.join("index.toml")).unwrap();
    assert!(index.contains("[[certificate]]"));
    assert!(index.contains("profile = \"ipsec-client\""));
    assert!(index.contains("issued_by = \"issuing\""));
    assert!(index.contains("alice@example.com"));

    // The certificate has a folder named after it, for the files that go
    // onto the device, and the register keeps a copy of its own.
    assert!(dir.join("certificates/alice@example.com").is_dir());
    let stored = dir.join(format!("register/{}.pem", issued.serial().unwrap()));
    assert_eq!(fs::read_to_string(stored).unwrap(), issued.pem());
    assert!(
        fs::read_to_string(dir.join("root.pem"))
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----")
    );

    // The register writes no private key of its own accord: one only
    // gets here with the files of a certificate that was issued with it.
    for entry in walk(dir) {
        // Not every file is text: the root CA for devices is binary.
        let contents = fs::read(&entry).unwrap();
        let text = String::from_utf8_lossy(&contents);
        assert!(!text.contains("PRIVATE KEY"), "{}", entry.display());
        assert!(!entry.to_string_lossy().ends_with(".tmp"));
    }

    // The folder tells whoever comes across it what it is, and accounts
    // for everything that lies next to the explanation.
    let readme = fs::read_to_string(dir.join("README.txt")).unwrap();
    assert!(readme.contains("What about private keys"));
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        // What devices are given of the CAs carries their own names.
        let named_after_ca = ["Test Root CA.crt", "Test Issuing CA.crt"].contains(&&*name)
            && readme.contains("The .crt files");
        assert!(
            name == "README.txt" || named_after_ca || readme.contains(&name),
            "README.txt does not mention {name}"
        );
    }
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(walk(&path));
        } else {
            files.push(path);
        }
    }
    files
}

#[test]
fn status_follows_the_calendar_and_revocation() {
    let mut pki = pki();
    let at = now();
    let request = LeafRequest::tls_server(["foo.example"])
        .unwrap()
        .valid_for(Duration::days(90))
        .unwrap();
    let issued = pki.issuing.issue(&request, &key(), at).unwrap();
    let serial = issued.serial().unwrap();
    pki.store
        .record(&issued, &request, CaRole::Issuing, None, at)
        .unwrap();
    let record = pki.store.records()[0].clone();

    assert_eq!(record.status(at), Status::Valid);
    assert_eq!(record.status(at + Duration::days(59)), Status::Valid);
    assert_eq!(record.status(at + Duration::days(61)), Status::ExpiresSoon);
    assert_eq!(record.status(at + Duration::days(91)), Status::Expired);

    let revoked = pki.store.revoke(&serial, at).unwrap().clone();
    assert!(revoked.revoked_at.is_some());
    assert_eq!(revoked.status(at), Status::Revoked);
    // Revoked stays revoked, even after it would have expired.
    assert_eq!(revoked.status(at + Duration::days(365)), Status::Revoked);
    assert!(matches!(
        pki.store.revoke(&serial, at),
        Err(Error::Store(_))
    ));

    let reopened = Store::open(pki.store.dir()).unwrap();
    assert_eq!(reopened.records()[0], revoked);
}

#[test]
fn a_certificate_is_found_by_the_start_of_its_serial() {
    let mut pki = pki();
    let at = now();
    let request = LeafRequest::tls_client("laptop").unwrap();
    let mut serials = Vec::new();
    for _ in 0..3 {
        let issued = pki.issuing.issue(&request, &key(), at).unwrap();
        serials.push(issued.serial().unwrap());
        pki.store
            .record(&issued, &request, CaRole::Issuing, None, at)
            .unwrap();
    }

    let full = &serials[1];
    assert_eq!(&pki.store.find(full).unwrap().serial, full);
    assert_eq!(&pki.store.find(&full[..12]).unwrap().serial, full);
    assert_eq!(&pki.store.find(&full.to_uppercase()).unwrap().serial, full);
    assert!(matches!(pki.store.find("zz"), Err(Error::Store(_))));
    assert!(matches!(pki.store.find(""), Err(Error::Store(_))));
}

#[test]
fn reissuing_changes_the_name_and_keeps_the_key() {
    let mut pki = pki();
    let at = now();
    let device_key = key();
    let old_request = LeafRequest::tls_server(["switch-old.example"]).unwrap();
    let old = pki.issuing.issue(&old_request, &device_key, at).unwrap();
    let old_serial = old.serial().unwrap();
    pki.store
        .record(&old, &old_request, CaRole::Issuing, None, at)
        .unwrap();

    // Later: only the register and the YubiKey are at hand, not the
    // device's private key.
    let record = pki.store.find(&old_serial).unwrap().clone();
    let previous = pki.store.certificate_der(&record).unwrap();
    let new_request = LeafRequest::for_profile(record.profile, ["switch-new.example"]).unwrap();
    let new = pki.issuing.reissue(&new_request, &previous, at).unwrap();
    pki.store
        .record(&new, &new_request, record.issued_by, Some(&old_serial), at)
        .unwrap();

    let old_cert = parse(old.der());
    let new_cert = parse(new.der());
    assert_eq!(new_cert.public_key().raw, old_cert.public_key().raw);
    assert_ne!(new_cert.serial, old_cert.serial);
    new_cert
        .verify_signature(Some(parse(pki.issuing.certificate_der()).public_key()))
        .unwrap();
    let san = new_cert.subject_alternative_name().unwrap().unwrap().value;
    assert_eq!(
        san.general_names,
        vec![GeneralName::DNSName("switch-new.example")]
    );

    let replacement = pki.store.records().last().unwrap();
    assert_eq!(replacement.replaces.as_deref(), Some(old_serial.as_str()));
    assert_eq!(replacement.names, ["switch-new.example"]);
    // The old certificate is untouched until someone revokes it.
    assert_eq!(
        pki.store.find(&old_serial).unwrap().status(at),
        Status::Valid
    );
}

#[test]
fn a_certificate_issued_by_the_root_is_recorded_as_such() {
    let mut pki = pki();
    let at = now();
    let request = LeafRequest::tls_server(["old-switch.example"]).unwrap();
    let issued = pki.root.issue(&request, &key(), at).unwrap();
    let record = pki
        .store
        .record(&issued, &request, CaRole::Root, None, at)
        .unwrap();
    assert_eq!(record.issued_by, CaRole::Root);
}

#[test]
fn the_register_refuses_what_does_not_belong() {
    let mut pki = pki();
    let at = now();
    let request = LeafRequest::tls_client("laptop").unwrap();

    // Signed by the issuing CA but claimed for the root, and the reverse.
    let by_issuing = pki.issuing.issue(&request, &key(), at).unwrap();
    assert!(matches!(
        pki.store
            .record(&by_issuing, &request, CaRole::Root, None, at),
        Err(Error::Store(_))
    ));

    // Signed by a CA of some other PKI.
    let stranger = Authority::create_root("Other Root", key(), at).unwrap();
    let foreign = stranger.issue(&request, &key(), at).unwrap();
    assert!(matches!(
        pki.store
            .record(&foreign, &request, CaRole::Issuing, None, at),
        Err(Error::Store(_))
    ));
    assert!(pki.store.records().is_empty());

    // The same certificate twice.
    pki.store
        .record(&by_issuing, &request, CaRole::Issuing, None, at)
        .unwrap();
    assert!(matches!(
        pki.store
            .record(&by_issuing, &request, CaRole::Issuing, None, at),
        Err(Error::Store(_))
    ));
    assert_eq!(pki.store.records().len(), 1);
}

#[test]
fn a_folder_holds_exactly_one_pki() {
    let pki = pki();
    let other_root = Authority::create_root("Other Root", key(), now()).unwrap();
    assert!(matches!(
        Store::create(pki.store.dir(), other_root.certificate_der(), 7),
        Err(Error::Store(_))
    ));

    let empty = tempfile::tempdir().unwrap();
    assert!(matches!(Store::open(empty.path()), Err(Error::Store(_))));
}

#[test]
fn only_real_cas_are_accepted() {
    let at = now();
    let root = Authority::create_root("Root", key(), at).unwrap();
    let issuing = root.create_issuing("Issuing", key(), at).unwrap();
    let leaf = issuing
        .issue(&LeafRequest::tls_client("laptop").unwrap(), &key(), at)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();

    // The root must be a self-signed CA.
    assert!(matches!(
        Store::create(dir.path().join("a"), issuing.certificate_der(), 1),
        Err(Error::Store(_))
    ));
    assert!(matches!(
        Store::create(dir.path().join("b"), leaf.der(), 1),
        Err(Error::NotCa)
    ));

    // The issuing CA must be signed by this root.
    let mut store = Store::create(dir.path().join("c"), root.certificate_der(), 1).unwrap();
    let other_root = Authority::create_root("Other Root", key(), at).unwrap();
    let other_issuing = other_root
        .create_issuing("Other Issuing", key(), at)
        .unwrap();
    assert!(matches!(
        store.set_issuing(other_issuing.certificate_der(), 2),
        Err(Error::Store(_))
    ));
    assert!(matches!(
        store.set_issuing(root.certificate_der(), 2),
        Err(Error::Store(_))
    ));
    assert!(store.ca(CaRole::Issuing).is_none());
    assert!(matches!(
        store.ca_certificate_der(CaRole::Issuing),
        Err(Error::Store(_))
    ));
}

#[test]
fn client_profiles_take_exactly_one_name() {
    assert!(LeafRequest::for_profile(LeafProfile::TlsClient, ["a", "b"]).is_err());
    assert!(LeafRequest::for_profile(LeafProfile::IpsecClient, ["a"]).is_ok());
    assert!(LeafRequest::for_profile(LeafProfile::TlsServer, ["a", "b"]).is_ok());
    assert!(LeafRequest::for_profile(LeafProfile::IpsecGateway, Vec::<String>::new()).is_err());
}

#[test]
fn a_replaced_issuing_ca_is_kept_and_its_certificates_are_not_the_new_ones() {
    let mut pki = pki();
    let at = now();
    let request = LeafRequest::tls_client("laptop").unwrap();
    let by_old = pki.issuing.issue(&request, &key(), at).unwrap();
    let old_serial = by_old.serial().unwrap();
    pki.store
        .record(&by_old, &request, CaRole::Issuing, None, at)
        .unwrap();
    let old_certificate = pki.issuing.certificate_der().to_vec();

    // The issuing YubiKey is lost: the root signs a new issuing CA.
    let replacement = pki
        .root
        .create_issuing("Second Issuing CA", key(), at)
        .unwrap();
    pki.store
        .set_issuing(replacement.certificate_der(), 2002)
        .unwrap();
    assert_eq!(pki.store.ca(CaRole::Issuing).unwrap().yubikey, 2002);
    assert_eq!(
        pki.store.ca_certificate_der(CaRole::Issuing).unwrap(),
        replacement.certificate_der()
    );

    // The old certificate is still on file, for the chains that need it.
    let retired: Vec<_> = fs::read_dir(pki.store.dir().join("retired"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(retired.len(), 1);
    let kept = pem::parse(fs::read_to_string(&retired[0]).unwrap()).unwrap();
    assert_eq!(kept.contents(), old_certificate.as_slice());

    // The new CA issues and revokes its own certificates only.
    let by_new = replacement.issue(&request, &key(), at).unwrap();
    let new_serial = by_new.serial().unwrap();
    pki.store
        .record(&by_new, &request, CaRole::Issuing, None, at)
        .unwrap();
    let old_record = pki.store.find(&old_serial).unwrap();
    let new_record = pki.store.find(&new_serial).unwrap();
    assert!(old_record.issuer_key_id.is_some());
    assert_ne!(old_record.issuer_key_id, new_record.issuer_key_id);

    // With the old CA's key gone no list can name its certificates, so
    // the register does not pretend to revoke one.
    assert_eq!(
        pki.store
            .retired_issuer(pki.store.find(&old_serial).unwrap())
            .map(|ca| ca.subject.as_str()),
        Some("CN=Test Issuing CA")
    );
    assert!(
        pki.store
            .retired_issuer(pki.store.find(&new_serial).unwrap())
            .is_none()
    );
    assert!(matches!(
        pki.store.revoke(&old_serial, at),
        Err(Error::Store(_))
    ));
    pki.store.revoke(&new_serial, at).unwrap();
    let on_list: Vec<_> = pki
        .store
        .revoked(CaRole::Issuing, at)
        .into_iter()
        .map(|entry| entry.serial)
        .collect();
    assert_eq!(on_list, vec![new_serial]);

    // A certificate of the old CA is refused as one of the new CA.
    let late = pki.issuing.issue(&request, &key(), at).unwrap();
    assert!(matches!(
        pki.store.record(&late, &request, CaRole::Issuing, None, at),
        Err(Error::Store(_))
    ));

    // Setting the same issuing CA again retires nothing.
    pki.store
        .set_issuing(replacement.certificate_der(), 2002)
        .unwrap();
    assert_eq!(
        fs::read_dir(pki.store.dir().join("retired"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn deleting_takes_a_certificate_out_of_the_register_and_the_folder() {
    let mut pki = pki();
    let at = now();
    let request = LeafRequest::tls_server(["nas.example"]).unwrap();
    let kept = pki.issuing.issue(&request, &key(), at).unwrap();
    let gone = pki.issuing.issue(&request, &key(), at).unwrap();
    for issued in [&kept, &gone] {
        pki.store
            .record(issued, &request, CaRole::Issuing, None, at)
            .unwrap();
    }
    let gone_serial = gone.serial().unwrap();
    // The second certificate of the same name got a folder with a number.
    let copy = pki.store.dir().join(format!("register/{gone_serial}.pem"));
    assert!(copy.exists());
    assert!(pki.store.dir().join("certificates/nas.example 2").is_dir());
    assert_eq!(
        pki.store
            .certificate_location(pki.store.find(&gone_serial).unwrap()),
        Some(pki.store.dir().join("certificates/nas.example 2"))
    );

    let deleted = pki.store.delete(&gone_serial[..8], at).unwrap();
    assert_eq!(deleted.record.serial, gone_serial);
    // It was never revoked, so nothing of it has to stay.
    assert!(!deleted.revocation_kept);
    assert!(!copy.exists());
    // Its folder went with it; the other certificate's is untouched.
    assert!(!pki.store.dir().join("certificates/nas.example 2").exists());
    assert!(pki.store.dir().join("certificates/nas.example").is_dir());
    assert!(
        pki.store
            .dir()
            .join(format!("register/{}.pem", kept.serial().unwrap()))
            .exists()
    );
    assert!(pki.store.revoked(CaRole::Issuing, at).is_empty());

    let reopened = Store::open(pki.store.dir()).unwrap();
    let left: Vec<_> = reopened.records().iter().map(|r| &r.serial).collect();
    assert_eq!(left, [&kept.serial().unwrap()]);
    assert!(matches!(
        pki.store.delete(&gone_serial, at),
        Err(Error::Store(_))
    ));
}

#[test]
fn a_deleted_certificate_stays_revoked_until_it_would_have_expired() {
    let mut pki = pki();
    let at = now();
    let request = LeafRequest::tls_client("laptop")
        .unwrap()
        .valid_for(Duration::days(30))
        .unwrap();
    let issued = pki.issuing.issue(&request, &key(), at).unwrap();
    let serial = issued.serial().unwrap();
    pki.store
        .record(&issued, &request, CaRole::Issuing, None, at)
        .unwrap();
    pki.store.revoke(&serial, at).unwrap();

    let deleted = pki.store.delete(&serial, at).unwrap();
    assert!(deleted.revocation_kept);
    assert!(pki.store.records().is_empty());

    // Gone from the register, but the revocation list goes on naming it,
    // also after the folder was closed and opened again.
    let mut reopened = Store::open(pki.store.dir()).unwrap();
    let listed = reopened.revoked(CaRole::Issuing, at);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].serial, serial);
    assert_eq!(
        reopened.crl_status(CaRole::Issuing, at).unwrap().unlisted,
        1
    );
    assert!(reopened.revoked(CaRole::Root, at).is_empty());

    // Once it would have expired nobody accepts it anyway: the list drops
    // it, and the next deletion clears what was kept of it.
    let later = at + Duration::days(31);
    assert!(reopened.revoked(CaRole::Issuing, later).is_empty());
    let other = pki.issuing.issue(&request, &key(), at).unwrap();
    reopened
        .record(&other, &request, CaRole::Issuing, None, at)
        .unwrap();
    reopened.delete(&other.serial().unwrap(), later).unwrap();
    let index = fs::read_to_string(reopened.dir().join("index.toml")).unwrap();
    assert!(!index.contains(&serial), "{index}");
}

#[test]
fn a_revoked_certificate_that_expired_leaves_nothing_behind() {
    let mut pki = pki();
    let at = now();
    let request = LeafRequest::tls_client("laptop")
        .unwrap()
        .valid_for(Duration::days(30))
        .unwrap();
    let issued = pki.issuing.issue(&request, &key(), at).unwrap();
    let serial = issued.serial().unwrap();
    pki.store
        .record(&issued, &request, CaRole::Issuing, None, at)
        .unwrap();
    pki.store.revoke(&serial, at).unwrap();

    let deleted = pki.store.delete(&serial, at + Duration::days(31)).unwrap();
    assert!(!deleted.revocation_kept);
    let index = fs::read_to_string(pki.store.dir().join("index.toml")).unwrap();
    assert!(!index.contains(&serial), "{index}");
}

#[test]
fn a_certificate_revoked_before_its_ca_was_replaced_drops_off_the_list() {
    let mut pki = pki();
    let at = now();
    let request = LeafRequest::tls_client("laptop").unwrap();
    let issued = pki.issuing.issue(&request, &key(), at).unwrap();
    let serial = issued.serial().unwrap();
    pki.store
        .record(&issued, &request, CaRole::Issuing, None, at)
        .unwrap();
    pki.store.revoke(&serial, at).unwrap();
    assert_eq!(pki.store.revoked(CaRole::Issuing, at).len(), 1);

    let replacement = pki
        .root
        .create_issuing("Second Issuing CA", key(), at)
        .unwrap();
    pki.store
        .set_issuing(replacement.certificate_der(), 2002)
        .unwrap();
    // The new issuing CA cannot speak for the certificates of the old.
    assert!(pki.store.revoked(CaRole::Issuing, at).is_empty());
}

#[test]
fn the_revocation_list_of_a_replaced_issuing_ca_is_not_taken_for_the_new_ones() {
    let mut pki = pki();
    let at = now();
    let list = pki.issuing.revocation_list(&[], 1, at).unwrap();
    pki.store.save_crl(CaRole::Issuing, &list).unwrap();
    assert_eq!(
        pki.store.crl_status(CaRole::Issuing, at).unwrap().number,
        Some(1)
    );

    let replacement = pki
        .root
        .create_issuing("Second Issuing CA", key(), at)
        .unwrap();
    pki.store
        .set_issuing(replacement.certificate_der(), 2002)
        .unwrap();

    // The old list went with the old CA; the new one has none yet.
    let dir = pki.store.dir().to_owned();
    assert!(!dir.join("crl/issuing.crl.pem").exists());
    assert!(!dir.join("crl/issuing.crl").exists());
    let kept: Vec<String> = fs::read_dir(dir.join("retired"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        kept.iter()
            .filter(|name| name.ends_with(".crl.pem"))
            .count(),
        1
    );
    assert_eq!(kept.iter().filter(|name| name.ends_with(".crl")).count(), 1);
    let status = pki.store.crl_status(CaRole::Issuing, at).unwrap();
    assert_eq!((status.number, status.next_update), (None, None));
    // Devices may have been given the old CA's list, so one is expected
    // of the new CA.
    assert!(status.replaced_had_list);

    // A list another CA signed, put where the current one's belongs, as a
    // workspace of before this was fixed has it, is not taken for it
    // either. It alone says that the replaced CA had a list.
    for name in kept.iter().filter(|name| name.contains(".crl")) {
        fs::remove_file(dir.join("retired").join(name)).unwrap();
    }
    let reopened = Store::open(&dir).unwrap();
    assert!(
        !reopened
            .crl_status(CaRole::Issuing, at)
            .unwrap()
            .replaced_had_list
    );
    fs::write(dir.join("crl/issuing.crl.pem"), list.pem()).unwrap();
    let status = Store::open(&dir)
        .unwrap()
        .crl_status(CaRole::Issuing, at)
        .unwrap();
    assert_eq!((status.number, status.next_update), (None, None));
    assert!(status.replaced_had_list);
}

#[test]
fn a_list_is_expected_only_of_a_ca_that_replaced_one_with_a_list() {
    // A new authority has revoked nothing and nobody was given a list of
    // it: neither CA is missing one.
    let mut pki = pki();
    let at = now();
    for role in [CaRole::Root, CaRole::Issuing] {
        let status = pki.store.crl_status(role, at).unwrap();
        assert_eq!(status.number, None);
        assert!(!status.replaced_had_list);
    }

    // An issuing CA that takes over from one that never signed a list is
    // missing none either.
    let second = pki
        .root
        .create_issuing("Second Issuing CA", key(), at)
        .unwrap();
    pki.store
        .set_issuing(second.certificate_der(), 2002)
        .unwrap();
    assert!(
        !pki.store
            .crl_status(CaRole::Issuing, at)
            .unwrap()
            .replaced_had_list
    );

    // Once an issuing CA has signed one, the CA that takes over from it
    // is expected to, until it has. The root took over from nobody.
    let list = second.revocation_list(&[], 1, at).unwrap();
    pki.store.save_crl(CaRole::Issuing, &list).unwrap();
    let third = pki
        .root
        .create_issuing("Third Issuing CA", key(), at)
        .unwrap();
    pki.store
        .set_issuing(third.certificate_der(), 2003)
        .unwrap();
    let status = pki.store.crl_status(CaRole::Issuing, at).unwrap();
    assert_eq!(status.number, None);
    assert!(status.replaced_had_list);
    assert!(
        !pki.store
            .crl_status(CaRole::Root, at)
            .unwrap()
            .replaced_had_list
    );

    let own = third.revocation_list(&[], 1, at).unwrap();
    pki.store.save_crl(CaRole::Issuing, &own).unwrap();
    assert_eq!(
        pki.store.crl_status(CaRole::Issuing, at).unwrap().number,
        Some(1)
    );
}

#[test]
fn the_root_revokes_a_replaced_issuing_ca_as_a_whole() {
    let mut pki = pki();
    let at = now();
    let old_serial: String = parse(pki.issuing.certificate_der())
        .raw_serial()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert!(pki.store.retired().is_empty());
    // An issuing CA that is still in use is not the root's to revoke here.
    assert!(matches!(
        pki.store.revoke_retired(&old_serial, at),
        Err(Error::Store(_))
    ));

    let replacement = pki
        .root
        .create_issuing("Second Issuing CA", key(), at)
        .unwrap();
    pki.store
        .set_issuing(replacement.certificate_der(), 2002)
        .unwrap();
    let [retired] = pki.store.retired() else {
        panic!("expected one replaced issuing CA");
    };
    assert_eq!(retired.subject, "CN=Test Issuing CA");
    assert_eq!(retired.serial, old_serial);
    assert_eq!(retired.not_after, pki.issuing.not_after());
    assert_eq!(retired.revoked_at, None);
    // Lost is not stolen: nothing is revoked unless asked for.
    assert!(pki.store.revoked(CaRole::Root, at).is_empty());

    // The YubiKey may be in someone else's hands after all.
    pki.store.revoke_retired(&old_serial, at).unwrap();
    assert!(matches!(
        pki.store.revoke_retired(&old_serial, at),
        Err(Error::Store(_))
    ));
    let reopened = Store::open(pki.store.dir()).unwrap();
    let listed = reopened.revoked(CaRole::Root, at);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].serial, old_serial);
    assert!(reopened.revoked(CaRole::Issuing, at).is_empty());
    assert_eq!(reopened.crl_status(CaRole::Root, at).unwrap().unlisted, 1);

    // The root signs a list that names it, which other tools accept.
    let number = reopened.next_crl_number(CaRole::Root).unwrap();
    let list = pki.root.revocation_list(&listed, number, at).unwrap();
    assert_eq!(list.len(), 1);

    // Past its own end the retired CA is refused anyway.
    let much_later = pki.issuing.not_after() + Duration::days(1);
    assert!(reopened.revoked(CaRole::Root, much_later).is_empty());
}

#[test]
fn a_folder_whose_ca_certificate_was_exchanged_does_not_open() {
    let pki = pki();
    let at = now();
    let dir = pki.store.dir().to_path_buf();
    let root_file = dir.join("root.pem");
    let issuing_file = dir.join("issuing.pem");
    let real_root = fs::read_to_string(&root_file).unwrap();
    let real_issuing = fs::read_to_string(&issuing_file).unwrap();
    let other_root = Authority::create_root("Test Root CA", key(), at).unwrap();
    let other_issuing = other_root
        .create_issuing("Test Issuing CA", key(), at)
        .unwrap();

    // Another root under the same name: the issuing CA is not its.
    fs::write(&root_file, other_root.certificate_pem()).unwrap();
    let Err(Error::Store(why)) = Store::open(&dir) else {
        panic!("a folder with a foreign root opened");
    };
    assert!(why.contains("not signed by the root CA"), "{why}");

    // Another issuing CA under the real root.
    fs::write(&root_file, &real_root).unwrap();
    fs::write(&issuing_file, other_issuing.certificate_pem()).unwrap();
    assert!(matches!(Store::open(&dir), Err(Error::Store(_))));

    // Something that is no root at all where the root belongs.
    fs::write(&issuing_file, &real_issuing).unwrap();
    fs::write(&root_file, &real_issuing).unwrap();
    assert!(matches!(Store::open(&dir), Err(Error::Store(_))));

    // Put back as it was, it opens.
    fs::write(&root_file, &real_root).unwrap();
    Store::open(&dir).unwrap();
}

#[test]
fn a_kept_attestation_counts_only_for_the_ca_it_is_about() {
    let pki = pki();
    let at = now();
    assert!(pki.store.attestation(CaRole::Root).is_none());

    // A stand-in for a YubiKey's attestation key and for what it states:
    // a certificate over the attested key.
    let device = Authority::create_root("YubiKey PIV Attestation", key(), at).unwrap();
    let statement = LeafRequest::tls_client("YubiKey PIV Attestation 9c").unwrap();
    let stated_about = |attested: &KeyPair, by: &Authority<KeyPair>| Attestation {
        certificate_der: by.issue(&statement, attested, at).unwrap().der().to_vec(),
        intermediate_der: device.certificate_der().to_vec(),
    };

    let about_root = stated_about(pki.root.key(), &device);
    pki.store
        .save_attestation(CaRole::Root, &about_root)
        .unwrap();
    assert_eq!(
        pki.store.attestation(CaRole::Root),
        Some(about_root.clone())
    );

    // The same statement filed under the issuing CA says nothing about it.
    pki.store
        .save_attestation(CaRole::Issuing, &about_root)
        .unwrap();
    assert!(pki.store.attestation(CaRole::Issuing).is_none());

    // Nor does one that the attestation key it comes with did not sign.
    let somebody = Authority::create_root("Somebody", key(), at).unwrap();
    pki.store
        .save_attestation(CaRole::Issuing, &stated_about(pki.issuing.key(), &somebody))
        .unwrap();
    assert!(pki.store.attestation(CaRole::Issuing).is_none());

    pki.store
        .save_attestation(CaRole::Issuing, &stated_about(pki.issuing.key(), &device))
        .unwrap();
    assert!(pki.store.attestation(CaRole::Issuing).is_some());
}

#[test]
fn a_certificate_folder_is_named_for_its_owner_and_holds_its_files() {
    let mut pki = pki();
    let at = now();

    // Names a file system could take amiss still make a folder, and none
    // of them leads out of the workspace.
    for (name, folder) in [
        ("nas.home.example", "nas.home.example"),
        ("*.home.example", "_.home.example"),
        ("fd00::1", "fd00__1"),
        ("alice@example.com", "alice@example.com"),
        ("../../elsewhere", "_.._elsewhere"),
        ("..", "certificate"),
    ] {
        let made = pki.store.new_certificate_folder(name, None).unwrap();
        assert_eq!(made.name(), folder, "{name}");
        assert_eq!(
            made.path(),
            pki.store.dir().join("certificates").join(folder)
        );
    }
    // Still empty when let go of, as after a wrong PIN: gone again.
    assert!(
        !pki.store
            .dir()
            .join("certificates/nas.home.example")
            .exists()
    );

    // Made before the YubiKey signs, filled once it has.
    let request = LeafRequest::tls_server(["nas.home.example", "192.168.1.20"]).unwrap();
    let device_key = key();
    let issued = pki.issuing.issue(&request, &device_key, at).unwrap();
    let folder = pki
        .store
        .new_certificate_folder("nas.home.example", None)
        .unwrap();
    let record = pki
        .store
        .record_in(&folder, &issued, &request, CaRole::Issuing, None, at)
        .unwrap()
        .clone();
    assert_eq!(record.folder, "nas.home.example");
    let private = ExportFile {
        name: "private-key.key".to_owned(),
        contents: device_key.serialize_pem().into_bytes(),
        holds_private_key: true,
        purpose: "the private key",
    };
    let public = ExportFile {
        name: "fullchain.crt".to_owned(),
        contents: issued.fullchain_pem().into_bytes(),
        holds_private_key: false,
        purpose: "the certificate and its chain",
    };
    folder.write(&private).unwrap();
    folder.write(&public).unwrap();
    let path = folder.path().to_path_buf();
    drop(folder);

    // The folder stays, with the key readable by its owner only.
    let mut names: Vec<_> = fs::read_dir(&path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    // Nothing but what was put there: the register reads its own copy.
    assert_eq!(names, ["fullchain.crt", "private-key.key"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |name: &str| fs::metadata(path.join(name)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("private-key.key"), 0o600);
        assert_ne!(mode("fullchain.crt") & 0o044, 0);
    }
    assert_eq!(pki.store.certificate_der(&record).unwrap(), issued.der());

    // Deleting the certificate takes its files, the key included, and
    // leaves alone what somebody else put next to them. What Finder left
    // there after a look is nobody's to keep.
    fs::write(path.join("notes.txt"), "installed on the NAS in March").unwrap();
    fs::write(path.join(".DS_Store"), [0u8; 4]).unwrap();
    pki.store.delete(&record.serial, at).unwrap();
    let left: Vec<_> = fs::read_dir(&path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(left, ["notes.txt"]);
}

#[test]
fn the_root_ca_is_there_as_a_file_devices_install() {
    let pki = pki();
    let dir = pki.store.dir();

    // Made with the workspace: binary, named after the CA, ending in .crt.
    let file = dir.join("Test Root CA.crt");
    assert_eq!(fs::read(&file).unwrap(), pki.root.certificate_der());
    assert_eq!(pki.store.root_for_devices().unwrap(), file);

    // A workspace from before has none, and gets it when asked.
    fs::remove_file(&file).unwrap();
    let reopened = Store::open(dir).unwrap();
    assert!(!file.exists());
    assert_eq!(reopened.root_for_devices().unwrap(), file);
    assert_eq!(fs::read(&file).unwrap(), pki.root.certificate_der());

    // One that was damaged is put right.
    fs::write(&file, b"not a certificate").unwrap();
    reopened.root_for_devices().unwrap();
    assert_eq!(fs::read(&file).unwrap(), pki.root.certificate_der());

    // What a device shows next to it: SHA-256 and SHA-1, as pairs.
    let prints = pki.store.ca_fingerprints(CaRole::Root).unwrap();
    assert_eq!(prints.sha256.split(' ').count(), 32);
    assert_eq!(prints.sha1.split(' ').count(), 20);
    assert!(
        prints
            .sha256
            .chars()
            .all(|c| c == ' ' || c.is_ascii_digit() || c.is_ascii_uppercase())
    );
    assert_ne!(prints, pki.store.ca_fingerprints(CaRole::Issuing).unwrap());
}

#[test]
fn the_issuing_ca_is_there_as_a_file_to_upload() {
    // For a device that wants the intermediate CA apart from its own
    // certificate: text, as intermediate-ca.crt is, named after the CA.
    let pki = pki();
    let dir = pki.store.dir();
    let text = fs::read_to_string(dir.join("Test Issuing CA.crt")).unwrap();
    assert_eq!(
        pem::parse(&text).unwrap().contents(),
        pki.issuing.certificate_der()
    );

    // It comes on top of what was there before.
    assert_eq!(fs::read_to_string(dir.join("issuing.pem")).unwrap(), text);
    assert!(dir.join("root.pem").is_file());
    assert_eq!(
        fs::read(dir.join("Test Root CA.crt")).unwrap(),
        pki.root.certificate_der()
    );
}

#[test]
fn a_replaced_issuing_ca_is_no_longer_there_to_upload() {
    let mut pki = pki();
    let replacement = pki
        .root
        .create_issuing("Second Issuing CA", key(), now())
        .unwrap();
    pki.store
        .set_issuing(replacement.certificate_der(), 2002)
        .unwrap();

    let dir = pki.store.dir();
    assert!(!dir.join("Test Issuing CA.crt").exists());
    let text = fs::read_to_string(dir.join("Second Issuing CA.crt")).unwrap();
    assert_eq!(
        pem::parse(text).unwrap().contents(),
        replacement.certificate_der()
    );
}

#[test]
fn a_new_issuing_ca_of_the_same_name_takes_over_the_file_to_upload() {
    let mut pki = pki();
    let replacement = pki
        .root
        .create_issuing("Test Issuing CA", key(), now())
        .unwrap();
    pki.store
        .set_issuing(replacement.certificate_der(), 2002)
        .unwrap();
    let text = fs::read_to_string(pki.store.dir().join("Test Issuing CA.crt")).unwrap();
    assert_eq!(
        pem::parse(text).unwrap().contents(),
        replacement.certificate_der()
    );
}

#[test]
fn a_file_of_the_owners_is_not_taken_for_a_replaced_issuing_ca() {
    // Only the very file that yca wrote goes with the CA it is of.
    let mut pki = pki();
    let file = pki.store.dir().join("Test Issuing CA.crt");
    fs::write(&file, "my own notes").unwrap();
    let replacement = pki
        .root
        .create_issuing("Second Issuing CA", key(), now())
        .unwrap();
    pki.store
        .set_issuing(replacement.certificate_der(), 2002)
        .unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "my own notes");
    assert!(pki.store.dir().join("Second Issuing CA.crt").is_file());
}

#[test]
fn the_file_to_upload_never_takes_the_place_of_the_roots() {
    // Two names that differ, and make the same file name: a device would
    // be given the issuing CA to trust in place of the root. On a Mac's
    // disk, upper and lower case make no difference either.
    for (root_name, issuing_name) in [("Acme/CA", "Acme:CA"), ("Acme/CA", "acme:ca")] {
        let at = now();
        let root = Authority::create_root(root_name, key(), at).unwrap();
        let issuing = root.create_issuing(issuing_name, key(), at).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut store =
            Store::create(dir.path().join("pki"), root.certificate_der(), ROOT_KEY).unwrap();
        store
            .set_issuing(issuing.certificate_der(), ISSUING_KEY)
            .unwrap();

        assert_eq!(
            fs::read(store.root_for_devices().unwrap()).unwrap(),
            root.certificate_der(),
            "{root_name}"
        );
        let to_upload: Vec<_> = fs::read_dir(store.dir())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ending| ending == "crt"))
            .filter_map(|path| pem::parse(fs::read(path).unwrap()).ok())
            .collect();
        assert_eq!(to_upload.len(), 1, "{issuing_name}");
        assert_eq!(to_upload[0].contents(), issuing.certificate_der());
    }
}

#[test]
fn a_workspace_from_before_gets_the_file_to_upload_when_asked() {
    let pki = pki();
    let dir = pki.store.dir();
    let file = dir.join("Test Issuing CA.crt");
    let text = fs::read_to_string(&file).unwrap();

    // Opening a workspace only reads it.
    fs::remove_file(&file).unwrap();
    let reopened = Store::open(dir).unwrap();
    assert!(!file.exists());
    assert_eq!(reopened.issuing_for_devices().unwrap(), Some(file.clone()));
    assert_eq!(fs::read_to_string(&file).unwrap(), text);

    // Once it is there, it is left as it is.
    let written = fs::metadata(&file).unwrap().modified().unwrap();
    assert_eq!(reopened.issuing_for_devices().unwrap(), Some(file.clone()));
    assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), written);
}

#[test]
fn what_has_the_name_of_the_issuing_ca_is_its_certificate_and_nothing_is_lost() {
    // People upload the file by its name. Something else under it, such
    // as a bundle somebody made for a device, the certificate of another
    // CA, or a link, would be uploaded as the issuing CA. It is kept, and
    // its name says that it is not from here.
    let pki = pki();
    let dir = pki.store.dir();
    let file = dir.join("Test Issuing CA.crt");
    let text = fs::read_to_string(&file).unwrap();
    let root = fs::read_to_string(dir.join("root.pem")).unwrap();
    let bundle = format!("{text}{root}");
    let theirs: [&[u8]; 5] = [
        bundle.as_bytes(),
        root.as_bytes(),
        pki.issuing.certificate_der(),
        b"my own notes",
        b"",
    ];
    let aside = |number: usize| {
        dir.join(match number {
            1 => "Test Issuing CA (not from yca).crt".to_owned(),
            _ => format!("Test Issuing CA (not from yca) {number}.crt"),
        })
    };
    for (number, contents) in (1..).zip(theirs) {
        fs::write(&file, contents).unwrap();
        let store = Store::open(dir).unwrap();
        assert_eq!(store.issuing_for_devices().unwrap(), Some(file.clone()));
        assert_eq!(fs::read_to_string(&file).unwrap(), text);
        assert_eq!(fs::read(aside(number)).unwrap(), contents);
    }
    // None of those before was touched by the ones after.
    for (number, contents) in (1..).zip(theirs) {
        assert_eq!(fs::read(aside(number)).unwrap(), contents);
    }

    // A link is moved itself, and not what it leads to, if anything.
    // One to the right certificate may lead to another tomorrow.
    for (number, leads_to) in [(6, "root.pem"), (7, "nowhere"), (8, "issuing.pem")] {
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(leads_to, &file).unwrap();
        pki.store.issuing_for_devices().unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), text);
        assert!(!fs::symlink_metadata(&file).unwrap().is_symlink());
        assert_eq!(
            fs::read_link(aside(number)).unwrap(),
            std::path::Path::new(leads_to)
        );
    }
    assert_eq!(fs::read_to_string(dir.join("root.pem")).unwrap(), root);
    assert_eq!(fs::read_to_string(dir.join("issuing.pem")).unwrap(), text);

    // Nor is a name free that such a link has.
    fs::write(&file, "my other notes").unwrap();
    pki.store.issuing_for_devices().unwrap();
    assert!(fs::symlink_metadata(aside(7)).unwrap().is_symlink());
    assert_eq!(fs::read_to_string(aside(9)).unwrap(), "my other notes");

    // Once all is as it should be, nothing more is moved.
    let is_missing = |path: &std::path::Path| fs::symlink_metadata(path).is_err();
    pki.store.issuing_for_devices().unwrap();
    assert!(is_missing(&aside(10)));
}

#[test]
fn a_new_issuing_ca_of_the_same_name_is_not_hidden_by_a_file_of_the_owners() {
    let mut pki = pki();
    let dir = pki.store.dir().to_owned();
    let file = dir.join("Test Issuing CA.crt");
    let bundle = fs::read_to_string(&file).unwrap() + "my own notes";
    fs::write(&file, &bundle).unwrap();
    let replacement = pki
        .root
        .create_issuing("Test Issuing CA", key(), now())
        .unwrap();
    pki.store
        .set_issuing(replacement.certificate_der(), 2002)
        .unwrap();
    let text = fs::read_to_string(&file).unwrap();
    assert_eq!(
        pem::parse(text).unwrap().contents(),
        replacement.certificate_der()
    );
    assert_eq!(
        fs::read_to_string(dir.join("Test Issuing CA (not from yca).crt")).unwrap(),
        bundle
    );
}

#[test]
fn a_certificate_somebody_renewed_is_kept_until_it_is_taken_over() {
    // Renewed with another tool, and put there to be taken over next. It
    // is for the key of this CA, and looks just as yca would write it.
    let pki = pki();
    let same_key = KeyPair::try_from(pki.issuing.key().serialize_der()).unwrap();
    let renewed = pki
        .root
        .create_issuing("Test Issuing CA", same_key, now())
        .unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let mut other = Store::create(
        elsewhere.path().join("pki"),
        pki.root.certificate_der(),
        ROOT_KEY,
    )
    .unwrap();
    other
        .set_issuing(renewed.certificate_der(), ISSUING_KEY)
        .unwrap();
    let theirs = fs::read_to_string(other.dir().join("issuing.pem")).unwrap();

    let dir = pki.store.dir();
    let file = dir.join("Test Issuing CA.crt");
    fs::write(&file, &theirs).unwrap();
    Store::open(dir).unwrap().issuing_for_devices().unwrap();
    assert_eq!(
        fs::read_to_string(dir.join("Test Issuing CA (not from yca).crt")).unwrap(),
        theirs
    );
    assert_eq!(
        fs::read(&file).unwrap(),
        fs::read(dir.join("issuing.pem")).unwrap()
    );
}

#[test]
fn a_link_is_not_taken_for_the_file_of_a_replaced_issuing_ca() {
    // It leads to that very certificate, and is somebody's own.
    let mut pki = pki();
    let dir = pki.store.dir().to_owned();
    let file = dir.join("Test Issuing CA.crt");
    fs::write(
        dir.join("kept.pem"),
        fs::read(dir.join("issuing.pem")).unwrap(),
    )
    .unwrap();
    let replacement = pki
        .root
        .create_issuing("Second Issuing CA", key(), now())
        .unwrap();
    fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink("kept.pem", &file).unwrap();

    pki.store
        .set_issuing(replacement.certificate_der(), 2002)
        .unwrap();
    assert_eq!(
        fs::read_link(&file).unwrap(),
        std::path::Path::new("kept.pem")
    );
}

#[test]
fn a_file_that_cannot_be_given_another_name_stays_and_nobody_waits() {
    // Every other name for it would be longer than a disk takes.
    let mut pki = pki();
    let name = "x".repeat(245);
    let long = pki.root.create_issuing(&name, key(), now()).unwrap();
    let file = pki.store.dir().join(format!("{name}.crt"));
    fs::write(&file, "my own notes").unwrap();

    pki.store.set_issuing(long.certificate_der(), 2002).unwrap();
    assert!(pki.store.issuing_for_devices().is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "my own notes");
}

#[test]
fn the_roots_file_is_not_moved_out_of_the_way() {
    // Whatever names a disk takes for the same: where the file of the
    // issuing CA would be the root's, the root keeps it.
    let pki = pki();
    let dir = pki.store.dir();
    let (root, file) = (
        dir.join("Test Root CA.crt"),
        dir.join("Test Issuing CA.crt"),
    );
    fs::remove_file(&file).unwrap();
    fs::hard_link(&root, &file).unwrap();

    assert_eq!(
        pki.store.issuing_for_devices().unwrap(),
        Some(dir.join("Test Issuing CA (issuing).crt"))
    );
    for of_the_root in [&root, &file] {
        assert_eq!(fs::read(of_the_root).unwrap(), pki.root.certificate_der());
    }
}

#[test]
fn a_renewed_certificate_of_the_issuing_ca_takes_over_the_file_to_upload() {
    // The same CA with a new certificate, as when another tool renewed
    // it. Nothing is replaced, and the file was written for this CA.
    let mut pki = pki();
    let same_key = KeyPair::try_from(pki.issuing.key().serialize_der()).unwrap();
    let renewed = pki
        .root
        .create_issuing("Test Issuing CA", same_key, now())
        .unwrap();
    assert_ne!(renewed.certificate_der(), pki.issuing.certificate_der());
    pki.store
        .set_issuing(renewed.certificate_der(), ISSUING_KEY)
        .unwrap();
    assert!(pki.store.retired().is_empty());
    let text = fs::read_to_string(pki.store.dir().join("Test Issuing CA.crt")).unwrap();
    assert_eq!(
        pem::parse(text).unwrap().contents(),
        renewed.certificate_der()
    );
    // The one before was written here, and is not kept as something else.
    let others = fs::read_dir(pki.store.dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains("not from yca"))
        .count();
    assert_eq!(others, 0);
}

#[test]
fn a_root_that_signs_everything_itself_has_no_issuing_ca_to_upload() {
    let root = Authority::create_root("Lone Root CA", key(), now()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::create(dir.path().join("pki"), root.certificate_der(), ROOT_KEY).unwrap();
    assert_eq!(store.issuing_for_devices().unwrap(), None);
}

#[test]
fn what_a_replacement_left_behind_is_not_there_to_upload_once_asked() {
    // Stopped before the old file was taken away.
    let mut pki = pki();
    let file = pki.store.dir().join("Test Issuing CA.crt");
    let old = fs::read_to_string(&file).unwrap();
    let replacement = pki
        .root
        .create_issuing("Second Issuing CA", key(), now())
        .unwrap();
    pki.store
        .set_issuing(replacement.certificate_der(), 2002)
        .unwrap();
    fs::write(&file, old).unwrap();

    Store::open(pki.store.dir())
        .unwrap()
        .issuing_for_devices()
        .unwrap();
    assert!(!file.exists());
}

#[test]
fn an_issuing_ca_is_set_also_where_its_file_to_upload_cannot_be_written() {
    // It is on its YubiKey and in the workspace by then, and the file is
    // only a copy. A folder stands where it is written first here.
    let at = now();
    let root = Authority::create_root("Test Root CA", key(), at).unwrap();
    let issuing = root.create_issuing("Test Issuing CA", key(), at).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut store =
        Store::create(dir.path().join("pki"), root.certificate_der(), ROOT_KEY).unwrap();
    fs::create_dir_all(store.dir().join("Test Issuing CA.crt.tmp/in the way")).unwrap();

    store
        .set_issuing(issuing.certificate_der(), ISSUING_KEY)
        .unwrap();
    assert!(store.issuing_for_devices().is_err());
    assert_eq!(
        Store::open(store.dir())
            .unwrap()
            .ca_certificate_der(CaRole::Issuing)
            .unwrap(),
        issuing.certificate_der()
    );
}

/// Issues a web server certificate for one name and enters it into the
/// register, in a group or in none.
fn issue_into(pki: &mut Pki, name: &str, group: Option<&str>) -> String {
    let at = now();
    let request = LeafRequest::tls_server([name]).unwrap();
    let issued = pki.issuing.issue(&request, &key(), at).unwrap();
    let folder = pki.store.new_certificate_folder(name, group).unwrap();
    pki.store
        .record_in(&folder, &issued, &request, CaRole::Issuing, None, at)
        .unwrap()
        .serial
        .clone()
}

#[test]
fn a_certificate_in_a_group_lives_in_the_folder_of_the_group() {
    let mut pki = pki();
    let certificates = pki.store.dir().join("certificates");

    // Stray spaces are not part of the name.
    let nas = issue_into(&mut pki, "nas.acme.example", Some("  Acme   Ltd "));
    let record = pki.store.find(&nas).unwrap().clone();
    assert_eq!(record.group.as_deref(), Some("Acme Ltd"));
    assert_eq!(record.folder, "Acme Ltd/nas.acme.example");
    assert!(certificates.join("Acme Ltd/nas.acme.example").is_dir());
    assert_eq!(
        pki.store.certificate_location(&record),
        Some(certificates.join("Acme Ltd/nas.acme.example"))
    );

    // The same group spelled another way is still the same group.
    let switch = issue_into(&mut pki, "switch.acme.example", Some("acme ltd"));
    let record = pki.store.find(&switch).unwrap();
    assert_eq!(record.group.as_deref(), Some("Acme Ltd"));
    assert_eq!(record.folder, "Acme Ltd/switch.acme.example");

    // A certificate in no group is where it always was.
    let printer = issue_into(&mut pki, "printer.home.example", None);
    let record = pki.store.find(&printer).unwrap();
    assert_eq!(record.group, None);
    assert_eq!(record.folder, "printer.home.example");

    issue_into(&mut pki, "nas.zeta.example", Some("zeta"));
    assert_eq!(pki.store.groups(), ["Acme Ltd", "zeta"]);

    // The register remembers.
    let reopened = Store::open(pki.store.dir()).unwrap();
    assert_eq!(
        reopened.find(&nas).unwrap().group.as_deref(),
        Some("Acme Ltd")
    );
    assert_eq!(reopened.groups(), ["Acme Ltd", "zeta"]);
}

#[test]
fn moving_a_certificate_to_another_group_moves_its_folder() {
    let mut pki = pki();
    let certificates = pki.store.dir().join("certificates");
    let nas = issue_into(&mut pki, "nas.home.example", None);

    let record = pki.store.set_group(&nas, Some("Office")).unwrap();
    assert_eq!(record.group.as_deref(), Some("Office"));
    assert_eq!(record.folder, "Office/nas.home.example");
    assert!(!certificates.join("nas.home.example").exists());
    assert!(certificates.join("Office/nas.home.example").is_dir());
    // Its certificate is still found where the register says.
    let record = record.clone();
    assert!(pki.store.certificate_der(&record).is_ok());

    // On to another group: the folder of the one it leaves empty goes.
    pki.store.set_group(&nas, Some("Site B")).unwrap();
    assert!(!certificates.join("Office").exists());
    assert!(certificates.join("Site B/nas.home.example").is_dir());

    // And out of any group, even after Finder has looked into the folder.
    fs::write(certificates.join("Site B/.DS_Store"), b"finder").unwrap();
    let record = pki.store.set_group(&nas, None).unwrap();
    assert_eq!(record.group, None);
    assert_eq!(record.folder, "nas.home.example");
    assert!(!certificates.join("Site B").exists());
    assert!(pki.store.groups().is_empty());

    // Asked for the group it is in, nothing moves.
    let record = pki.store.set_group(&nas, Some("  ")).unwrap();
    assert_eq!(record.folder, "nas.home.example");

    // Where its name is taken, it gets a number like any other.
    let twin = issue_into(&mut pki, "nas.home.example", Some("Office"));
    let record = pki.store.set_group(&twin, None).unwrap();
    assert_eq!(record.folder, "nas.home.example 2");
    assert!(certificates.join("nas.home.example 2").is_dir());

    let reopened = Store::open(pki.store.dir()).unwrap();
    assert_eq!(reopened.find(&twin).unwrap().folder, "nas.home.example 2");
}

#[test]
fn a_renewed_certificate_stays_in_its_group() {
    let mut pki = pki();
    let at = now();
    let old = issue_into(&mut pki, "nas.acme.example", Some("Acme"));

    let request = LeafRequest::tls_server(["nas.acme.example"]).unwrap();
    let renewed = pki.issuing.issue(&request, &key(), at).unwrap();
    let record = pki
        .store
        .record(&renewed, &request, CaRole::Issuing, Some(&old), at)
        .unwrap();
    assert_eq!(record.group.as_deref(), Some("Acme"));
    assert_eq!(record.folder, "Acme/nas.acme.example 2");
}

#[test]
fn the_folder_of_a_group_goes_with_its_last_certificate() {
    let mut pki = pki();
    let at = now();
    let certificates = pki.store.dir().join("certificates");
    let first = issue_into(&mut pki, "nas.acme.example", Some("Acme"));
    let second = issue_into(&mut pki, "switch.acme.example", Some("Acme"));

    pki.store.delete(&first, at).unwrap();
    assert!(certificates.join("Acme/switch.acme.example").is_dir());
    pki.store.delete(&second, at).unwrap();
    assert!(!certificates.join("Acme").exists());
    assert!(pki.store.groups().is_empty());

    // A folder made for a signature that never came leaves nothing of a
    // new group behind either.
    let unused = pki
        .store
        .new_certificate_folder("nas.other.example", Some("Other"))
        .unwrap();
    assert!(certificates.join("Other/nas.other.example").is_dir());
    drop(unused);
    assert!(!certificates.join("Other").exists());
}

#[test]
fn a_group_and_a_certificate_never_share_a_folder() {
    let mut pki = pki();
    // A certificate and a group that would make the same folder, on a disk
    // that does not tell upper case from lower.
    let plain = issue_into(&mut pki, "acme.example", None);
    let grouped = issue_into(&mut pki, "nas.acme.example", Some("ACME.example"));
    assert_eq!(pki.store.find(&plain).unwrap().folder, "acme.example");
    assert_eq!(
        pki.store.find(&grouped).unwrap().folder,
        "ACME.example 2/nas.acme.example"
    );
    // The group keeps the folder it got.
    let second = issue_into(&mut pki, "switch.acme.example", Some("ACME.example"));
    assert_eq!(
        pki.store.find(&second).unwrap().folder,
        "ACME.example 2/switch.acme.example"
    );
}

#[test]
fn the_name_of_a_group_cannot_lead_out_of_the_workspace() {
    let mut pki = pki();
    assert_eq!(pki.store.group_name("   ").unwrap(), None);
    assert!(pki.store.group_name(&"x".repeat(61)).is_err());
    assert!(pki.store.group_name("two\u{0}lines").is_err());
    assert!(
        pki.store
            .new_certificate_folder("nas.home.example", Some(&"x".repeat(61)))
            .is_err()
    );

    // The name is the owner's to choose; the folder is made safe.
    let serial = issue_into(&mut pki, "nas.home.example", Some("../../elsewhere"));
    let record = pki.store.find(&serial).unwrap();
    assert_eq!(record.group.as_deref(), Some("../../elsewhere"));
    assert_eq!(record.folder, "_.._elsewhere/nas.home.example");
}

#[test]
fn a_register_that_points_out_of_the_workspace_is_refused() {
    let mut pki = pki();
    issue_into(&mut pki, "nas.home.example", None);
    let index = pki.store.dir().join("index.toml");
    let text = fs::read_to_string(&index).unwrap();
    assert!(text.contains("folder = \"nas.home.example\""));
    for elsewhere in ["../../elsewhere", "/etc", "a/b/c", "a//b", "./a"] {
        fs::write(
            &index,
            text.replace(
                "folder = \"nas.home.example\"",
                &format!("folder = \"{elsewhere}\""),
            ),
        )
        .unwrap();
        assert!(
            matches!(Store::open(pki.store.dir()), Err(Error::Store(_))),
            "{elsewhere}"
        );
    }
}

#[test]
fn two_programs_changing_the_workspace_lose_nothing() {
    let mut pki = pki();
    let at = now();
    let first = issue_into(&mut pki, "nas.home.example", None);
    let stamp = Store::stamp(pki.store.dir()).unwrap();

    // The window and the command line, say: each opened the workspace
    // before the other changed it.
    let mut window = Store::open(pki.store.dir()).unwrap();
    let mut command = Store::open(pki.store.dir()).unwrap();

    let request = LeafRequest::tls_server(["switch.home.example"]).unwrap();
    let issued = pki.issuing.issue(&request, &key(), at).unwrap();
    let second = window
        .record(&issued, &request, CaRole::Issuing, None, at)
        .unwrap()
        .serial
        .clone();
    // The other one's copy of the register is stale by now. Its change is
    // made on what the disk says all the same.
    command.revoke(&first, at).unwrap();
    command.set_group(&second, Some("Network")).unwrap();
    // And back: the first program deletes what the second one moved.
    window.delete(&second, at).unwrap();
    assert!(!pki.store.dir().join("certificates/Network").exists());

    let after = Store::open(pki.store.dir()).unwrap();
    assert_eq!(after.records().len(), 1);
    assert!(after.find(&first).unwrap().revoked_at.is_some());
    // Whoever shows the workspace can tell that it changed.
    assert_ne!(Store::stamp(pki.store.dir()).unwrap(), stamp);
    assert_eq!(Store::stamp(pki.store.dir().join("nowhere")), None);
}

#[test]
fn a_change_waits_for_another_programs_change_to_finish() {
    let mut pki = pki();
    let at = now();
    let serial = issue_into(&mut pki, "nas.home.example", None);

    // Another program has the workspace for a moment.
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(pki.store.dir().join(".lock"))
        .unwrap();
    lock.lock().unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        drop(lock);
    });
    let started = std::time::Instant::now();
    pki.store.revoke(&serial, at).unwrap();
    assert!(started.elapsed() >= std::time::Duration::from_millis(250));
    release.join().unwrap();
}

/// Issues a certificate and puts its files into its folder in a form, the
/// way the window and the command line do. With a key, or as for a
/// device's own request, without.
fn issue_with_files(
    pki: &mut Pki,
    name: &str,
    by: CaRole,
    form: ExportForm,
    with_key: bool,
) -> (String, KeyPair) {
    let device_key = key();
    let serial = issue_with_key(pki, name, by, form, &device_key, with_key);
    (serial, device_key)
}

/// The same, for a key that was made beforehand.
fn issue_with_key(
    pki: &mut Pki,
    name: &str,
    by: CaRole,
    form: ExportForm,
    device_key: &KeyPair,
    with_key: bool,
) -> String {
    let at = now();
    let request = LeafRequest::tls_server([name]).unwrap();
    let issued = match by {
        CaRole::Root => pki.root.issue(&request, device_key, at),
        CaRole::Issuing => pki.issuing.issue(&request, device_key, at),
    }
    .unwrap();
    let folder = pki.store.new_certificate_folder(name, None).unwrap();
    let serial = pki
        .store
        .record_in(&folder, &issued, &request, by, None, at)
        .unwrap()
        .serial
        .clone();
    let key_der = device_key.serialize_der();
    let files = export(
        form,
        ExportSource {
            issued: &issued,
            private_key_der: with_key.then_some(key_der.as_slice()),
        },
        None,
    )
    .unwrap();
    for file in &files {
        folder.write(file).unwrap();
    }
    serial
}

/// The names of the files in a certificate's folder, in order.
fn files_of(pki: &Pki, folder: &str) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(pki.store.dir().join("certificates").join(folder))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn repack(form: ExportForm) -> Repack<'static> {
    Repack {
        form,
        opens: None,
        password: None,
        encryption: P12Encryption::Modern,
    }
}

#[test]
fn the_files_of_a_certificate_can_be_written_again_in_another_form() {
    let mut pki = pki();
    let (serial, device_key) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    let folder = pki.store.dir().join("certificates/nas.home.example");
    let record = pki.store.find(&serial).unwrap().clone();
    assert_eq!(pki.store.form(&record), Some(ExportForm::Fullchain));
    assert!(pki.store.has_key(&record));
    assert_eq!(
        files_of(&pki, "nas.home.example"),
        ["fullchain.crt", "private-key.key"]
    );
    let leaf = encode(&pki.store.certificate_der(&record).unwrap());

    // Three fields instead of two: the same certificate and key, with the
    // intermediate CA in a file of its own, and nothing left of before.
    let repacked = pki
        .store
        .repackage(&serial, repack(ExportForm::Separate))
        .unwrap();
    assert_eq!(repacked.folder, folder);
    assert_eq!(
        files_of(&pki, "nas.home.example"),
        ["certificate.crt", "intermediate-ca.crt", "private-key.key"]
    );
    assert_eq!(
        fs::read_to_string(folder.join("certificate.crt")).unwrap(),
        leaf
    );
    assert_eq!(
        fs::read_to_string(folder.join("intermediate-ca.crt")).unwrap(),
        pki.issuing.certificate_pem()
    );
    assert_eq!(
        fs::read_to_string(folder.join("private-key.key")).unwrap(),
        device_key.serialize_pem()
    );
    assert_eq!(pki.store.form(&record), Some(ExportForm::Separate));

    // One file with a password: the key is inside it now and nowhere else.
    assert!(matches!(
        pki.store.repackage(&serial, repack(ExportForm::Pkcs12)),
        Err(Error::InvalidRequest(_))
    ));
    pki.store
        .repackage(
            &serial,
            Repack {
                password: Some("correct horse"),
                ..repack(ExportForm::Pkcs12)
            },
        )
        .unwrap();
    assert_eq!(files_of(&pki, "nas.home.example"), ["certificate.p12"]);
    assert_eq!(pki.store.form(&record), Some(ExportForm::Pkcs12));
    assert!(pki.store.has_key(&record));

    // Out of it again takes its password, and a wrong one changes nothing.
    for opens in [None, Some("wrong")] {
        assert!(matches!(
            pki.store.repackage(
                &serial,
                Repack {
                    opens,
                    ..repack(ExportForm::Fullchain)
                }
            ),
            Err(Error::InvalidRequest(_) | Error::WrongP12Password)
        ));
        assert_eq!(files_of(&pki, "nas.home.example"), ["certificate.p12"]);
    }
    pki.store
        .repackage(
            &serial,
            Repack {
                opens: Some("correct horse"),
                ..repack(ExportForm::Fullchain)
            },
        )
        .unwrap();
    assert_eq!(
        files_of(&pki, "nas.home.example"),
        ["fullchain.crt", "private-key.key"]
    );
    assert_eq!(
        fs::read_to_string(folder.join("private-key.key")).unwrap(),
        device_key.serialize_pem()
    );
    assert_eq!(
        fs::read_to_string(folder.join("fullchain.crt")).unwrap(),
        format!("{leaf}{}", pki.issuing.certificate_pem())
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(folder.join("private-key.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // The register is as it was: nothing was issued.
    assert_eq!(pki.store.records().len(), 1);
    assert_eq!(encode(&pki.store.certificate_der(&record).unwrap()), leaf);
    // What its owner put beside the files is not the app's to remove.
    fs::write(folder.join("notes.txt"), "on the NAS").unwrap();
    pki.store
        .repackage(&serial, repack(ExportForm::Separate))
        .unwrap();
    assert!(folder.join("notes.txt").exists());
}

fn encode(der: &[u8]) -> String {
    pem::encode_config(
        &pem::Pem::new("CERTIFICATE", der),
        pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
    )
}

#[test]
fn a_certificate_for_a_device_s_own_key_has_no_key_to_pack() {
    let mut pki = pki();
    let (serial, _) = issue_with_files(
        &mut pki,
        "switch.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        false,
    );
    let record = pki.store.find(&serial).unwrap().clone();
    assert!(!pki.store.has_key(&record));
    assert_eq!(files_of(&pki, "switch.home.example"), ["fullchain.crt"]);

    pki.store
        .repackage(&serial, repack(ExportForm::Separate))
        .unwrap();
    assert_eq!(
        files_of(&pki, "switch.home.example"),
        ["certificate.crt", "intermediate-ca.crt"]
    );
    // One file with everything would have nothing to be the key in it.
    assert!(matches!(
        pki.store.repackage(
            &serial,
            Repack {
                password: Some("correct horse"),
                ..repack(ExportForm::Pkcs12)
            }
        ),
        Err(Error::InvalidRequest(_))
    ));
    assert_eq!(
        files_of(&pki, "switch.home.example"),
        ["certificate.crt", "intermediate-ca.crt"]
    );
}

#[test]
fn signed_by_the_root_a_certificate_has_one_form_of_separate_files() {
    let mut pki = pki();
    let (serial, _) = issue_with_files(
        &mut pki,
        "printer.home.example",
        CaRole::Root,
        ExportForm::Separate,
        true,
    );
    let record = pki.store.find(&serial).unwrap().clone();
    assert_eq!(
        files_of(&pki, "printer.home.example"),
        ["certificate.crt", "private-key.key"]
    );
    // No intermediate CA either way, so it goes by one name.
    assert_eq!(pki.store.form(&record), Some(ExportForm::Fullchain));
    pki.store
        .repackage(&serial, repack(ExportForm::Fullchain))
        .unwrap();
    assert_eq!(
        files_of(&pki, "printer.home.example"),
        ["certificate.crt", "private-key.key"]
    );
}

#[test]
fn a_certificate_of_a_replaced_issuing_ca_keeps_that_ca_in_its_chain() {
    let mut pki = pki();
    let (serial, _) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    let replacement = pki
        .root
        .create_issuing("Test Issuing CA 2", key(), now())
        .unwrap();
    pki.store
        .set_issuing(replacement.certificate_der(), 2002)
        .unwrap();

    pki.store
        .repackage(&serial, repack(ExportForm::Separate))
        .unwrap();
    let intermediate = fs::read_to_string(
        pki.store
            .dir()
            .join("certificates/nas.home.example/intermediate-ca.crt"),
    )
    .unwrap();
    // The CA that signed it, not the one that signs today.
    assert_eq!(intermediate, pki.issuing.certificate_pem());
    assert_ne!(intermediate, replacement.certificate_pem());
}

/// Sets the format a workspace says it is in, as another build of yca
/// would have left it.
fn set_format(pki: &Pki, version: u32) {
    let file = pki.store.dir().join("ca.toml");
    let meta = fs::read_to_string(&file).unwrap();
    let line = meta
        .lines()
        .find(|line| line.starts_with("version = "))
        .unwrap()
        .to_owned();
    fs::write(&file, meta.replace(&line, &format!("version = {version}"))).unwrap();
}

#[test]
fn a_workspace_of_a_newer_format_is_refused() {
    let mut pki = pki();
    assert_eq!(format_of(&pki), "version = 1");
    let (serial, _) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );

    // On opening, and also when it moved on while this build had it open.
    set_format(&pki, 2);
    let refused = pki.store.revoke(&serial, now()).unwrap_err().to_string();
    assert!(refused.contains("newer version"), "{refused}");
    let Err(refused) = Store::open(pki.store.dir()) else {
        panic!("a workspace of a later format was opened");
    };
    assert!(refused.to_string().contains("newer version"), "{refused}");
    // Nothing was touched by trying.
    assert_eq!(format_of(&pki), "version = 2");
}

fn format_of(pki: &Pki) -> String {
    fs::read_to_string(pki.store.dir().join("ca.toml"))
        .unwrap()
        .lines()
        .find(|line| line.starts_with("version = "))
        .unwrap()
        .to_owned()
}

#[test]
fn a_key_in_clear_beside_the_one_file_is_never_called_p12() {
    // Where going into the .p12 file was interrupted after the file was
    // written and before the key in clear was removed.
    let mut pki = pki();
    let (serial, device_key) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    let folder = pki.store.dir().join("certificates/nas.home.example");
    let record = pki.store.find(&serial).unwrap().clone();
    let chain = fs::read(folder.join("fullchain.crt")).unwrap();
    let into_one = Repack {
        password: Some("correct horse"),
        ..repack(ExportForm::Pkcs12)
    };
    pki.store.repackage(&serial, into_one).unwrap();
    fs::write(folder.join("fullchain.crt"), chain).unwrap();
    fs::write(folder.join("private-key.key"), device_key.serialize_pem()).unwrap();

    // The folder is called by the form whose key lies open.
    assert_eq!(pki.store.form(&record), Some(ExportForm::Fullchain));
    assert!(pki.store.has_key(&record));
    // Done again, it is finished: the key is in the file and nowhere else.
    pki.store.repackage(&serial, into_one).unwrap();
    assert_eq!(files_of(&pki, "nas.home.example"), ["certificate.p12"]);
    assert_eq!(pki.store.form(&record), Some(ExportForm::Pkcs12));
}

#[test]
fn a_key_in_clear_beside_the_one_file_alone_is_not_called_p12_either() {
    // Nothing yca does leaves this behind, but a person who moves files
    // about can: the .p12 file and the key in clear, and no certificate.
    let mut pki = pki();
    let (serial, device_key) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    let folder = pki.store.dir().join("certificates/nas.home.example");
    let record = pki.store.find(&serial).unwrap().clone();
    let into_one = Repack {
        password: Some("correct horse"),
        ..repack(ExportForm::Pkcs12)
    };
    pki.store.repackage(&serial, into_one).unwrap();
    fs::write(folder.join("private-key.key"), device_key.serialize_pem()).unwrap();
    assert_eq!(
        files_of(&pki, "nas.home.example"),
        ["certificate.p12", "private-key.key"]
    );

    // The key lies open, so the folder is not "p12", and nobody is asked
    // for a password that the key is then not taken out with.
    assert_eq!(pki.store.form(&record), None);
    assert!(pki.store.has_key(&record));

    // Writing the files again finishes it, without the password of the
    // file: into separate files, where the key stays in clear and the one
    // file goes,
    pki.store
        .repackage(&serial, repack(ExportForm::Fullchain))
        .unwrap();
    assert_eq!(
        files_of(&pki, "nas.home.example"),
        ["fullchain.crt", "private-key.key"]
    );
    assert_eq!(pki.store.form(&record), Some(ExportForm::Fullchain));

    // or into the one file, where the key in clear goes.
    fs::remove_file(folder.join("fullchain.crt")).unwrap();
    fs::write(folder.join("certificate.p12"), "what was there before").unwrap();
    assert_eq!(pki.store.form(&record), None);
    pki.store.repackage(&serial, into_one).unwrap();
    assert_eq!(files_of(&pki, "nas.home.example"), ["certificate.p12"]);
    assert_eq!(pki.store.form(&record), Some(ExportForm::Pkcs12));
}

#[test]
fn what_an_unfinished_write_left_behind_goes_with_the_rest() {
    let mut pki = pki();
    let (serial, device_key) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    let folder = pki.store.dir().join("certificates/nas.home.example");
    // A private key under the name it had while it was being written.
    let stray = folder.join(".private-key.key.tmp");
    fs::write(&stray, device_key.serialize_pem()).unwrap();

    pki.store
        .repackage(&serial, repack(ExportForm::Separate))
        .unwrap();
    assert!(!stray.exists());
    assert_eq!(
        files_of(&pki, "nas.home.example"),
        ["certificate.crt", "intermediate-ca.crt", "private-key.key"]
    );

    // Deleting takes them as well, so that the folder goes.
    fs::write(&stray, device_key.serialize_pem()).unwrap();
    fs::write(folder.join(".certificate.p12.tmp"), "half a file").unwrap();
    pki.store.delete(&serial, now()).unwrap();
    assert!(!folder.exists());
}

#[test]
fn a_file_that_cannot_take_its_place_leaves_nothing_behind() {
    let pki = pki();
    let folder = pki
        .store
        .new_certificate_folder("nas.home.example", None)
        .unwrap();
    let key_file = ExportFile {
        name: "private-key.key".to_owned(),
        contents: key().serialize_pem().into_bytes(),
        holds_private_key: true,
        purpose: "the private key",
    };
    // Something is in the way that a file cannot replace.
    let in_the_way = folder.path().join("private-key.key");
    fs::create_dir(&in_the_way).unwrap();
    assert!(folder.write(&key_file).is_err());
    // The key did not stay under the name it was written under.
    assert!(!folder.path().join(".private-key.key.tmp").exists());
    fs::remove_dir(&in_the_way).unwrap();
}

#[cfg(unix)]
#[test]
fn deleting_takes_the_private_key_before_anything_can_stop_it() {
    use std::os::unix::fs::PermissionsExt;
    let lock = |dir: &std::path::Path, mode: u32| {
        fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
    };
    let mut pki = pki();
    let (serial, _) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    let (other, _) = issue_with_files(
        &mut pki,
        "switch.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    let dir = pki.store.dir().to_path_buf();
    // Whoever runs the tests as root is stopped by nothing.
    lock(&dir.join("register"), 0o555);
    if fs::remove_file(dir.join(format!("register/{serial}.pem"))).is_ok() {
        return;
    }

    // The register's own copy cannot be removed. The certificate is
    // deleted all the same as far as it matters: its key is gone.
    assert!(pki.store.delete(&serial, now()).is_err());
    assert!(
        !dir.join("certificates/nas.home.example/private-key.key")
            .exists()
    );
    lock(&dir.join("register"), 0o755);

    // Where the key itself cannot be removed, nothing is deleted: the
    // entry stays, to find the key by on the next attempt.
    let folder = dir.join("certificates/switch.home.example");
    lock(&folder, 0o555);
    assert!(pki.store.delete(&other, now()).is_err());
    assert!(folder.join("private-key.key").exists());
    assert!(Store::open(&dir).unwrap().find(&other).is_ok());
    lock(&folder, 0o755);
    pki.store.delete(&other, now()).unwrap();
    assert!(!folder.exists());
}

#[test]
fn writing_the_files_anew_tells_whoever_watches_the_workspace() {
    // Nothing in the register changes, but what a window shows of the
    // certificate does: its form, and whether its key is there.
    let mut pki = pki();
    let (serial, _) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    let before = Store::stamp(pki.store.dir()).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    pki.store
        .repackage(&serial, repack(ExportForm::Separate))
        .unwrap();
    assert_ne!(Store::stamp(pki.store.dir()).unwrap(), before);
}

#[test]
fn an_entry_that_does_not_name_its_signer_still_finds_the_ca_that_signed_it() {
    // As in a register from before the entries named the signer, once
    // the issuing CA of then was replaced.
    let mut pki = pki();
    let (serial, _) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    let replacement = pki
        .root
        .create_issuing("Test Issuing CA 2", key(), now())
        .unwrap();
    pki.store
        .set_issuing(replacement.certificate_der(), 2002)
        .unwrap();
    let index_file = pki.store.dir().join("index.toml");
    let index = fs::read_to_string(&index_file).unwrap();
    let named: String = index
        .lines()
        .filter(|line| !line.starts_with("issuer_key_id"))
        .map(|line| format!("{line}\n"))
        .collect();
    assert_ne!(named, index);
    fs::write(&index_file, named).unwrap();

    let mut old = Store::open(pki.store.dir()).unwrap();
    old.repackage(&serial, repack(ExportForm::Separate))
        .unwrap();
    assert_eq!(
        fs::read_to_string(
            pki.store
                .dir()
                .join("certificates/nas.home.example/intermediate-ca.crt")
        )
        .unwrap(),
        pki.issuing.certificate_pem()
    );
}

/// Renews a certificate the way the window and the command do: the CA
/// that signs says whether the register's copy is the certificate, what
/// the files are written from is read, then the CA signs, and the new
/// certificate is entered together with its files.
fn renew(pki: &mut Pki, serial: &str, opens: Option<&str>) -> Result<String, Error> {
    let at = now();
    let old = pki.store.find(serial).unwrap().clone();
    let previous = pki
        .store
        .certificate_to_renew(&old, pki.issuing.certificate_der())?;
    let renewal = pki.store.renewal(&old, opens)?;
    let request = LeafRequest::tls_server(old.names.clone()).unwrap();
    let issued = pki.issuing.reissue(&request, &previous, at).unwrap();
    let folder = pki
        .store
        .new_certificate_folder(&old.names[0], old.group.as_deref())
        .unwrap();
    let files = renewal.files(&issued, &old.names[0]).unwrap();
    let serial = pki
        .store
        .record_with(
            &folder,
            &issued,
            &request,
            CaRole::Issuing,
            Some(serial),
            at,
            &files,
        )
        .unwrap()
        .serial
        .clone();
    Ok(serial)
}

#[test]
fn every_kind_of_key_a_new_certificate_can_get_is_kept_repackaged_and_renewed() {
    for kind in [KeyKind::Rsa2048, KeyKind::Rsa3072, KeyKind::EcdsaP384] {
        let mut pki = pki();
        let device_key = kind.generate().unwrap();
        let name = "nas.home.example";
        let serial = issue_with_key(
            &mut pki,
            name,
            CaRole::Issuing,
            ExportForm::Separate,
            &device_key,
            true,
        );
        let folder = pki.store.dir().join("certificates").join(name);
        let key_file = || fs::read_to_string(folder.join("private-key.key")).unwrap();
        assert_eq!(key_file(), device_key.serialize_pem(), "{kind:?}");

        // Into one .p12 file and out of it again: the same key.
        let into_one = Repack {
            password: Some("correct horse"),
            ..repack(ExportForm::Pkcs12)
        };
        pki.store.repackage(&serial, into_one).unwrap();
        let out_again = Repack {
            opens: Some("correct horse"),
            ..repack(ExportForm::Separate)
        };
        pki.store.repackage(&serial, out_again).unwrap();
        assert_eq!(key_file(), device_key.serialize_pem(), "{kind:?}");

        // A renewal takes it along, and finds it belongs.
        let renewed = renew(&mut pki, &serial, None).unwrap();
        let record = pki.store.find(&renewed).unwrap().clone();
        assert!(pki.store.has_key(&record), "{kind:?}");
        assert_eq!(
            fs::read_to_string(
                pki.store
                    .dir()
                    .join("certificates/nas.home.example 2/private-key.key")
            )
            .unwrap(),
            device_key.serialize_pem(),
            "{kind:?}"
        );
    }
}

#[test]
fn a_renewed_certificate_has_its_key_in_its_own_folder() {
    let mut pki = pki();
    let (old, device_key) = issue_with_files(
        &mut pki,
        "vpn.home.example",
        CaRole::Issuing,
        ExportForm::Separate,
        true,
    );
    let renewed = renew(&mut pki, &old, None).unwrap();

    // The same form of files as before, and the same key.
    assert_eq!(
        files_of(&pki, "vpn.home.example 2"),
        ["certificate.crt", "intermediate-ca.crt", "private-key.key"]
    );
    let folder = pki.store.dir().join("certificates/vpn.home.example 2");
    assert_eq!(
        fs::read_to_string(folder.join("private-key.key")).unwrap(),
        device_key.serialize_pem()
    );
    let record = pki.store.find(&renewed).unwrap().clone();
    assert_eq!(pki.store.form(&record), Some(ExportForm::Separate));

    // Deleting the certificate it replaced takes nothing from it.
    pki.store.delete(&old, now()).unwrap();
    assert!(pki.store.has_key(&record));
    assert!(folder.join("private-key.key").is_file());
}

#[test]
fn a_renewed_certificate_in_a_p12_file_takes_its_password() {
    let mut pki = pki();
    let (old, device_key) = issue_with_files(
        &mut pki,
        "laptop.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    pki.store
        .repackage(
            &old,
            Repack {
                password: Some("correct horse"),
                encryption: P12Encryption::Compatible,
                ..repack(ExportForm::Pkcs12)
            },
        )
        .unwrap();

    // Without the password, or with a wrong one, nothing is signed.
    assert!(matches!(
        renew(&mut pki, &old, None),
        Err(Error::InvalidRequest(_))
    ));
    assert!(matches!(
        renew(&mut pki, &old, Some("wrong")),
        Err(Error::WrongP12Password)
    ));
    assert_eq!(pki.store.records().len(), 1);

    // With it, one file again, with the same password, the same key and
    // the same encryption for an older system.
    renew(&mut pki, &old, Some("correct horse")).unwrap();
    assert_eq!(files_of(&pki, "laptop.home.example 2"), ["certificate.p12"]);
    let sealed = fs::read(
        pki.store
            .dir()
            .join("certificates/laptop.home.example 2/certificate.p12"),
    )
    .unwrap();
    assert_eq!(
        yca_core::key_from_p12(&sealed, "correct horse")
            .unwrap()
            .as_slice(),
        device_key.serialize_der().as_slice()
    );
    assert_eq!(yca_core::p12_encryption(&sealed), P12Encryption::Compatible);
}

#[test]
fn a_p12_file_says_how_it_is_encrypted() {
    let mut pki = pki();
    let (serial, _) = issue_with_files(
        &mut pki,
        "phone.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    let sealed = || {
        fs::read(
            pki.store
                .dir()
                .join("certificates/phone.home.example/certificate.p12"),
        )
        .unwrap()
    };
    let mut store = Store::open(pki.store.dir()).unwrap();
    store
        .repackage(
            &serial,
            Repack {
                password: Some("pw-123456"),
                ..repack(ExportForm::Pkcs12)
            },
        )
        .unwrap();
    assert_eq!(yca_core::p12_encryption(&sealed()), P12Encryption::Modern);
    // Something that is no .p12 file at all is taken for a current one.
    assert_eq!(
        yca_core::p12_encryption(b"not a file"),
        P12Encryption::Modern
    );
}

#[test]
fn a_key_that_does_not_belong_to_the_certificate_is_not_renewed_with() {
    let mut pki = pki();
    let (old, _) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    fs::write(
        pki.store
            .dir()
            .join("certificates/nas.home.example/private-key.key"),
        key().serialize_pem(),
    )
    .unwrap();
    assert!(matches!(renew(&mut pki, &old, None), Err(Error::Store(_))));
    assert_eq!(pki.store.records().len(), 1);
}

#[test]
fn a_renewed_certificate_of_a_device_that_keeps_its_key_has_none() {
    let mut pki = pki();
    let (old, _) = issue_with_files(
        &mut pki,
        "switch.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        false,
    );
    renew(&mut pki, &old, None).unwrap();
    assert_eq!(files_of(&pki, "switch.home.example 2"), ["fullchain.crt"]);
}

/// What someone who can write into the folder would put in place of a
/// certificate to get a key of their own certified: a certificate with
/// that serial number, for their key, signed by a CA they made for it.
/// Returns it and the certificate of that CA, both in PEM form.
fn forged(serial: &str, name: &str) -> (String, String) {
    let serial: Vec<u8> = (0..serial.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&serial[at..at + 2], 16).unwrap())
        .collect();
    let mut theirs = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    theirs.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    theirs
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Test Issuing CA");
    let their_key = key();
    let their_ca = theirs.self_signed(&their_key).unwrap();
    let issuer = rcgen::Issuer::new(theirs, their_key);

    let mut leaf = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
    leaf.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    let certificate = leaf.signed_by(&key(), &issuer).unwrap();
    let pem = |der: &[u8]| pem::encode(&pem::Pem::new("CERTIFICATE", der));
    (pem(certificate.der()), pem(their_ca.der()))
}

#[test]
fn a_register_copy_that_was_exchanged_is_not_renewed() {
    let mut pki = pki();
    let nas = issue_into(&mut pki, "nas.home.example", None);
    let printer = issue_into(&mut pki, "printer.home.example", None);
    let record = pki.store.find(&nas).unwrap().clone();
    let copy = pki.store.dir().join(format!("register/{nas}.pem"));
    let genuine = fs::read_to_string(&copy).unwrap();

    // As issued, it is the certificate, and the CA that signed it says so.
    let der = pki
        .store
        .certificate_to_renew(&record, pki.issuing.certificate_der())
        .unwrap();
    assert_eq!(der, pki.store.certificate_der(&record).unwrap());
    // The root did not sign it, and is not taken for the CA that did.
    assert!(matches!(
        pki.store
            .certificate_to_renew(&record, pki.root.certificate_der()),
        Err(Error::Store(_))
    ));

    // A certificate with the same serial number for somebody else's key.
    let (theirs, _) = forged(&nas, "nas.home.example");
    fs::write(&copy, theirs).unwrap();
    assert!(matches!(renew(&mut pki, &nas, None), Err(Error::Store(_))));

    // Another certificate of this very CA, under the wrong serial number.
    fs::copy(
        pki.store.dir().join(format!("register/{printer}.pem")),
        &copy,
    )
    .unwrap();
    assert!(matches!(renew(&mut pki, &nas, None), Err(Error::Store(_))));

    // Nothing was issued for either, and the real one renews as before.
    assert_eq!(pki.store.records().len(), 2);
    fs::write(&copy, genuine).unwrap();
    renew(&mut pki, &nas, None).unwrap();
    assert_eq!(pki.store.records().len(), 3);
}

#[test]
fn a_certificate_of_a_replaced_issuing_ca_is_renewed_only_if_the_root_signed_that_ca() {
    let mut pki = pki();
    let nas = issue_into(&mut pki, "nas.home.example", None);
    let record = pki.store.find(&nas).unwrap().clone();
    let second = pki
        .root
        .create_issuing("Second Issuing CA", key(), now())
        .unwrap();
    pki.store
        .set_issuing(second.certificate_der(), ISSUING_KEY + 1)
        .unwrap();

    // The new issuing CA did not sign it, but the root that signed the new
    // one also signed the CA that did.
    pki.store
        .certificate_to_renew(&record, second.certificate_der())
        .unwrap();

    // The file of the replaced CA exchanged for a CA the root never signed,
    // and the copy for a certificate of that one.
    let retired = pki.store.dir().join("retired");
    let kept = fs::read_dir(&retired)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ending| ending == "pem"))
        .unwrap();
    let (theirs, their_ca) = forged(&nas, "nas.home.example");
    fs::write(&kept, their_ca).unwrap();
    fs::write(pki.store.dir().join(format!("register/{nas}.pem")), theirs).unwrap();
    assert!(matches!(
        pki.store
            .certificate_to_renew(&record, second.certificate_der()),
        Err(Error::Store(_))
    ));
}

#[test]
fn a_revoked_certificate_is_not_renewed() {
    let mut pki = pki();
    let (nas, _) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    pki.store.revoke(&nas, now()).unwrap();
    assert!(matches!(renew(&mut pki, &nas, None), Err(Error::Store(_))));
    assert_eq!(pki.store.records().len(), 1);
}

#[test]
fn the_certificate_a_renewal_replaced_is_revoked_if_it_still_can_be() {
    let mut pki = pki();
    let (nas, _) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    let renewed = renew(&mut pki, &nas, None).unwrap();

    assert!(pki.store.revoke_replaced(&nas, now()).unwrap());
    assert!(pki.store.find(&nas).unwrap().revoked_at.is_some());
    assert!(pki.store.find(&renewed).unwrap().revoked_at.is_none());
    // Revoked already, by this or by another program: nothing to do, and
    // nothing to complain of.
    assert!(!pki.store.revoke_replaced(&nas, now()).unwrap());
    // The same for one that was deleted in the meantime.
    pki.store.delete(&nas, now()).unwrap();
    assert!(!pki.store.revoke_replaced(&nas, now()).unwrap());
}

#[test]
fn a_folder_that_went_missing_is_not_given_to_the_next_certificate() {
    let mut pki = pki();
    let certificates = pki.store.dir().join("certificates");
    let (first, _) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    // Its owner moved the folder away, as the files are theirs to do with
    // as they like. The register still names it.
    let elsewhere = pki.store.dir().join("taken away");
    fs::rename(certificates.join("nas.home.example"), &elsewhere).unwrap();

    // The next certificate of that name gets a folder of its own.
    let (second, second_key) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    assert_eq!(
        pki.store.find(&second).unwrap().folder,
        "nas.home.example 2"
    );
    // So does one that renews the first, and a name that differs only in
    // its capitals, which is the same name to the disk.
    let renewed = renew(&mut pki, &second, None).unwrap();
    assert_eq!(
        pki.store.find(&renewed).unwrap().folder,
        "nas.home.example 3"
    );
    let capitals = issue_into(&mut pki, "NAS.home.example", None);
    assert_eq!(
        pki.store.find(&capitals).unwrap().folder,
        "NAS.home.example 4"
    );

    // Deleting the first takes nothing from the second.
    pki.store.delete(&first, now()).unwrap();
    assert_eq!(
        fs::read_to_string(certificates.join("nas.home.example 2/private-key.key")).unwrap(),
        second_key.serialize_pem()
    );
    assert_eq!(
        files_of(&pki, "nas.home.example 2"),
        ["fullchain.crt", "private-key.key"]
    );
    // And what was moved away is where its owner put it.
    assert!(elsewhere.join("private-key.key").is_file());
}

#[test]
fn a_certificate_moved_into_a_group_does_not_take_a_folder_the_register_names() {
    let mut pki = pki();
    let certificates = pki.store.dir().join("certificates");
    let inside = issue_into(&mut pki, "nas.home.example", Some("Office"));
    fs::remove_dir_all(certificates.join("Office/nas.home.example")).unwrap();

    let moved = issue_into(&mut pki, "nas.home.example", None);
    pki.store.set_group(&moved, Some("Office")).unwrap();
    assert_eq!(
        pki.store.find(&moved).unwrap().folder,
        "Office/nas.home.example 2"
    );
    assert_eq!(
        pki.store.find(&inside).unwrap().folder,
        "Office/nas.home.example"
    );
}

#[test]
fn a_folder_two_entries_name_is_left_alone() {
    let mut pki = pki();
    let certificates = pki.store.dir().join("certificates");
    let first = issue_into(&mut pki, "old.home.example", None);
    let (second, second_key) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    // A workspace from before folders were kept apart: the first entry
    // names the folder of the second.
    let index_file = pki.store.dir().join("index.toml");
    let index = fs::read_to_string(&index_file).unwrap();
    fs::write(
        &index_file,
        index.replace(
            "folder = \"old.home.example\"",
            "folder = \"nas.home.example\"",
        ),
    )
    .unwrap();
    let mut store = Store::open(pki.store.dir()).unwrap();
    assert_eq!(store.find(&first).unwrap().folder, "nas.home.example");

    // Writing the files of the first again would write over the second's.
    assert!(matches!(
        store.repackage(&first, repack(ExportForm::Separate)),
        Err(Error::Store(_))
    ));
    // Deleting it takes its entry and leaves the folder to the second.
    store.delete(&first, now()).unwrap();
    assert!(store.find(&first).is_err());
    assert_eq!(
        fs::read_to_string(certificates.join("nas.home.example/private-key.key")).unwrap(),
        second_key.serialize_pem()
    );
    // Which is then alone in it, and can be written again and deleted.
    store
        .repackage(&second, repack(ExportForm::Separate))
        .unwrap();
    store.delete(&second, now()).unwrap();
    assert!(!certificates.join("nas.home.example").exists());
}

#[test]
fn files_are_not_written_again_with_a_key_that_is_not_the_certificates() {
    let mut pki = pki();
    let (serial, _) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    let folder = pki.store.dir().join("certificates/nas.home.example");
    let foreign = key().serialize_pem();
    fs::write(folder.join("private-key.key"), &foreign).unwrap();

    assert!(matches!(
        pki.store.repackage(&serial, repack(ExportForm::Separate)),
        Err(Error::Store(_))
    ));
    // Nothing was written or removed.
    assert_eq!(
        files_of(&pki, "nas.home.example"),
        ["fullchain.crt", "private-key.key"]
    );
    assert_eq!(
        fs::read_to_string(folder.join("private-key.key")).unwrap(),
        foreign
    );
}

#[test]
fn a_register_whose_serial_numbers_lead_elsewhere_is_refused() {
    let mut pki = pki();
    let serial = issue_into(&mut pki, "nas.home.example", None);
    let index = pki.store.dir().join("index.toml");
    let text = fs::read_to_string(&index).unwrap();
    assert!(text.contains(&format!("serial = \"{serial}\"")));
    // A serial number names the register's own copy of the certificate,
    // which is read, and removed when the certificate is deleted.
    let outside = pki.store.dir().parent().unwrap().join("outside.pem");
    fs::write(&outside, "not yca's").unwrap();
    for elsewhere in ["../../outside", "/etc/passwd", "", "AB12", "12 34", "zz"] {
        fs::write(
            &index,
            text.replace(
                &format!("serial = \"{serial}\""),
                &format!("serial = \"{elsewhere}\""),
            ),
        )
        .unwrap();
        assert!(
            matches!(Store::open(pki.store.dir()), Err(Error::Store(_))),
            "{elsewhere}"
        );
    }
    assert_eq!(fs::read_to_string(&outside).unwrap(), "not yca's");
}

#[test]
fn a_register_whose_replaced_certificate_has_no_serial_number_is_refused() {
    let mut pki = pki();
    let serial = issue_into(&mut pki, "nas.home.example", None);
    let index = pki.store.dir().join("index.toml");
    let text = fs::read_to_string(&index).unwrap();
    let with_replaced = |replaced: &str| {
        text.replace(
            &format!("serial = \"{serial}\""),
            &format!("serial = \"{serial}\"\nreplaces = \"{replaced}\""),
        )
    };
    // One that is a serial number is read as before.
    fs::write(&index, with_replaced("0abc")).unwrap();
    let store = Store::open(pki.store.dir()).unwrap();
    assert_eq!(
        store.find(&serial).unwrap().replaces.as_deref(),
        Some("0abc")
    );
    // `yca list` shows the first twelve bytes of it, and fell over where
    // the twelfth was in the middle of a letter.
    for replaced in ["aaaaaaaaaaaé", "../../outside", "", "AB12"] {
        fs::write(&index, with_replaced(replaced)).unwrap();
        assert!(
            matches!(Store::open(pki.store.dir()), Err(Error::Store(_))),
            "{replaced}"
        );
    }
}

#[test]
fn a_register_that_was_changed_after_it_was_opened_is_refused_as_well() {
    let mut pki = pki();
    let serial = issue_into(&mut pki, "nas.home.example", None);
    let outside = pki.store.dir().parent().unwrap().join("outside.pem");
    fs::write(&outside, "not yca's").unwrap();

    // Another program writes to the register while this one has the
    // workspace open, as a window has for hours.
    let index = pki.store.dir().join("index.toml");
    let text = fs::read_to_string(&index).unwrap();
    fs::write(
        &index,
        text.replace(
            &format!("serial = \"{serial}\""),
            "serial = \"../../outside\"",
        ),
    )
    .unwrap();
    assert!(matches!(
        pki.store.delete("../../outside", now()),
        Err(Error::Store(_))
    ));
    assert!(matches!(
        pki.store.revoke(&serial, now()),
        Err(Error::Store(_))
    ));
    assert_eq!(fs::read_to_string(&outside).unwrap(), "not yca's");

    fs::write(
        &index,
        text.replace(
            "folder = \"nas.home.example\"",
            "folder = \"../../elsewhere\"",
        ),
    )
    .unwrap();
    assert!(matches!(
        pki.store.delete(&serial, now()),
        Err(Error::Store(_))
    ));
    assert!(matches!(
        pki.store.set_group(&serial, Some("Office")),
        Err(Error::Store(_))
    ));
}

#[cfg(unix)]
#[test]
fn links_in_the_workspace_do_not_lead_what_yca_writes_or_deletes_out_of_it() {
    use std::os::unix::fs::symlink;

    let mut pki = pki();
    let elsewhere = pki.store.dir().parent().unwrap().join("elsewhere");
    fs::create_dir_all(elsewhere.join("mine")).unwrap();
    fs::write(elsewhere.join("mine/private-key.key"), "somebody's own key").unwrap();
    let certificates = pki.store.dir().join("certificates");

    // The folder of a certificate exchanged for a link to somebody's folder
    // that happens to hold a file of the same name.
    let (linked, _) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    fs::remove_dir_all(certificates.join("nas.home.example")).unwrap();
    symlink(
        elsewhere.join("mine"),
        certificates.join("nas.home.example"),
    )
    .unwrap();
    assert!(matches!(
        pki.store.delete(&linked, now()),
        Err(Error::Store(_))
    ));
    assert!(matches!(
        pki.store.repackage(&linked, repack(ExportForm::Separate)),
        Err(Error::Store(_))
    ));
    assert!(matches!(
        pki.store.set_group(&linked, Some("Office")),
        Err(Error::Store(_))
    ));
    assert_eq!(
        fs::read_to_string(elsewhere.join("mine/private-key.key")).unwrap(),
        "somebody's own key"
    );
    assert!(pki.store.find(&linked).is_ok());
    fs::remove_file(certificates.join("nas.home.example")).unwrap();

    // The folder of a group exchanged for a link: nothing new goes there.
    issue_into(&mut pki, "printer.home.example", Some("Office"));
    fs::remove_dir_all(certificates.join("Office")).unwrap();
    symlink(&elsewhere, certificates.join("Office")).unwrap();
    assert!(matches!(
        pki.store
            .new_certificate_folder("switch.home.example", Some("Office")),
        Err(Error::Store(_))
    ));
    assert!(!elsewhere.join("switch.home.example").exists());
    fs::remove_file(certificates.join("Office")).unwrap();

    // And `certificates` itself.
    fs::rename(&certificates, pki.store.dir().join("put aside")).unwrap();
    symlink(&elsewhere, &certificates).unwrap();
    assert!(matches!(
        pki.store
            .new_certificate_folder("switch.home.example", None),
        Err(Error::Store(_))
    ));
    assert!(!elsewhere.join("switch.home.example").exists());
}

#[cfg(unix)]
#[test]
fn a_link_where_a_file_is_written_through_is_not_followed() {
    use std::os::unix::fs::symlink;

    let mut pki = pki();
    let theirs = pki.store.dir().parent().unwrap().join("theirs.txt");
    fs::write(&theirs, "somebody's own file").unwrap();
    let (serial, device_key) = issue_with_files(
        &mut pki,
        "nas.home.example",
        CaRole::Issuing,
        ExportForm::Fullchain,
        true,
    );
    let folder = pki.store.dir().join("certificates/nas.home.example");

    // Where a private key is written through on its way into its file.
    symlink(&theirs, folder.join(".private-key.key.tmp")).unwrap();
    pki.store
        .repackage(&serial, repack(ExportForm::Separate))
        .unwrap();
    assert_eq!(fs::read_to_string(&theirs).unwrap(), "somebody's own file");
    assert_eq!(
        fs::read_to_string(folder.join("private-key.key")).unwrap(),
        device_key.serialize_pem()
    );
    assert!(
        !fs::symlink_metadata(folder.join("private-key.key"))
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // And where the register is written through.
    symlink(&theirs, pki.store.dir().join("index.toml.tmp")).unwrap();
    pki.store.revoke(&serial, now()).unwrap();
    assert_eq!(fs::read_to_string(&theirs).unwrap(), "somebody's own file");
    assert!(
        Store::open(pki.store.dir())
            .unwrap()
            .find(&serial)
            .unwrap()
            .revoked_at
            .is_some()
    );
}

#[test]
fn an_issuing_ca_that_was_replaced_is_not_put_back() {
    let mut pki = pki();
    let at = now();
    let second = pki
        .root
        .create_issuing("Second Issuing CA", key(), at)
        .unwrap();
    pki.store
        .set_issuing(second.certificate_der(), 2002)
        .unwrap();
    let [retired] = pki.store.retired() else {
        panic!("expected one replaced issuing CA");
    };
    let first = retired.serial.clone();

    // Lost, found again and plugged in: it stays replaced.
    assert!(matches!(
        pki.store
            .set_issuing(pki.issuing.certificate_der(), ISSUING_KEY),
        Err(Error::Store(_))
    ));
    // Nor does a new certificate for its key make it current again. The
    // key was given up, maybe because its YubiKey was lost, and its
    // certificates are counted among those of the CA that was replaced.
    let same_key = KeyPair::try_from(pki.issuing.key().serialize_der()).unwrap();
    let again = pki
        .root
        .create_issuing("Test Issuing CA", same_key, at)
        .unwrap();
    assert!(matches!(
        pki.store.set_issuing(again.certificate_der(), ISSUING_KEY),
        Err(Error::Store(why)) if why.contains("replaced in this workspace before")
    ));
    // The more so once the root has revoked it.
    pki.store.revoke_retired(&first, at).unwrap();
    assert!(matches!(
        pki.store
            .set_issuing(pki.issuing.certificate_der(), ISSUING_KEY),
        Err(Error::Store(_))
    ));
    assert!(matches!(
        pki.store.set_issuing(again.certificate_der(), ISSUING_KEY),
        Err(Error::Store(why)) if why.contains("revoked by the root CA")
    ));

    let reopened = Store::open(pki.store.dir()).unwrap();
    assert_eq!(
        reopened.ca_certificate_der(CaRole::Issuing).unwrap(),
        second.certificate_der()
    );
    assert_eq!(reopened.ca(CaRole::Issuing).unwrap().yubikey, 2002);
    assert_eq!(reopened.retired().len(), 1);
}

#[test]
fn the_same_issuing_ca_found_on_another_yubikey_goes_on_counting_its_lists() {
    let mut pki = pki();
    let at = now();
    let list = pki.issuing.revocation_list(&[], 1, at).unwrap();
    pki.store.save_crl(CaRole::Issuing, &list).unwrap();
    assert_eq!(pki.store.next_crl_number(CaRole::Issuing).unwrap(), 2);

    // The same certificate, as on a second YubiKey that carries a copy of
    // an imported key. It is not a replacement, and the list after the
    // first is still the second.
    pki.store
        .set_issuing(pki.issuing.certificate_der(), 3003)
        .unwrap();
    assert!(pki.store.retired().is_empty());
    assert_eq!(pki.store.ca(CaRole::Issuing).unwrap().yubikey, 3003);
    assert_eq!(pki.store.next_crl_number(CaRole::Issuing).unwrap(), 2);
}

#[test]
fn a_new_certificate_for_the_key_of_the_issuing_ca_is_that_ca_still() {
    // Another tool renewed the certificate of the issuing CA for the key
    // it has, under the same name. Taken over, it is the same CA: nothing
    // is replaced, what it signed stays its own and can be revoked, and
    // its lists go on counting.
    let mut pki = pki();
    let at = now();
    let of_it = issue_into(&mut pki, "nas.home.example", None);
    let list = pki.issuing.revocation_list(&[], 1, at).unwrap();
    pki.store.save_crl(CaRole::Issuing, &list).unwrap();

    let same_key = KeyPair::try_from(pki.issuing.key().serialize_der()).unwrap();
    let renewed = pki
        .root
        .create_issuing("Test Issuing CA", same_key, at)
        .unwrap();
    assert_ne!(renewed.certificate_der(), pki.issuing.certificate_der());
    pki.store
        .set_issuing(renewed.certificate_der(), ISSUING_KEY)
        .unwrap();
    assert!(pki.store.retired().is_empty());
    assert_eq!(
        pki.store.ca_certificate_der(CaRole::Issuing).unwrap(),
        renewed.certificate_der()
    );
    let record = pki.store.find(&of_it).unwrap();
    assert!(pki.store.retired_issuer(record).is_none());
    pki.store.revoke(&of_it, at).unwrap();
    let listed: Vec<_> = pki
        .store
        .revoked(CaRole::Issuing, at)
        .into_iter()
        .map(|entry| entry.serial)
        .collect();
    assert_eq!(listed, vec![of_it]);
    assert_eq!(pki.store.next_crl_number(CaRole::Issuing).unwrap(), 2);

    // Under another name the same key is not taken: devices find a CA by
    // its name, and what it signed under the old one would lose its chain.
    let same_key = KeyPair::try_from(pki.issuing.key().serialize_der()).unwrap();
    let renamed = pki
        .root
        .create_issuing("Renamed Issuing CA", same_key, at)
        .unwrap();
    assert!(matches!(
        pki.store.set_issuing(renamed.certificate_der(), ISSUING_KEY),
        Err(Error::Store(why)) if why.contains("under another name")
    ));
    assert_eq!(
        pki.store.ca_certificate_der(CaRole::Issuing).unwrap(),
        renewed.certificate_der()
    );
}

/// An issuing CA as another tool may make it: with no subject key
/// identifier in its certificate. rcgen gives one to every CA it makes, so
/// this certificate says that it is a CA by an extension of its own.
fn issuing_ca_without_identifier(root: &Authority<KeyPair>, name: &str) -> Authority<KeyPair> {
    use x509_parser::extensions::ParsedExtension;

    let key = key();
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    // Basic constraints: a CA, with no CA below it.
    let mut constraints = rcgen::CustomExtension::from_oid_content(
        &[2, 5, 29, 19],
        vec![0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00],
    );
    constraints.set_criticality(true);
    params.custom_extensions = vec![constraints];
    params.use_authority_key_identifier_extension = true;
    params.not_before = now() - Duration::minutes(5);
    params.not_after = root.not_after();
    let signer =
        rcgen::Issuer::from_ca_cert_der(&root.certificate_der().to_vec().into(), root.key())
            .unwrap();
    let der = params.signed_by(&key, &signer).unwrap().der().to_vec();
    assert!(!parse(&der).iter_extensions().any(|extension| matches!(
        extension.parsed_extension(),
        ParsedExtension::SubjectKeyIdentifier(_)
    )));
    Authority::load(&der, key).unwrap()
}

#[test]
fn issuing_cas_without_a_key_identifier_keep_their_certificates_apart() {
    // Two issuing CAs from another tool, neither of which names a key
    // identifier, one after the other, and then one of yca's. Each keeps
    // what it signed apart from what the CAs after it signed, and its own
    // certificate on file.
    let at = now();
    let root = Authority::create_root("Test Root CA", key(), at).unwrap();
    let first = issuing_ca_without_identifier(&root, "First Issuing CA");
    let second = issuing_ca_without_identifier(&root, "Second Issuing CA");
    let third = root.create_issuing("Third Issuing CA", key(), at).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut store =
        Store::create(dir.path().join("pki"), root.certificate_der(), ROOT_KEY).unwrap();
    let request = LeafRequest::tls_client("laptop").unwrap();
    let issue = |store: &mut Store, ca: &Authority<KeyPair>| {
        let issued = ca.issue(&request, &key(), at).unwrap();
        store
            .record(&issued, &request, CaRole::Issuing, None, at)
            .unwrap()
            .serial
            .clone()
    };

    store.set_issuing(first.certificate_der(), 2001).unwrap();
    let of_first = issue(&mut store, &first);
    assert!(store.find(&of_first).unwrap().issuer_key_id.is_some());

    store.set_issuing(second.certificate_der(), 2002).unwrap();
    let of_second = issue(&mut store, &second);
    let signer = |store: &Store, serial: &str| {
        store
            .retired_issuer(store.find(serial).unwrap())
            .map(|ca| ca.subject.clone())
    };
    assert_eq!(
        signer(&store, &of_first).as_deref(),
        Some("CN=First Issuing CA")
    );
    assert_eq!(signer(&store, &of_second), None);
    // The second cannot revoke what the first signed, and its list names
    // what it revoked itself and nothing else.
    assert!(matches!(store.revoke(&of_first, at), Err(Error::Store(_))));
    store.revoke(&of_second, at).unwrap();
    let listed = |store: &Store| -> Vec<String> {
        store
            .revoked(CaRole::Issuing, at)
            .into_iter()
            .map(|entry| entry.serial)
            .collect()
    };
    assert_eq!(listed(&store), vec![of_second.clone()]);

    store.set_issuing(third.certificate_der(), 2003).unwrap();
    assert_eq!(
        signer(&store, &of_second).as_deref(),
        Some("CN=Second Issuing CA")
    );
    assert!(listed(&store).is_empty());
    // Both replaced CAs are on file, each in a file of its own, and each
    // certificate is written with the CA that signed it.
    let kept = fs::read_dir(store.dir().join("retired"))
        .unwrap()
        .filter(|entry| entry.as_ref().unwrap().path().extension() == Some("pem".as_ref()))
        .count();
    assert_eq!(kept, 2);
    let mut store = Store::open(store.dir()).unwrap();
    for (serial, ca) in [(&of_first, &first), (&of_second, &second)] {
        let written = store
            .repackage(serial, repack(ExportForm::Separate))
            .unwrap();
        let intermediate = written
            .files
            .iter()
            .find(|file| file.name == "intermediate-ca.crt")
            .unwrap();
        assert_eq!(intermediate.contents, ca.certificate_pem().into_bytes());
    }
}

#[test]
fn certificates_whose_entries_do_not_name_their_ca_go_with_it_when_it_is_replaced() {
    // As in a register from before every entry named the CA that signed
    // it. Once that CA is replaced, they are not the new CA's to revoke.
    let mut pki = pki();
    let at = now();
    let of_old = issue_into(&mut pki, "nas.home.example", None);
    let index_file = pki.store.dir().join("index.toml");
    let index = fs::read_to_string(&index_file).unwrap();
    let unnamed: String = index
        .lines()
        .filter(|line| !line.starts_with("issuer_key_id"))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(&index_file, unnamed).unwrap();
    let mut store = Store::open(pki.store.dir()).unwrap();
    assert!(store.find(&of_old).unwrap().issuer_key_id.is_none());

    let second = pki
        .root
        .create_issuing("Second Issuing CA", key(), at)
        .unwrap();
    store.set_issuing(second.certificate_der(), 2002).unwrap();
    let record = store.find(&of_old).unwrap();
    assert_eq!(
        store.retired_issuer(record).map(|ca| ca.subject.as_str()),
        Some("CN=Test Issuing CA")
    );
    assert!(matches!(store.revoke(&of_old, at), Err(Error::Store(_))));
    assert!(store.revoked(CaRole::Issuing, at).is_empty());
}

#[test]
fn two_programs_starting_a_workspace_in_one_folder_leave_one_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("pki");
    let at = now();
    // Each has a root CA of its own and finds the folder free at the
    // same moment: two agents, say, or a script run twice.
    let roots: Vec<Authority<KeyPair>> = (0..8)
        .map(|n| Authority::create_root(&format!("Root CA {n}"), key(), at).unwrap())
        .collect();
    let start = std::sync::Barrier::new(roots.len());
    let made: Vec<Option<Vec<u8>>> = std::thread::scope(|scope| {
        let programs: Vec<_> = roots
            .iter()
            .map(|root| {
                scope.spawn(|| {
                    start.wait();
                    Store::create(&folder, root.certificate_der(), ROOT_KEY)
                        .ok()
                        .map(|_| root.certificate_der().to_vec())
                })
            })
            .collect();
        programs
            .into_iter()
            .map(|program| program.join().unwrap())
            .collect()
    });

    let winners: Vec<&Vec<u8>> = made.iter().flatten().collect();
    assert_eq!(winners.len(), 1, "one program makes the workspace");
    // And it is whole: the root CA on file is the one the list of CAs
    // names, not another program's written over it.
    let store = Store::open(&folder).unwrap();
    assert_eq!(&store.ca_certificate_der(CaRole::Root).unwrap(), winners[0]);
    let subject = parse(winners[0]).subject().to_string();
    assert_eq!(store.ca(CaRole::Root).unwrap().subject, subject);
}

#[test]
fn a_register_that_lost_its_list_of_cas_is_not_written_over() {
    let mut pki = pki();
    issue_into(&mut pki, "nas.home.example", None);
    let dir = pki.store.dir().to_owned();
    let register = fs::read(dir.join("index.toml")).unwrap();
    // Deleted by hand, or not brought along by whatever synchronises the
    // folder.
    fs::remove_file(dir.join("ca.toml")).unwrap();
    assert!(!Store::exists(&dir));

    // Whoever is about to make a CA for a new workspace learns it before.
    assert!(matches!(Store::can_start_in(&dir), Err(Error::Store(_))));
    assert!(Store::can_start_in(dir.with_file_name("not there yet")).is_ok());
    let other = Authority::create_root("Another Root CA", key(), now()).unwrap();
    let refused = Store::create(&dir, other.certificate_der(), ROOT_KEY);
    assert!(matches!(refused, Err(Error::Store(_))));
    // What is left is left as it was: the register, and the root CA that
    // goes with it.
    assert_eq!(fs::read(dir.join("index.toml")).unwrap(), register);
    assert_eq!(
        fs::read_to_string(dir.join("root.pem")).unwrap(),
        pki.root.certificate_pem()
    );
    assert!(!Store::exists(&dir));
}

#[test]
fn an_emptied_register_is_not_taken_for_one_with_nothing_in_it() {
    // A register that names no certificates says so. An empty file, as a
    // tool that synchronises the folder or a disk that failed may leave
    // one, is not that: taken for an empty register, the revocations in
    // it would be gone from the next lists.
    let mut pki = pki();
    let at = now();
    let serial = issue_into(&mut pki, "nas.home.example", None);
    pki.store.revoke(&serial, at).unwrap();
    let dir = pki.store.dir().to_owned();
    let register = dir.join("index.toml");

    // A workspace with nothing in its register yet opens as ever.
    let fresh = tempfile::tempdir().unwrap();
    let nothing_yet = Store::create(
        fresh.path().join("pki"),
        pki.root.certificate_der(),
        ROOT_KEY,
    )
    .unwrap();
    assert!(Store::open(nothing_yet.dir()).unwrap().records().is_empty());

    for emptied in ["", "\n", "  \n\n"] {
        fs::write(&register, emptied).unwrap();
        let refused = Store::open(&dir);
        assert!(
            matches!(&refused, Err(Error::Store(why)) if why.contains("is empty")),
            "{emptied:?}: {refused:?}"
        );
    }

    // Emptied while the workspace is open in a program, it is not taken
    // for an empty register by the next change either, which would write
    // a register with that change alone.
    fs::write(&register, "").unwrap();
    let request = LeafRequest::tls_server(["printer.home.example"]).unwrap();
    let issued = pki.issuing.issue(&request, &key(), at).unwrap();
    let refused = pki
        .store
        .record(&issued, &request, CaRole::Issuing, None, at);
    assert!(
        matches!(&refused, Err(Error::Store(why)) if why.contains("is empty")),
        "{refused:?}"
    );
    assert_eq!(fs::read(&register).unwrap(), b"");

    // Without its list of CAs as well, no workspace is started over it.
    fs::remove_file(dir.join("ca.toml")).unwrap();
    assert!(matches!(Store::can_start_in(&dir), Err(Error::Store(_))));
}

#[test]
fn a_list_of_a_ca_that_was_replaced_meanwhile_is_not_kept_as_the_new_ones() {
    let mut pki = pki();
    let at = now();
    // One program has the old issuing CA sign its first list. The PIN is
    // being typed, or the YubiKey waits for its touch.
    let mut command = Store::open(pki.store.dir()).unwrap();
    let number = command.next_crl_number(CaRole::Issuing).unwrap();
    let list = pki.issuing.revocation_list(&[], number, at).unwrap();

    // Meanwhile another one replaces that CA.
    let second = pki
        .root
        .create_issuing("Second Issuing CA", key(), at)
        .unwrap();
    pki.store
        .set_issuing(second.certificate_der(), 2002)
        .unwrap();

    // The new CA has signed no list either, so the number fits. The list
    // is still not the new CA's.
    assert!(matches!(
        command.save_crl(CaRole::Issuing, &list),
        Err(Error::Store(_))
    ));
    let dir = pki.store.dir();
    assert!(!dir.join("crl/issuing.crl").exists());
    assert!(!dir.join("crl/issuing.crl.pem").exists());
    let after = Store::open(dir).unwrap();
    assert_eq!(after.crl_status(CaRole::Issuing, at).unwrap().number, None);
    // The new CA's own first list is number one.
    assert_eq!(after.next_crl_number(CaRole::Issuing).unwrap(), 1);

    // Nor is a list of the root kept as the issuing CA's.
    let of_root = pki.root.revocation_list(&[], 1, at).unwrap();
    assert!(matches!(
        pki.store.save_crl(CaRole::Issuing, &of_root),
        Err(Error::Store(_))
    ));
}

/// Something in the way of a file the store is about to write: a folder
/// under the name the file is written through. Stands for a write that
/// fails, as on a full disk.
fn in_the_way(of: &std::path::Path) -> std::path::PathBuf {
    let obstacle = of.with_file_name(format!("{}.tmp", of.file_name().unwrap().to_string_lossy()));
    fs::create_dir_all(obstacle.join("full")).unwrap();
    obstacle
}

#[test]
fn a_list_number_is_not_used_twice_when_a_list_could_not_be_written() {
    let mut pki = pki();
    let at = now();
    let dir = pki.store.dir().to_owned();
    fs::create_dir_all(dir.join("crl")).unwrap();
    let obstacle = in_the_way(&dir.join("crl/issuing.crl"));

    let first = pki.issuing.revocation_list(&[], 1, at).unwrap();
    assert!(pki.store.save_crl(CaRole::Issuing, &first).is_err());
    // Number one is spent, although no list carries it: the list was
    // signed, and may have been taken from the YubiKey's answer already.
    let reopened = Store::open(&dir).unwrap();
    assert_eq!(reopened.next_crl_number(CaRole::Issuing).unwrap(), 2);
    assert!(!dir.join("crl/issuing.crl.pem").exists());

    fs::remove_dir_all(obstacle).unwrap();
    // The same list again is out of sequence now; the next one is kept.
    assert!(pki.store.save_crl(CaRole::Issuing, &first).is_err());
    let second = pki.issuing.revocation_list(&[], 2, at).unwrap();
    pki.store.save_crl(CaRole::Issuing, &second).unwrap();
    assert_eq!(
        pki.store.crl_status(CaRole::Issuing, at).unwrap().number,
        Some(2)
    );
}

#[test]
fn the_next_list_comes_after_the_list_on_file_where_the_count_is_behind() {
    // The list of CAs counts the lists of each CA, and it is a file like
    // any other: put back from a backup, it counts fewer than were signed.
    // So does one that an earlier version left when it stopped between
    // the list and the count. The list on file carries its own number.
    let mut pki = pki();
    let at = now();
    let first = pki.issuing.revocation_list(&[], 1, at).unwrap();
    pki.store.save_crl(CaRole::Issuing, &first).unwrap();
    let cas = pki.store.dir().join("ca.toml");
    let counted_one = fs::read(&cas).unwrap();
    for number in [2, 3] {
        let list = pki.issuing.revocation_list(&[], number, at).unwrap();
        pki.store.save_crl(CaRole::Issuing, &list).unwrap();
    }
    fs::write(&cas, &counted_one).unwrap();

    let mut store = Store::open(pki.store.dir()).unwrap();
    assert_eq!(store.ca(CaRole::Issuing).unwrap().crl_number, 1);
    assert_eq!(
        store.crl_status(CaRole::Issuing, at).unwrap().number,
        Some(3)
    );
    // Devices may have list 3 already; a list 2 would be older to them.
    assert_eq!(store.next_crl_number(CaRole::Issuing).unwrap(), 4);
    let fourth = pki.issuing.revocation_list(&[], 4, at).unwrap();
    store.save_crl(CaRole::Issuing, &fourth).unwrap();
    assert_eq!(store.next_crl_number(CaRole::Issuing).unwrap(), 5);

    // A list on file that this CA did not sign counts nothing, whatever
    // its number.
    let stranger = Authority::create_root("Stranger Root CA", key(), at).unwrap();
    let foreign = stranger.revocation_list(&[], 99, at).unwrap();
    fs::write(pki.store.dir().join("crl/issuing.crl.pem"), foreign.pem()).unwrap();
    let store = Store::open(pki.store.dir()).unwrap();
    assert_eq!(store.next_crl_number(CaRole::Issuing).unwrap(), 5);
    assert_eq!(store.crl_status(CaRole::Issuing, at).unwrap().number, None);

    // One of this CA's with the highest number there is leaves no number
    // for a list after it, and none is made up.
    let last = pki.issuing.revocation_list(&[], u64::MAX, at).unwrap();
    fs::write(pki.store.dir().join("crl/issuing.crl.pem"), last.pem()).unwrap();
    let store = Store::open(pki.store.dir()).unwrap();
    assert!(matches!(
        store.next_crl_number(CaRole::Issuing),
        Err(Error::Store(why)) if why.contains("no list can follow it")
    ));
}

#[test]
fn a_replacement_that_was_stopped_halfway_is_finished_by_doing_it_again() {
    let mut pki = pki();
    let at = now();
    let of_the_first = issue_into(&mut pki, "nas.home.example", None);
    let dir = pki.store.dir().to_owned();
    let second = pki
        .root
        .create_issuing("Second Issuing CA", key(), at)
        .unwrap();

    // The new certificate cannot be written: the replacement stops after
    // the list of CAs and before the certificate.
    let obstacle = in_the_way(&dir.join("issuing.pem"));
    assert!(
        pki.store
            .set_issuing(second.certificate_der(), 2002)
            .is_err()
    );
    // The workspace still opens, with the old certificate on file and the
    // old CA among those that were replaced.
    let stopped = Store::open(&dir).unwrap();
    assert_eq!(
        stopped.ca_certificate_der(CaRole::Issuing).unwrap(),
        pki.issuing.certificate_der()
    );
    assert_eq!(stopped.retired().len(), 1);

    // Done again, as the app tells the person to, it finishes: the new CA
    // is in place, and the old one is retired once and can be revoked.
    // Whoever does it again is told which CA was replaced, although it
    // was among the replaced ones already.
    fs::remove_dir_all(obstacle).unwrap();
    let mut again = Store::open(&dir).unwrap();
    let shown = again.ca_fingerprints(CaRole::Issuing).unwrap().sha256;
    let replaced = again
        .set_issuing_in_place_of(second.certificate_der(), 2002, Some(&shown))
        .unwrap()
        .expect("the first issuing CA was replaced");
    assert_eq!(replaced.subject, "CN=Test Issuing CA");
    assert_eq!(
        again.ca_certificate_der(CaRole::Issuing).unwrap(),
        second.certificate_der()
    );
    let [retired] = again.retired() else {
        panic!("expected one replaced issuing CA");
    };
    let first = retired.serial.clone();
    let record = again.find(&of_the_first).unwrap().clone();
    assert!(again.retired_issuer(&record).is_some());
    again.revoke_retired(&first, at).unwrap();
    assert!(Store::open(&dir).unwrap().retired()[0].revoked_at.is_some());
}

#[test]
fn a_replacement_goes_for_the_issuing_ca_that_was_shown_and_no_other() {
    let mut pki = pki();
    let at = now();
    let dir = pki.store.dir().to_owned();
    // The wizard has been open for a while. What it shows as the issuing
    // CA to be replaced is the one the workspace had when it was opened.
    let shown = pki.store.ca_fingerprints(CaRole::Issuing).unwrap().sha256;

    // Meanwhile another program has replaced that one.
    let mut command = Store::open(&dir).unwrap();
    let second = pki
        .root
        .create_issuing("Second Issuing CA", key(), at)
        .unwrap();
    command.set_issuing(second.certificate_der(), 2002).unwrap();

    // The wizard's new CA does not take the place of a CA it never showed.
    let third = pki
        .root
        .create_issuing("Third Issuing CA", key(), at)
        .unwrap();
    assert!(matches!(
        pki.store
            .set_issuing_in_place_of(third.certificate_der(), 2003, Some(&shown)),
        Err(Error::Store(_))
    ));
    // Nor does it come as the first issuing CA of a workspace that has one.
    assert!(matches!(
        pki.store
            .set_issuing_in_place_of(third.certificate_der(), 2003, None),
        Err(Error::Store(_))
    ));
    let untouched = Store::open(&dir).unwrap();
    assert_eq!(
        untouched.ca_certificate_der(CaRole::Issuing).unwrap(),
        second.certificate_der()
    );
    assert_eq!(untouched.retired().len(), 1);

    // In place of the one that is there, and was shown, it goes. What
    // comes back is the CA it replaced: the one to revoke if the person
    // said that its YubiKey was stolen, and not whichever was retired
    // last or first.
    let shown = untouched.ca_fingerprints(CaRole::Issuing).unwrap().sha256;
    let replaced = pki
        .store
        .set_issuing_in_place_of(third.certificate_der(), 2003, Some(&shown))
        .unwrap()
        .expect("an issuing CA was replaced");
    assert_eq!(replaced.subject, "CN=Second Issuing CA");
    pki.store.revoke_retired(&replaced.serial, at).unwrap();

    let revoked = |name: &str| {
        pki.store
            .retired()
            .iter()
            .find(|ca| ca.subject == name)
            .expect("a replaced issuing CA of that name")
            .revoked_at
            .is_some()
    };
    assert!(revoked("CN=Second Issuing CA"));
    assert!(!revoked("CN=Test Issuing CA"));
}

#[test]
fn a_first_issuing_ca_is_entered_as_one_only_where_there_is_none() {
    let at = now();
    let root = Authority::create_root("Lone Root CA", key(), at).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut store =
        Store::create(dir.path().join("pki"), root.certificate_der(), ROOT_KEY).unwrap();
    let issuing = root.create_issuing("First Issuing CA", key(), at).unwrap();

    // A window that believes there is one to replace is behind the folder.
    assert!(matches!(
        store.set_issuing_in_place_of(issuing.certificate_der(), ISSUING_KEY, Some("AB CD")),
        Err(Error::Store(_))
    ));
    assert!(store.ca(CaRole::Issuing).is_none());

    let replaced = store
        .set_issuing_in_place_of(issuing.certificate_der(), ISSUING_KEY, None)
        .unwrap();
    assert!(replaced.is_none());
    assert_eq!(store.everyday_ca(), CaRole::Issuing);
}

#[test]
fn a_workspace_that_could_not_be_finished_can_be_started_again() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("pki");
    let root = Authority::create_root("Test Root CA", key(), now()).unwrap();

    // The very last file cannot be written: everything else is there, the
    // empty register included, and the folder is no workspace.
    fs::create_dir_all(&folder).unwrap();
    let obstacle = in_the_way(&folder.join("ca.toml"));
    assert!(Store::create(&folder, root.certificate_der(), ROOT_KEY).is_err());
    assert!(folder.join("index.toml").exists());
    assert!(!Store::exists(&folder));

    // By then the root CA may be on its YubiKey. Starting the workspace
    // once more, in the same folder, has to work: an empty register is
    // nobody's record of anything.
    fs::remove_dir_all(obstacle).unwrap();
    assert!(Store::can_start_in(&folder).is_ok());
    let store = Store::create(&folder, root.certificate_der(), ROOT_KEY).unwrap();
    assert!(store.records().is_empty());
    assert_eq!(
        Store::open(&folder)
            .unwrap()
            .ca_certificate_der(CaRole::Root)
            .unwrap(),
        root.certificate_der()
    );
}

#[test]
fn whoever_watches_a_workspace_is_told_when_a_change_is_finished() {
    let mut pki = pki();
    let at = now();
    let dir = pki.store.dir().to_owned();
    let modified = |name: &str| fs::metadata(dir.join(name)).unwrap().modified().unwrap();

    // A revocation list: the list of CAs is written first, the list
    // itself after it. A window that looked in between has seen the new
    // number and the old list.
    let list = pki.issuing.revocation_list(&[], 1, at).unwrap();
    pki.store.save_crl(CaRole::Issuing, &list).unwrap();
    assert!(modified("crl/issuing.crl.pem") >= modified("ca.toml"));
    // What tells it to look again is marked once everything is written.
    assert!(modified(".lock") >= modified("crl/issuing.crl.pem"));

    // And that mark is part of what a watcher compares.
    let before = Store::stamp(&dir).unwrap();
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(dir.join(".lock"))
        .unwrap();
    lock.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5))
        .unwrap();
    assert_ne!(Store::stamp(&dir).unwrap(), before);

    // The proof that a CA key was made inside its YubiKey is written
    // without touching the register at all, and shows in the window too.
    let before = Store::stamp(&dir).unwrap();
    let attestation = Attestation {
        certificate_der: pki.issuing.certificate_der().to_vec(),
        intermediate_der: pki.root.certificate_der().to_vec(),
    };
    pki.store
        .save_attestation(CaRole::Issuing, &attestation)
        .unwrap();
    assert_ne!(Store::stamp(&dir).unwrap(), before);
}

#[test]
fn the_view_of_a_workspace_says_when_a_status_changes_with_time() {
    let mut pki = pki();
    // Nothing issued: nothing changes with time but a revocation list
    // that is due, and none was signed.
    assert_eq!(
        yca_core::view::workspace(&pki.store).unwrap().next_change,
        None
    );

    let at = now();
    let mut issue = |name: &str, days: i64| {
        let request = LeafRequest::tls_server([name])
            .unwrap()
            .valid_for(Duration::days(days))
            .unwrap();
        let issued = pki.issuing.issue(&request, &key(), at).unwrap();
        let folder = pki.store.new_certificate_folder(name, None).unwrap();
        pki.store
            .record_in(&folder, &issued, &request, CaRole::Issuing, None, at)
            .unwrap()
            .not_after
    };
    // One that expires soon already, and is next to change when it has
    // expired; and one that is far from expiring soon.
    let soon = issue("soon.home.example", 10);
    issue("later.home.example", 300);
    let shown = yca_core::view::workspace(&pki.store).unwrap();
    assert_eq!(shown.next_change, Some(yca_core::view::timestamp(soon)));
}
