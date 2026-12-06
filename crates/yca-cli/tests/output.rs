//! Where the command writes files, and where it does not. None of these
//! tests needs a YubiKey, and none gets as far as one.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

/// Runs `yca` in `dir` and gives back what it printed, and whether it
/// succeeded.
fn yca_in(dir: &Path, arguments: &[&str]) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_yca"))
        .current_dir(dir)
        .args(arguments)
        .output()
        .unwrap();
    let mut printed = String::from_utf8_lossy(&output.stdout).into_owned();
    printed.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.success(), printed)
}

#[test]
fn a_new_issuing_ca_takes_a_workspace_or_a_directory_not_both() {
    // With a workspace, the certificate of the new CA and the attestation
    // of its key are kept in the workspace, and nothing is written beside
    // it. A directory named on top of that is refused as it is read,
    // before anything is looked at or asked for.
    let dir = tempfile::tempdir().unwrap();
    let (ok, said) = yca_in(
        dir.path(),
        &[
            "init-issuing",
            "--name",
            "Test Issuing CA",
            "--device",
            "1",
            "--store",
            "workspace",
            "--out",
            "elsewhere",
        ],
    );
    assert!(!ok, "{said}");
    assert!(said.contains("--out"), "{said}");
    assert!(said.contains("--store"), "{said}");
    assert!(said.contains("cannot be used with"), "{said}");
    assert!(!dir.path().join("elsewhere").exists());
    assert!(!dir.path().join("out").exists());
}

/// A throwaway certificate with keys made in memory, written as files into
/// a directory: what `yca issue` does without a workspace, less the
/// YubiKey.
fn demo(dir: &Path, more: &[&str]) -> (bool, String) {
    let mut arguments = vec!["demo", "--host", "nas.example", "--algorithm", "ecdsa"];
    arguments.extend(more);
    yca_in(dir, &arguments)
}

#[test]
fn the_files_of_an_earlier_certificate_are_not_written_over() {
    let dir = tempfile::tempdir().unwrap();
    // The directory is made where it is not there, and the key in it is
    // its owner's alone.
    let (ok, said) = demo(dir.path(), &["--out", "first/certificate"]);
    assert!(ok, "{said}");
    let out = dir.path().join("first/certificate");
    let key = fs::read(out.join("private-key.key")).unwrap();
    let chain = fs::read(out.join("fullchain.crt")).unwrap();
    let mode = |name: &str| fs::metadata(out.join(name)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode("private-key.key"), 0o600);

    // A second certificate does not go into the same directory, in the
    // same form or another: the files have the same names, and the key of
    // the first has no other copy.
    for form in ["fullchain", "separate"] {
        let (ok, said) = demo(dir.path(), &["--out", "first/certificate", "--files", form]);
        assert!(!ok, "{said}");
        assert!(
            said.contains(
                "already holds private-key.key from an earlier certificate, \
                 and yca does not write over it. Move the old files away, \
                 or name another directory with --out"
            ),
            "{said}"
        );
        assert_eq!(fs::read(out.join("private-key.key")).unwrap(), key);
        assert_eq!(fs::read(out.join("fullchain.crt")).unwrap(), chain);
        assert!(!out.join("certificate.crt").exists());
    }

    // Nor is a certificate alone written over, as a device's own request
    // leaves it, and no key is laid beside it.
    fs::remove_file(out.join("private-key.key")).unwrap();
    let (ok, said) = demo(dir.path(), &["--out", "first/certificate"]);
    assert!(!ok, "{said}");
    assert!(said.contains("already holds fullchain.crt"), "{said}");
    assert!(!out.join("private-key.key").exists());

    // Another directory takes it.
    let (ok, said) = demo(dir.path(), &["--out", "second"]);
    assert!(ok, "{said}");
    assert!(dir.path().join("second/private-key.key").is_file());
}

#[test]
fn without_a_directory_named_the_files_go_to_out_once() {
    let dir = tempfile::tempdir().unwrap();
    let (ok, said) = demo(dir.path(), &[]);
    assert!(ok, "{said}");
    let key = fs::read(dir.path().join("out/private-key.key")).unwrap();

    let (ok, said) = demo(dir.path(), &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("out already holds"), "{said}");
    assert_eq!(
        fs::read(dir.path().join("out/private-key.key")).unwrap(),
        key
    );
}

#[test]
fn a_key_is_not_written_through_a_link_or_into_a_file_others_can_read() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();

    // A link where the key goes would take it somewhere else.
    let elsewhere = dir.path().join("elsewhere.key");
    std::os::unix::fs::symlink(&elsewhere, out.join("private-key.key")).unwrap();
    let (ok, said) = demo(dir.path(), &[]);
    assert!(!ok, "{said}");
    assert!(!elsewhere.exists());
    assert!(!out.join("fullchain.crt").exists());
    fs::remove_file(out.join("private-key.key")).unwrap();

    // A file that is there keeps what it holds and who may read it: the
    // key is not poured into it.
    fs::write(out.join("private-key.key"), "what was there").unwrap();
    fs::set_permissions(
        out.join("private-key.key"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let (ok, said) = demo(dir.path(), &[]);
    assert!(!ok, "{said}");
    assert_eq!(
        fs::read_to_string(out.join("private-key.key")).unwrap(),
        "what was there"
    );
}

#[test]
fn a_directory_that_is_taken_is_refused_before_a_yubikey_is_asked() {
    // `yca issue` without a workspace: where the files go is settled before
    // the CA is opened, so the answer is the same with no YubiKey at all.
    // The serial number is one no YubiKey has: nothing could sign for it.
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("out")).unwrap();
    fs::write(dir.path().join("out/private-key.key"), "an earlier key").unwrap();
    let (ok, said) = yca_in(
        dir.path(),
        &[
            "issue",
            "--profile",
            "tls-server",
            "--name",
            "nas.example",
            "--device",
            "1",
        ],
    );
    assert!(!ok, "{said}");
    assert!(said.contains("out already holds private-key.key"), "{said}");
    assert_eq!(
        fs::read_to_string(dir.path().join("out/private-key.key")).unwrap(),
        "an earlier key"
    );
}

#[test]
fn a_directory_that_takes_no_files_is_refused_before_anything_is_made() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    fs::set_permissions(&out, fs::Permissions::from_mode(0o555)).unwrap();
    // Whoever may write anywhere, as root may, has no such directory.
    if fs::write(out.join("anything"), "").is_ok() {
        return;
    }

    // `yca issue` is refused before the YubiKey is asked: the certificate
    // and its new key would be lost after the signature.
    let (ok, said) = yca_in(
        dir.path(),
        &[
            "issue",
            "--profile",
            "tls-server",
            "--name",
            "nas.example",
            "--device",
            "1",
        ],
    );
    assert!(!ok, "{said}");
    assert!(said.contains("cannot be written to"), "{said}");
    let (ok, said) = demo(dir.path(), &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("cannot be written to"), "{said}");
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);

    fs::set_permissions(&out, fs::Permissions::from_mode(0o755)).unwrap();
    let (ok, said) = demo(dir.path(), &[]);
    assert!(ok, "{said}");
    // Nothing is left of finding out.
    let mut left: Vec<String> = fs::read_dir(&out)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, ["fullchain.crt", "private-key.key"]);
}

#[test]
fn names_from_a_request_are_checked_before_they_are_printed() {
    // A device's request with a name that holds a terminal's escape
    // sequence, which would redraw the line it is printed on and hide the
    // names that are signed. It is refused before it is printed, and
    // before a YubiKey is asked for anything.
    let dir = tempfile::tempdir().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = vec![
        rcgen::SanType::DnsName("evil.example".try_into().unwrap()),
        rcgen::SanType::DnsName("\u{1b}[1A\u{1b}[2Knas.example".try_into().unwrap()),
    ];
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let request = params.serialize_request(&key).unwrap().pem().unwrap();
    fs::write(dir.path().join("device.csr"), request).unwrap();

    let (ok, said) = yca_in(
        dir.path(),
        &[
            "sign-csr",
            "--csr",
            "device.csr",
            "--profile",
            "tls-server",
            "--device",
            "1",
        ],
    );
    assert!(!ok, "{said}");
    assert!(!said.contains('\u{1b}'), "{said:?}");
    assert!(said.contains("\\u{001b}"), "{said}");
    assert!(!said.contains("Request for"), "{said}");
}

#[test]
fn a_vpn_gateway_with_an_ecdsa_key_is_warned_about_before_anything_is_looked_at() {
    // The workspace is not there, so nothing gets as far as a YubiKey:
    // what iPhones make of the key is said before that.
    let dir = tempfile::tempdir().unwrap();
    let warned = |profile: &str, key: &[&str]| {
        let mut arguments = vec![
            "issue",
            "--profile",
            profile,
            "--name",
            "vpn.example",
            "--store",
            "no-workspace",
        ];
        arguments.extend(key);
        let (ok, said) = yca_in(dir.path(), &arguments);
        assert!(!ok, "{said}");
        assert!(said.contains("no-workspace"), "{said}");
        said.contains("iPhone")
    };
    for profile in ["ipsec-gateway", "ipsec-client"] {
        assert!(warned(profile, &["--algorithm", "ecdsa-p384"]));
        // As it was called before 1.0.6.
        assert!(warned(profile, &["--algorithm", "ecdsa"]));
        // RSA 3072 unless asked otherwise.
        assert!(!warned(profile, &[]));
        assert!(!warned(profile, &["--algorithm", "rsa-2048"]));
    }
    assert!(!warned("tls-server", &["--algorithm", "ecdsa-p384"]));
}

/// The kind and size of the public key of a certificate.
fn key_of(der: &[u8]) -> (&'static str, usize) {
    use x509_parser::prelude::FromDer;
    use x509_parser::public_key::PublicKey;
    let (_, certificate) = x509_parser::certificate::X509Certificate::from_der(der).unwrap();
    match certificate.public_key().parsed().unwrap() {
        PublicKey::RSA(rsa) => ("RSA", rsa.key_size()),
        PublicKey::EC(point) => ("EC", point.key_size()),
        _ => ("other", 0),
    }
}

#[test]
fn a_new_certificate_gets_rsa_3072_under_a_p384_ca_unless_another_key_is_asked_for() {
    let dir = tempfile::tempdir().unwrap();
    for (n, (algorithm, expected)) in [
        (None, ("RSA", 3072)),
        (Some("rsa-3072"), ("RSA", 3072)),
        (Some("rsa-2048"), ("RSA", 2048)),
        (Some("rsa"), ("RSA", 2048)),
        (Some("ecdsa-p384"), ("EC", 384)),
        (Some("ecdsa"), ("EC", 384)),
    ]
    .into_iter()
    .enumerate()
    {
        let out = format!("out{n}");
        let mut arguments = vec!["demo", "--host", "nas.example", "--out", &out];
        if let Some(algorithm) = algorithm {
            arguments.extend(["--algorithm", algorithm]);
        }
        let (ok, said) = yca_in(dir.path(), &arguments);
        assert!(ok, "{said}");
        let chain = pem::parse_many(fs::read(dir.path().join(&out).join("fullchain.crt")).unwrap())
            .unwrap();
        assert_eq!(key_of(chain[0].contents()), expected, "{algorithm:?}");
        // The issuing CA has the key a CA on a YubiKey has.
        assert_eq!(key_of(chain[1].contents()), ("EC", 384), "{algorithm:?}");
    }
    // P-256 is made no more.
    let (ok, said) = yca_in(
        dir.path(),
        &["demo", "--host", "nas.example", "--algorithm", "ecdsa-p256"],
    );
    assert!(!ok, "{said}");
}
