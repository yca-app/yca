//! A renewal from the command line, as far as it gets without a YubiKey.

use std::process::Command;

use time::OffsetDateTime;
use yca_core::device::CaRole;
use yca_core::{Authority, KeyPair, LeafRequest, PKCS_ECDSA_P256_SHA256, Store};

#[test]
fn a_renewal_whose_names_are_refused_says_how_to_change_them() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    let at = OffsetDateTime::now_utc();
    let key = || KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let root = Authority::create_root("Test Root CA", key(), at).unwrap();
    let mut store = Store::create(&path, root.certificate_der(), 1001).unwrap();
    let request = LeafRequest::tls_server(["nas.home.example"]).unwrap();
    let issued = root.issue(&request, &key(), at).unwrap();
    let folder = store
        .new_certificate_folder("nas.home.example", None)
        .unwrap();
    let serial = store
        .record_in(&folder, &issued, &request, CaRole::Root, None, at)
        .unwrap()
        .serial
        .clone();
    // Issued before names were checked, with a port in its name: a
    // renewal takes the names from the register.
    let index = path.join("index.toml");
    let text = std::fs::read_to_string(&index).unwrap();
    assert!(text.contains(r#"names = ["nas.home.example"]"#), "{text}");
    std::fs::write(
        &index,
        text.replace(
            r#"names = ["nas.home.example"]"#,
            r#"names = ["nas.home.example:8443"]"#,
        ),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_yca"))
        .args(["reissue", "--store", path.to_str().unwrap()])
        .args(["--serial", &serial])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{said}");
    assert!(
        said.contains("is not a host name or an IP address"),
        "{said}"
    );
    assert!(
        said.contains("A renewal keeps the names; give the certificate others with --name"),
        "{said}"
    );
}
