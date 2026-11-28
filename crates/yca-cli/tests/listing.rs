//! What `yca list` says of the certificates of a workspace, in text and in
//! JSON, against a workspace made with in-memory keys. None of it needs a
//! YubiKey.

use std::path::Path;
use std::process::Command;

use time::OffsetDateTime;
use yca_core::device::CaRole;
use yca_core::{Authority, KeyPair, LeafRequest, PKCS_ECDSA_P256_SHA256, Store};

fn key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
}

/// The columns `yca list` prints for the certificate with this name:
/// serial number, status, end, purpose, the CA that signed it, names.
fn row(store: &Path, name: &str) -> Vec<String> {
    let output = Command::new(env!("CARGO_BIN_EXE_yca"))
        .args(["list", "--store", store.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    let listed = String::from_utf8_lossy(&output.stdout).into_owned();
    let line = listed
        .lines()
        .find(|line| line.ends_with(name))
        .unwrap_or_else(|| panic!("{name} is not listed:\n{listed}"));
    line.split_whitespace().map(str::to_owned).collect()
}

/// What `yca --json list` says of the certificate with this name.
fn listed_as(store: &Path, name: &str) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_yca"))
        .args(["--json", "list", "--store", store.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    document["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|certificate| certificate["names"][0] == name)
        .unwrap()
        .clone()
}

#[test]
fn what_a_revoked_issuing_ca_signed_is_listed_as_revoked() {
    // The issuing CA was replaced, and later revoked by the root CA, as
    // when its YubiKey was lost. Devices that have the root's list refuse
    // what it signed, and the list says so in text as it does in JSON.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    let at = OffsetDateTime::now_utc();
    let root = Authority::create_root("Test Root CA", key(), at).unwrap();
    let first = root.create_issuing("Test Issuing CA", key(), at).unwrap();
    let second = root.create_issuing("Second Issuing CA", key(), at).unwrap();
    let mut store = Store::create(&path, root.certificate_der(), 1001).unwrap();
    store.set_issuing(first.certificate_der(), 1002).unwrap();
    let issue = |store: &mut Store, ca: &Authority<KeyPair>, name: &str| {
        let request = LeafRequest::tls_server([name]).unwrap();
        let issued = ca.issue(&request, &key(), at).unwrap();
        store
            .record(&issued, &request, CaRole::Issuing, None, at)
            .unwrap();
    };
    issue(&mut store, &first, "nas.home.example");
    store.set_issuing(second.certificate_der(), 1003).unwrap();
    issue(&mut store, &second, "printer.home.example");

    // Replaced, the old CA's certificate stays valid.
    let nas = row(&path, "nas.home.example");
    assert_eq!((nas[1].as_str(), nas[4].as_str()), ("valid", "replaced"));
    assert_eq!(listed_as(&path, "nas.home.example")["status"], "valid");

    let replaced = store.retired()[0].serial.clone();
    store.revoke_retired(&replaced, at).unwrap();
    let nas = row(&path, "nas.home.example");
    assert_eq!((nas[1].as_str(), nas[4].as_str()), ("revoked", "revoked"));
    let shown = listed_as(&path, "nas.home.example");
    assert_eq!(shown["status"], "revoked");
    assert_eq!(shown["issuer"], "revoked");

    // What the CA of today signed is as it was.
    let printer = row(&path, "printer.home.example");
    assert_eq!(
        (printer[1].as_str(), printer[4].as_str()),
        ("valid", "issuing")
    );
}
