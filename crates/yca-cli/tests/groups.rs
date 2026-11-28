//! The commands that sort certificates into groups, run as a user would
//! run them, against a workspace made with in-memory keys. None of them
//! needs a YubiKey.

use std::path::Path;
use std::process::Command;

use time::OffsetDateTime;
use yca_core::device::CaRole;
use yca_core::{Authority, KeyPair, LeafRequest, PKCS_ECDSA_P256_SHA256, Store};

fn key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
}

/// Runs `yca` and gives back what it printed, and whether it succeeded.
fn yca(arguments: &[&str]) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_yca"))
        .args(arguments)
        .output()
        .unwrap();
    let mut printed = String::from_utf8_lossy(&output.stdout).into_owned();
    printed.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.success(), printed)
}

/// Runs `yca --json` and gives back the one document it answers with.
fn yca_json(arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_yca"))
        .arg("--json")
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

/// The first name of every certificate a document lists, in order of
/// the alphabet.
fn names(document: &serde_json::Value) -> Vec<String> {
    let mut names: Vec<String> = document["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|certificate| certificate["names"][0].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names
}

/// A workspace with three certificates, one of them in a group already.
/// Gives back their serial numbers.
fn workspace(dir: &Path) -> Vec<String> {
    let at = OffsetDateTime::now_utc();
    let root = Authority::create_root("Test Root CA", key(), at).unwrap();
    let issuing = root.create_issuing("Test Issuing CA", key(), at).unwrap();
    let mut store = Store::create(dir, root.certificate_der(), 1001).unwrap();
    store.set_issuing(issuing.certificate_der(), 1002).unwrap();
    [
        ("nas.acme.example", Some("Acme Ltd")),
        ("switch.acme.example", None),
        ("printer.home.example", None),
    ]
    .into_iter()
    .map(|(name, group)| {
        let request = LeafRequest::tls_server([name]).unwrap();
        let issued = issuing.issue(&request, &key(), at).unwrap();
        let folder = store.new_certificate_folder(name, group).unwrap();
        store
            .record_in(&folder, &issued, &request, CaRole::Issuing, None, at)
            .unwrap()
            .serial
            .clone()
    })
    .collect()
}

#[test]
fn certificates_are_sorted_into_groups_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    let serials = workspace(&path);
    let store = path.to_str().unwrap();

    // The list has a column for the group once there is one.
    let (ok, listed) = yca(&["list", "--store", store]);
    assert!(ok, "{listed}");
    assert!(listed.contains("GROUP"), "{listed}");
    assert!(listed.contains("Acme Ltd  nas.acme.example"), "{listed}");

    // Into the group, spelled the way it was typed this time.
    let (ok, moved) = yca(&[
        "group",
        "--store",
        store,
        "--serial",
        &serials[1],
        "--name",
        "acme ltd",
    ]);
    assert!(ok, "{moved}");
    assert!(moved.contains("group \"Acme Ltd\""), "{moved}");
    assert!(
        path.join("certificates/Acme Ltd/switch.acme.example")
            .is_dir()
    );

    // One group alone.
    let (ok, listed) = yca(&["list", "--store", store, "--group", "ACME LTD"]);
    assert!(ok, "{listed}");
    assert!(listed.contains("nas.acme.example"), "{listed}");
    assert!(listed.contains("switch.acme.example"), "{listed}");
    assert!(!listed.contains("printer.home.example"), "{listed}");
    let (ok, listed) = yca(&["list", "--store", store, "--group", "nobody"]);
    assert!(ok, "{listed}");
    assert!(listed.contains("No certificates in a group"), "{listed}");

    // Out of the group again, both at once; the group is gone with them.
    let (ok, moved) = yca(&[
        "group",
        "--store",
        store,
        "--serial",
        &serials[0],
        "--serial",
        &serials[1],
        "--none",
    ]);
    assert!(ok, "{moved}");
    assert!(!path.join("certificates/Acme Ltd").exists());
    assert!(path.join("certificates/nas.acme.example").is_dir());
    let (_, listed) = yca(&["list", "--store", store]);
    assert!(!listed.contains("GROUP"), "{listed}");
}

#[test]
fn a_mistyped_serial_number_moves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    let serials = workspace(&path);
    let store = path.to_str().unwrap();

    let (ok, said) = yca(&[
        "group",
        "--store",
        store,
        "--serial",
        &serials[2],
        "--serial",
        "ffffffffffff",
        "--name",
        "Home",
    ]);
    assert!(!ok, "{said}");
    assert!(path.join("certificates/printer.home.example").is_dir());
    assert!(!path.join("certificates/Home").exists());

    // Neither a name nor --none is not a request.
    let (ok, _) = yca(&["group", "--store", store, "--serial", &serials[2]]);
    assert!(!ok);
    let (ok, said) = yca(&[
        "group",
        "--store",
        store,
        "--serial",
        &serials[2],
        "--name",
        "  ",
    ]);
    assert!(!ok, "{said}");
    assert!(said.contains("--none"), "{said}");
}

#[test]
fn a_group_is_listed_with_what_cannot_be_seen_in_its_name_written_out() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    workspace(&path);
    // The register is a file that other programs can write to. A group
    // named with an escape sequence cleared the terminal when it was
    // listed, and could redraw what was listed before it.
    let index = path.join("index.toml");
    let text = std::fs::read_to_string(&index).unwrap();
    assert!(text.contains("group = \"Acme Ltd\""));
    std::fs::write(
        &index,
        text.replace("group = \"Acme Ltd\"", "group = \"Acme\\u001b[2J Ltd\""),
    )
    .unwrap();
    let (fine, printed) = yca(&["list", "--store", path.to_str().unwrap()]);
    assert!(fine, "{printed}");
    assert!(!printed.contains('\u{1b}'), "{printed:?}");
    assert!(printed.contains("Acme\\u{001b}[2J Ltd"), "{printed}");
}

#[test]
fn a_list_for_a_script_keeps_to_the_group_that_was_asked_for() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    workspace(&path);
    let store = path.to_str().unwrap();

    // Everything, as long as no group is named.
    let all = yca_json(&["list", "--store", store]);
    assert_eq!(
        names(&all),
        [
            "nas.acme.example",
            "printer.home.example",
            "switch.acme.example"
        ]
    );

    // One group alone, in whatever case it was typed. What a script hands
    // on to `revoke` or `delete` must not be the whole workspace.
    let acme = yca_json(&["list", "--store", store, "--group", "ACME LTD"]);
    assert_eq!(names(&acme), ["nas.acme.example"]);
    // The CAs of the workspace are in the document as before.
    assert_eq!(acme["root"]["yubikey"], 1001);
    assert_eq!(acme["issuing"]["yubikey"], 1002);

    // A group that no certificate is in lists nothing, not everything.
    let nobody = yca_json(&["list", "--store", store, "--group", "nobody"]);
    assert!(names(&nobody).is_empty(), "{nobody}");
    let blank = yca_json(&["list", "--store", store, "--group", " "]);
    assert!(names(&blank).is_empty(), "{blank}");
}
