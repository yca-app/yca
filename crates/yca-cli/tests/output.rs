//! Where the command writes files, and where it does not. None of these
//! tests needs a YubiKey, and none gets as far as one.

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
