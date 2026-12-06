//! What `yca` answers when its arguments cannot be read. None of these
//! tests gets as far as a workspace or a YubiKey: the arguments are
//! refused before anything is looked at.

use std::process::{Command, Output};

fn yca(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_yca"))
        .args(arguments)
        .output()
        .unwrap()
}

/// The one document `yca` answered with, and what its `error` says.
fn error_in(output: &Output) -> String {
    let document: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&output.stdout)));
    document["error"].as_str().unwrap().to_owned()
}

#[test]
fn wrong_arguments_are_answered_with_one_document_where_json_is_asked_for() {
    // A script that asked for JSON reads standard output and nothing
    // else, also where its arguments were wrong.
    for arguments in [
        &[
            "--json",
            "issue",
            "--profile",
            "web-server",
            "--name",
            "nas.home.example",
        ][..],
        // --json after the command, and a workspace that was not named.
        &["list", "--json"],
        &["--json", "list", "--store", "workspace", "--no-such-option"],
        &["--json", "no-such-command"],
    ] {
        let output = yca(arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        let said = error_in(&output);
        assert!(!said.is_empty(), "{arguments:?}");
        assert!(!said.starts_with("error:"), "{said}");
        assert!(
            output.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // What is said is what was wrong.
    let output = yca(&["--json", "issue", "--profile", "web-server", "--name", "x"]);
    let said = error_in(&output);
    assert!(said.contains("web-server"), "{said}");
    assert!(said.contains("tls-server"), "{said}");
    assert!(error_in(&yca(&["list", "--json"])).contains("--store"));
}

#[test]
fn without_json_wrong_arguments_are_said_on_standard_error() {
    let output = yca(&["list"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--store"));
}

#[test]
fn help_and_the_version_come_as_text_also_with_json() {
    let output = yca(&["--json", "--version"]);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.starts_with("yca "), "{text}");
    let output = yca(&["--json", "--help"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage:"));
}

#[test]
fn a_new_ca_gets_no_p256_key() {
    // Refused as the arguments are read, before any YubiKey is looked at.
    for command in ["init-root", "init-issuing"] {
        let output = yca(&[
            command, "--name", "Test CA", "--device", "1", "--key", "p256",
        ]);
        assert_eq!(output.status.code(), Some(2), "{command}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("p256") && said.contains("p384"), "{said}");
    }
}
