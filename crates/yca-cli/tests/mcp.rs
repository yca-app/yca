//! `yca mcp`, driven the way an agent's program drives it: messages in on
//! standard input, answers out on standard output. The app is stood in
//! for by a socket that answers as the window would.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};
use time::OffsetDateTime;
use yca_core::agent::{APP_IDENTIFIER, note_workspace};
use yca_core::device::CaRole;
use yca_core::{Authority, KeyPair, LeafRequest, PKCS_ECDSA_P256_SHA256, Store};

fn key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
}

/// A workspace with two certificates; gives back their serial numbers.
fn workspace(dir: &Path) -> Vec<String> {
    let at = OffsetDateTime::now_utc();
    let root = Authority::create_root("Test Root CA", key(), at).unwrap();
    let issuing = root.create_issuing("Test Issuing CA", key(), at).unwrap();
    let mut store = Store::create(dir, root.certificate_der(), 1001).unwrap();
    store.set_issuing(issuing.certificate_der(), 1002).unwrap();
    ["nas.acme.example", "printer.home.example"]
        .into_iter()
        .map(|name| {
            let request = LeafRequest::tls_server([name]).unwrap();
            let issued = issuing.issue(&request, &key(), at).unwrap();
            store
                .record(&issued, &request, CaRole::Issuing, None, at)
                .unwrap()
                .serial
                .clone()
        })
        .collect()
}

/// The home folder of a server that is started with this socket.
fn home(socket: &Path) -> &Path {
    socket.parent().unwrap()
}

/// The app's folder, as that server finds it.
fn app_folder(socket: &Path) -> PathBuf {
    home(socket)
        .join(if cfg!(target_os = "macos") {
            "Library/Application Support"
        } else {
            ".local/share"
        })
        .join(APP_IDENTIFIER)
}

/// Opens a workspace in the app, as far as that server can tell.
fn open_in_the_app(socket: &Path, workspace: &Path) {
    note_workspace(&app_folder(socket), Some(workspace)).unwrap();
}

/// The window's end of one request, and the request.
fn taken_by_the_window(listener: &UnixListener) -> (UnixStream, Value) {
    let (stream, _) = listener.accept().unwrap();
    let mut line = String::new();
    BufReader::new(stream.try_clone().unwrap())
        .read_line(&mut line)
        .unwrap();
    (stream, serde_json::from_str(&line).unwrap())
}

/// The program at the other end of the server.
struct Agent {
    server: Child,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
    asked: u64,
}

impl Agent {
    fn start(socket: &Path) -> Self {
        let mut server = Command::new(env!("CARGO_BIN_EXE_yca"))
            .arg("mcp")
            .env("YCA_AGENT_SOCKET", socket)
            // Which workspace is open in the app is noted in the app's
            // folder. That of whoever runs the tests is not looked at.
            .env("HOME", home(socket))
            .env_remove("XDG_DATA_HOME")
            // One call waits this long for the person, not most of a minute.
            .env("YCA_AGENT_PATIENCE_MS", "150")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let to = server.stdin.take().unwrap();
        let from = BufReader::new(server.stdout.take().unwrap());
        Self {
            server,
            to,
            from,
            asked: 0,
        }
    }

    /// Sends a request and gives back the result, or the error.
    fn ask(&mut self, method: &str, params: Value) -> Value {
        self.asked += 1;
        let message =
            json!({ "jsonrpc": "2.0", "id": self.asked, "method": method, "params": params });
        writeln!(self.to, "{message}").unwrap();
        let mut line = String::new();
        self.from.read_line(&mut line).unwrap();
        let answer: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(answer["id"], self.asked, "{line}");
        answer
    }

    /// Calls a tool; gives back whether it failed and what it said, as
    /// JSON if it is JSON.
    fn call(&mut self, tool: &str, arguments: Value) -> (bool, Value) {
        let answer = self.ask(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        );
        let result = &answer["result"];
        let said = result["content"][0]["text"].as_str().unwrap().to_owned();
        let value = serde_json::from_str(&said).unwrap_or(Value::String(said));
        (result["isError"].as_bool().unwrap(), value)
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

#[test]
fn an_agent_reads_and_sorts_a_workspace_by_itself() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    let serials = workspace(&path);
    let folder = path.to_str().unwrap();
    let mut agent = Agent::start(&dir.path().join("no-app.sock"));

    // It says what it is, and takes the revision it is asked for.
    let hello = agent.ask(
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "Test Agent", "version": "1" },
        }),
    );
    assert_eq!(hello["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(hello["result"]["serverInfo"]["name"], "yca");
    assert!(
        hello["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("Never ask for a PIN")
    );
    assert!(
        hello["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("You do not need to know where the workspace is")
    );
    // A notification gets no answer; the next answer is the next request's.
    writeln!(
        agent.to,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )
    .unwrap();
    assert_eq!(agent.ask("ping", json!({}))["result"], json!({}));
    assert_eq!(
        agent.ask("resources/list", json!({}))["error"]["code"],
        -32601
    );

    // The tools describe themselves; none of them takes a secret.
    let listed = agent.ask("tools/list", json!({}));
    let tools = listed["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    for expected in [
        "get_workspace",
        "issue_certificate",
        "repackage_certificate",
        "revoke_certificate",
        "wait_for_request",
    ] {
        assert!(names.contains(&expected), "{names:?}");
    }
    assert!(
        !names
            .iter()
            .any(|name| name.contains("reset") || name.contains("pin"))
    );
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
        let said = tool.to_string().to_lowercase();
        assert!(
            !said.contains("\"pin\"") && !said.contains("\"password\""),
            "{tool}"
        );
    }

    // The workspace, as the window shows it.
    let (failed, seen) = agent.call("get_workspace", json!({ "workspace": folder }));
    assert!(!failed, "{seen}");
    assert_eq!(seen["root"]["subject"], "CN=Test Root CA");
    assert_eq!(seen["certificates"].as_array().unwrap().len(), 2);
    assert_eq!(seen["certificates"][0]["status"], "valid");

    // Sorted into a group, and found by it.
    let (failed, moved) = agent.call(
        "set_group",
        json!({ "workspace": folder, "serials": [serials[0]], "group": "Acme" }),
    );
    assert!(!failed, "{moved}");
    assert_eq!(moved["certificates"][0]["group"], "Acme");
    let moved_to = path.join("certificates/Acme/nas.acme.example");
    assert!(moved_to.is_dir());

    // Its files, written for a form with a field each for the certificate
    // and the intermediate CA. Nothing is issued, and nothing has to be
    // asked of the person.
    let (failed, repacked) = agent.call(
        "repackage_certificate",
        json!({ "workspace": folder, "serial": serials[0], "files": "separate" }),
    );
    assert!(!failed, "{repacked}");
    assert_eq!(repacked["certificate"]["form"], "separate");
    assert_eq!(repacked["certificate"]["hasKey"], false);
    assert_eq!(repacked["files"][0]["name"], "certificate.crt");
    assert_eq!(repacked["files"][1]["name"], "intermediate-ca.crt");
    assert!(moved_to.join("intermediate-ca.crt").is_file());
    let (failed, repacked) = agent.call(
        "repackage_certificate",
        json!({ "workspace": folder, "serial": serials[0], "files": "fullchain" }),
    );
    assert!(!failed, "{repacked}");
    assert!(moved_to.join("fullchain.crt").is_file());
    assert!(!moved_to.join("certificate.crt").exists());
    // One file with a password is the person's to make.
    let (failed, said) = agent.call(
        "repackage_certificate",
        json!({ "workspace": folder, "serial": serials[0], "files": "p12" }),
    );
    assert!(
        failed && said.as_str().unwrap().contains("the person's to choose"),
        "{said}"
    );
    assert!(moved_to.join("fullchain.crt").is_file());
    let (_, seen) = agent.call(
        "get_workspace",
        json!({ "workspace": folder, "group": "acme" }),
    );
    assert_eq!(seen["certificates"].as_array().unwrap().len(), 1);
    assert_eq!(seen["groups"], json!(["Acme"]));
    assert_eq!(seen["certificatesInWorkspace"], 2);

    // Revoked, with what has to follow.
    let (failed, revoked) = agent.call(
        "revoke_certificate",
        json!({ "workspace": folder, "serial": serials[1] }),
    );
    assert!(!failed, "{revoked}");
    assert_eq!(revoked["certificate"]["status"], "revoked");
    assert!(
        revoked["next"]
            .as_str()
            .unwrap()
            .contains("sign_revocation_list")
    );
    let (_, seen) = agent.call(
        "get_workspace",
        json!({ "workspace": folder, "status": "revoked" }),
    );
    assert_eq!(seen["certificates"][0]["names"][0], "printer.home.example");
    assert_eq!(seen["issuing"]["revocation"]["unlisted"], 1);

    // What a device needs in order to trust the CA.
    let (failed, trust) = agent.call("trust_info", json!({ "workspace": folder }));
    assert!(!failed, "{trust}");
    assert!(
        trust["file"]
            .as_str()
            .unwrap()
            .ends_with("Test Root CA.crt")
    );
    assert_eq!(trust["sha256"].as_str().unwrap().split(' ').count(), 32);

    // Mistakes are said in words the agent can act on.
    let (failed, said) = agent.call("get_workspace", json!({ "workspace": "relative/path" }));
    assert!(
        failed && said.as_str().unwrap().contains("absolute"),
        "{said}"
    );
    let (failed, _) = agent.call(
        "revoke_certificate",
        json!({ "workspace": folder, "serial": "ffff" }),
    );
    assert!(failed);
    let (failed, said) = agent.call("reset_yubikey", json!({}));
    assert!(
        failed && said.as_str().unwrap().contains("no tool"),
        "{said}"
    );

    // A signature needs the person: without the app, the agent is told so
    // and nothing is signed.
    let (failed, said) = agent.call(
        "issue_certificate",
        json!({ "workspace": folder, "profile": "tls-server", "names": ["new.home.example"] }),
    );
    assert!(failed, "{said}");
    assert!(said.as_str().unwrap().contains("not running"), "{said}");
}

#[test]
fn what_needs_a_signature_is_handed_to_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    let serials = workspace(&path);
    let folder = path.to_str().unwrap().to_owned();
    let socket = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();

    // The window: shows whatever comes, and says it was done.
    let window = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..3 {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            let mut stream = stream;
            writeln!(stream, r#"{{"state":"shown"}}"#).unwrap();
            let end = match request["ask"]["kind"].as_str().unwrap() {
                "issue" => {
                    json!({ "state": "done", "result": { "serial": "ab12", "names": request["ask"]["names"] } })
                }
                "delete" => json!({ "state": "declined" }),
                _ => json!({ "state": "failed", "message": "This workspace has no issuing CA." }),
            };
            writeln!(stream, "{end}").unwrap();
            seen.push(request);
        }
        seen
    });

    let mut agent = Agent::start(&socket);
    agent.ask(
        "initialize",
        json!({ "protocolVersion": "1999-01-01", "clientInfo": { "name": "Test Agent" } }),
    );
    let (failed, issued) = agent.call(
        "issue_certificate",
        json!({
            "workspace": folder,
            "profile": "ipsec-client",
            "names": ["alice@example.com"],
            "files": "p12",
            "days": 365,
            "key": "ecdsa",
            "p12_compatible": true,
            "group": "Family",
        }),
    );
    assert!(!failed, "{issued}");
    assert_eq!(issued["state"], "done");
    assert_eq!(issued["result"]["serial"], "ab12");

    let (failed, declined) = agent.call(
        "delete_certificate",
        json!({ "workspace": folder, "serial": serials[0] }),
    );
    assert!(!failed, "{declined}");
    assert_eq!(declined["state"], "declined");

    let (failed, said) = agent.call(
        "sign_revocation_list",
        json!({ "workspace": folder, "ca": "issuing" }),
    );
    assert!(
        failed && said.as_str().unwrap().contains("no issuing CA"),
        "{said}"
    );

    // What cannot be a request never reaches the window.
    let (failed, _) = agent.call(
        "issue_certificate",
        json!({ "workspace": folder, "profile": "nonsense", "names": ["x"] }),
    );
    assert!(failed);
    let (failed, _) = agent.call(
        "issue_certificate",
        json!({ "workspace": folder, "profile": "tls-server", "names": ["x"], "files": "everything" }),
    );
    assert!(failed);
    // A device that made its own key keeps it: nothing to put in a .p12.
    let (failed, said) = agent.call(
        "sign_request",
        json!({ "workspace": folder, "csr_file": "/tmp/device.csr", "profile": "tls-server", "files": "p12" }),
    );
    assert!(
        failed && said.as_str().unwrap().contains("fullchain or separate"),
        "{said}"
    );
    let (failed, _) = agent.call(
        "issue_certificate",
        json!({ "workspace": dir.path().join("elsewhere"), "profile": "tls-server", "names": ["x"] }),
    );
    assert!(failed);

    // The window was told who asks, about which workspace, and for what,
    // in its own words.
    let seen = window.join().unwrap();
    assert_eq!(seen[0]["from"], "Test Agent");
    assert_eq!(seen[0]["workspace"], folder.as_str());
    assert_eq!(
        seen[0]["ask"],
        json!({
            "kind": "issue",
            "profile": "ipsec-client",
            "names": ["alice@example.com"],
            "files": "p12",
            "days": 365,
            "key": "ecdsa-p384",
            "p12Compatible": true,
            "signWithRoot": false,
            "group": "Family",
        })
    );
    assert_eq!(
        seen[1]["ask"],
        json!({ "kind": "delete", "serial": serials[0] })
    );
    assert_eq!(
        seen[2]["ask"],
        json!({ "kind": "sign-list", "role": "issuing" })
    );
    // Nothing in the workspace changed by any of it.
    assert_eq!(Store::open(&path).unwrap().records().len(), 2);
}

#[test]
fn a_new_workspace_is_the_persons_to_start() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();

    // The window: shows what comes, says no the first time and yes the
    // second. It is a stand-in and starts nothing.
    let window = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for end in [
            json!({ "state": "declined" }),
            json!({ "state": "done", "result": { "workspace": "as asked" } }),
        ] {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let mut stream = stream;
            writeln!(stream, r#"{{"state":"shown"}}"#).unwrap();
            writeln!(stream, "{end}").unwrap();
            seen.push(serde_json::from_str::<Value>(&line).unwrap());
        }
        seen
    });

    let mut agent = Agent::start(&socket);
    agent.ask(
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "clientInfo": { "name": "Test Agent" } }),
    );
    // A folder that is no workspace: starting one there makes a folder on
    // the person's disk, in a place the agent chose. The server does not
    // do that. It does not so much as look at the YubiKeys: the window
    // does, to show the person what the workspace would start from.
    let new = dir.path().join("a new workspace");
    let folder = new.to_str().unwrap().to_owned();
    let (failed, said) = agent.call(
        "adopt_workspace",
        json!({ "workspace": folder, "root_device": 4_000_000_001_u32 }),
    );
    assert!(!failed, "{said}");
    assert_eq!(said["state"], "declined");
    assert!(!new.exists());

    let (failed, said) = agent.call("adopt_workspace", json!({ "workspace": folder }));
    assert!(!failed, "{said}");
    assert_eq!(said["state"], "done");
    // Whatever was started, the window started it.
    assert!(!new.exists());

    // The window was told who asks, where the workspace is to go, and
    // which YubiKeys were named.
    let seen = window.join().unwrap();
    assert_eq!(seen[0]["from"], "Test Agent");
    assert_eq!(seen[0]["workspace"], folder.as_str());
    assert_eq!(
        seen[0]["ask"],
        json!({ "kind": "adopt", "rootDevice": 4_000_000_001_u32, "issuingDevice": null })
    );
    assert_eq!(
        seen[1]["ask"],
        json!({ "kind": "adopt", "rootDevice": null, "issuingDevice": null })
    );

    // A folder that holds something is not put to the person at all: a
    // workspace started there would write its files over what is in it.
    let notes = dir.path().join("notes");
    std::fs::create_dir(&notes).unwrap();
    std::fs::write(notes.join("README.txt"), "mine").unwrap();
    let (failed, said) = agent.call("adopt_workspace", json!({ "workspace": notes }));
    assert!(
        failed && said.as_str().unwrap().contains("is not empty"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(notes.join("README.txt")).unwrap(),
        "mine"
    );
    assert!(!notes.join("ca.toml").exists());
}

#[test]
fn without_the_app_no_workspace_is_started() {
    // The person is not there to be asked: the agent is told so, and no
    // folder is made.
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Agent::start(&dir.path().join("no-app.sock"));
    let new = dir.path().join("a new workspace");
    let (failed, said) = agent.call("adopt_workspace", json!({ "workspace": new }));
    assert!(failed, "{said}");
    assert!(said.as_str().unwrap().contains("not running"), "{said}");
    assert!(!new.exists());
}

#[test]
fn a_person_who_takes_their_time_is_waited_for() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    workspace(&path);
    let folder = path.to_str().unwrap().to_owned();
    let socket = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();

    // The window: busy with something else at first, then showing the
    // request, and signing after longer than one call waits.
    let window = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        let mut stream = stream;
        writeln!(stream, r#"{{"state":"queued"}}"#).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(350));
        writeln!(stream, r#"{{"state":"shown"}}"#).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(350));
        writeln!(stream, r#"{{"state":"done","result":{{"number":3}}}}"#).unwrap();
    });

    let mut agent = Agent::start(&socket);
    agent.ask(
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "clientInfo": { "name": "Test Agent" } }),
    );
    let asked = std::time::Instant::now();
    let (failed, mut said) = agent.call(
        "sign_revocation_list",
        json!({ "workspace": folder, "ca": "issuing" }),
    );
    assert!(!failed, "{said}");
    // The person has something else open: the agent is told so at once,
    // to tell them, and does not wait out a whole call first.
    assert_eq!(said["state"], "queued");
    assert!(
        said["message"]
            .as_str()
            .unwrap()
            .contains("something else open"),
        "{said}"
    );
    assert!(asked.elapsed() < std::time::Duration::from_millis(300));
    let id = said["request_id"].as_str().unwrap().to_owned();
    let mut waits = 0;
    let mut shown = false;
    while said["state"] == "queued" || said["state"] == "waiting" {
        shown |= said["state"] == "waiting";
        waits += 1;
        assert!(waits < 50, "{said}");
        let (failed, next) = agent.call("wait_for_request", json!({ "request_id": id }));
        assert!(!failed, "{next}");
        said = next;
    }
    assert!(waits >= 2, "waited {waits} times");
    assert!(shown, "the agent was never told the dialog is up");
    assert_eq!(said["state"], "done");
    assert_eq!(said["result"]["number"], 3);
    window.join().unwrap();

    // Once it has ended there is nothing left to wait for.
    let (failed, _) = agent.call("wait_for_request", json!({ "request_id": id }));
    assert!(failed);
}

#[test]
fn a_request_that_is_taken_back_leaves_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    workspace(&path);
    let folder = path.to_str().unwrap().to_owned();
    let socket = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();

    // The window: busy with something else, then waiting to see whether
    // the request is still wanted. A line that ends is a request taken
    // back.
    let window = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut from_server = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        from_server.read_line(&mut line).unwrap();
        let mut stream = stream;
        writeln!(stream, r#"{{"state":"queued"}}"#).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut more = String::new();
        matches!(from_server.read_line(&mut more), Ok(0))
    });

    let mut agent = Agent::start(&socket);
    agent.ask(
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "clientInfo": { "name": "Test Agent" } }),
    );
    let (failed, said) = agent.call(
        "sign_revocation_list",
        json!({ "workspace": folder, "ca": "issuing" }),
    );
    assert!(!failed, "{said}");
    assert_eq!(said["state"], "queued");
    // What the agent is told is what happens.
    assert!(
        said["message"].as_str().unwrap().contains("cancel_request"),
        "{said}"
    );
    let id = said["request_id"].as_str().unwrap().to_owned();

    let (failed, said) = agent.call("cancel_request", json!({ "request_id": id }));
    assert!(!failed, "{said}");
    assert_eq!(said["state"], "cancelled");
    assert!(window.join().unwrap(), "the window still has the request");

    // Nothing is left to wait for, or to take back again.
    let (failed, _) = agent.call("wait_for_request", json!({ "request_id": id }));
    assert!(failed);
    let (failed, _) = agent.call("cancel_request", json!({ "request_id": id }));
    assert!(failed);
}

#[test]
fn a_request_finished_before_it_is_taken_back_is_told_as_finished() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    workspace(&path);
    let folder = path.to_str().unwrap().to_owned();
    let socket = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();

    // The window: busy at first, then the person signs, before the agent
    // gets round to taking the request back.
    let (signed, told_signed) = std::sync::mpsc::channel();
    let window = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        let mut stream = stream;
        writeln!(stream, r#"{{"state":"queued"}}"#).unwrap();
        writeln!(stream, r#"{{"state":"shown"}}"#).unwrap();
        writeln!(stream, r#"{{"state":"done","result":{{"number":4}}}}"#).unwrap();
        signed.send(()).unwrap();
        // Kept open until the server lets go of it.
        let mut rest = String::new();
        let _ = BufReader::new(stream).read_line(&mut rest);
    });

    let mut agent = Agent::start(&socket);
    agent.ask(
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "clientInfo": { "name": "Test Agent" } }),
    );
    let (failed, said) = agent.call(
        "sign_revocation_list",
        json!({ "workspace": folder, "ca": "issuing" }),
    );
    assert!(!failed, "{said}");
    assert_eq!(said["state"], "queued");
    let id = said["request_id"].as_str().unwrap().to_owned();
    told_signed.recv().unwrap();

    // Taking it back now would say that nothing came of it. What came of
    // it is what the agent hears.
    let (failed, said) = agent.call("cancel_request", json!({ "request_id": id }));
    assert!(!failed, "{said}");
    assert_eq!(said["state"], "done", "{said}");
    assert_eq!(said["result"]["number"], 4);
    drop(agent);
    window.join().unwrap();
}

#[test]
fn an_agent_that_names_no_workspace_looks_at_the_open_one() {
    let dir = tempfile::tempdir().unwrap();
    let (home_ca, work_ca) = (dir.path().join("Home CA"), dir.path().join("Work CA"));
    workspace(&home_ca);
    workspace(&work_ca);
    // The app is not running, and is not needed to look at a workspace.
    let socket = dir.path().join("no-app.sock");
    let mut agent = Agent::start(&socket);

    for open in [&home_ca, &work_ca] {
        open_in_the_app(&socket, open);
        let folder = open.to_str().unwrap();
        // Left out, null and blank all name none.
        for arguments in [
            json!({}),
            json!({ "workspace": null }),
            json!({ "workspace": " " }),
        ] {
            let (failed, seen) = agent.call("get_workspace", arguments);
            assert!(!failed, "{seen}");
            assert_eq!(seen["path"], folder);
        }
        let (failed, seen) = agent.call("trust_info", json!({}));
        assert!(!failed, "{seen}");
        assert_eq!(seen["workspace"], folder);
        assert!(Path::new(seen["file"].as_str().unwrap()).starts_with(open));
    }

    // One that is named is the one that is meant.
    let (failed, seen) = agent.call("get_workspace", json!({ "workspace": home_ca }));
    assert!(!failed, "{seen}");
    assert_eq!(seen["path"], home_ca.to_str().unwrap());
}

#[test]
fn a_request_stays_with_the_workspace_that_was_open_when_it_was_made() {
    let dir = tempfile::tempdir().unwrap();
    let (home_ca, work_ca) = (dir.path().join("Home CA"), dir.path().join("Work CA"));
    workspace(&home_ca);
    workspace(&work_ca);
    let (home_folder, work_folder) = (home_ca.to_str().unwrap(), work_ca.to_str().unwrap());
    let socket = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let mut agent = Agent::start(&socket);

    // Asked for while one workspace is open, and the person is busy.
    open_in_the_app(&socket, &home_ca);
    let window = std::thread::spawn(move || {
        let (mut stream, request) = taken_by_the_window(&listener);
        writeln!(stream, r#"{{"state":"queued"}}"#).unwrap();
        (listener, stream, request)
    });
    let (failed, said) = agent.call(
        "issue_certificate",
        json!({ "profile": "tls-server", "names": ["nas.home.example"] }),
    );
    assert!(!failed, "{said}");
    assert_eq!(said["state"], "queued");
    assert_eq!(said["workspace"], home_folder);
    let (listener, mut stream, request) = window.join().unwrap();
    assert_eq!(request["workspace"], home_folder);
    let id = said["request_id"].clone();

    // They open another workspace, and then see to the request.
    open_in_the_app(&socket, &work_ca);
    writeln!(stream, r#"{{"state":"shown"}}"#).unwrap();
    let (failed, said) = agent.call("wait_for_request", json!({ "request_id": id }));
    assert!(!failed, "{said}");
    assert_eq!(said["state"], "waiting");
    assert_eq!(said["workspace"], home_folder);
    writeln!(stream, r#"{{"state":"done","result":{{"serial":"ab12"}}}}"#).unwrap();
    let (failed, said) = agent.call("wait_for_request", json!({ "request_id": id }));
    assert!(!failed, "{said}");
    assert_eq!(said["state"], "done");
    assert_eq!(said["workspace"], home_folder);

    // What is asked for next is for the one that is open now. How it
    // ends makes no difference to what the agent is told of it.
    let window = std::thread::spawn(move || {
        let (mut stream, declined) = taken_by_the_window(&listener);
        writeln!(stream, r#"{{"state":"declined"}}"#).unwrap();
        let (mut queued, taken_back) = taken_by_the_window(&listener);
        writeln!(queued, r#"{{"state":"queued"}}"#).unwrap();
        (queued, [declined, taken_back])
    });
    let csr = json!({ "csr_file": "/tmp/device.csr", "profile": "tls-server" });
    let (failed, said) = agent.call("sign_request", csr.clone());
    assert!(!failed, "{said}");
    assert_eq!(said["state"], "declined");
    assert_eq!(said["workspace"], work_folder);
    let (failed, said) = agent.call("sign_request", csr);
    assert!(!failed, "{said}");
    let (failed, said) = agent.call(
        "cancel_request",
        json!({ "request_id": said["request_id"] }),
    );
    assert!(!failed, "{said}");
    assert_eq!(said["state"], "cancelled");
    assert_eq!(said["workspace"], work_folder);
    let (_queued, requests) = window.join().unwrap();
    for request in requests {
        assert_eq!(request["workspace"], work_folder);
    }
}

#[test]
fn work_on_what_is_in_a_workspace_needs_the_workspace_named() {
    // The person may open another one between two steps of an agent. What
    // it read in the first is then not done to the second.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    let serials = workspace(&path);
    let socket = dir.path().join("no-app.sock");
    open_in_the_app(&socket, &path);
    let mut agent = Agent::start(&socket);

    let takes_the_open_one = [
        "get_workspace",
        "trust_info",
        "issue_certificate",
        "sign_request",
    ];
    let listed = agent.ask("tools/list", json!({}));
    let mut names_one = Vec::new();
    for tool in listed["result"]["tools"].as_array().unwrap() {
        let name = tool["name"].as_str().unwrap();
        let schema = &tool["inputSchema"];
        if schema["properties"]["workspace"].is_null() || name == "list_devices" {
            continue;
        }
        let required = schema["required"]
            .as_array()
            .unwrap()
            .contains(&json!("workspace"));
        assert_eq!(required, !takes_the_open_one.contains(&name), "{name}");
        let said = schema["properties"]["workspace"]["description"]
            .as_str()
            .unwrap();
        assert_eq!(said.contains("open in the app"), !required, "{name}");
        if required {
            names_one.push(name.to_owned());
        }
    }
    assert_eq!(names_one.len(), 8, "{names_one:?}");

    let before = std::fs::read(path.join("index.toml")).unwrap();
    for name in names_one {
        // Everything the tools ask for but the workspace.
        let (failed, said) = agent.call(
            &name,
            json!({
                "serial": serials[0],
                "serials": [serials[0]],
                "files": "separate",
                "ca": "issuing",
                "group": "Acme",
            }),
        );
        assert!(
            failed && said.as_str().unwrap().contains("`workspace` is required"),
            "{name}: {said}"
        );
    }
    assert_eq!(std::fs::read(path.join("index.toml")).unwrap(), before);
}

#[test]
fn an_agent_is_told_what_to_do_where_no_workspace_is_open() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("agent.sock");
    // The window is there, and nothing of this is to reach it.
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut agent = Agent::start(&socket);
    let issue = json!({ "profile": "tls-server", "names": ["nas.home.example"] });
    let calls = [("get_workspace", json!({})), ("issue_certificate", issue)];

    let mut told = |expected: &[&str]| {
        for (tool, arguments) in &calls {
            let (failed, said) = agent.call(tool, arguments.clone());
            assert!(failed, "{tool}: {said}");
            for part in expected {
                assert!(said.as_str().unwrap().contains(part), "{tool}: {said}");
            }
        }
    };
    let advice = "Ask the person to open the workspace in the app";
    told(&["No workspace is open in the app", advice]);

    // It was open, and then its disk was unplugged, or it was moved.
    let gone = dir.path().join("Gone CA");
    open_in_the_app(&socket, &gone);
    told(&[gone.to_str().unwrap(), "is not a workspace folder", advice]);
    // It is there, and something is wrong with it.
    let broken = dir.path().join("Broken CA");
    workspace(&broken);
    std::fs::write(broken.join("index.toml"), "").unwrap();
    open_in_the_app(&socket, &broken);
    told(&[broken.to_str().unwrap(), "is empty", advice]);
    // What the app noted cannot be read.
    std::fs::write(app_folder(&socket).join("open-workspace.json"), "{").unwrap();
    told(&["does not say which workspace is open", advice]);

    assert!(listener.accept().is_err(), "something reached the window");
}

#[test]
fn a_workspace_that_is_no_path_is_not_taken_for_none() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    workspace(&path);
    let socket = dir.path().join("no-app.sock");
    open_in_the_app(&socket, &path);
    let mut agent = Agent::start(&socket);
    for (named, why) in [
        (json!(7), "has to be text"),
        (json!([path]), "has to be text"),
        (json!({ "path": path }), "has to be text"),
        (json!(false), "has to be text"),
        (json!("workspace"), "absolute path"),
    ] {
        let (failed, said) = agent.call("get_workspace", json!({ "workspace": named }));
        assert!(
            failed && said.as_str().unwrap().contains(why),
            "{named}: {said}"
        );
    }
}

#[test]
fn an_agent_is_told_what_phones_make_of_a_vpn_certificate_with_an_ecdsa_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workspace");
    workspace(&path);
    let socket = dir.path().join("agent.sock");
    let mut listener = UnixListener::bind(&socket).unwrap();
    open_in_the_app(&socket, &path);
    let mut agent = Agent::start(&socket);
    let warned = |said: &Value| {
        said["warning"]
            .as_str()
            .is_some_and(|w| w.contains("iPhone") && w.contains("Android"))
    };

    // The window says the request is up, and later how it ended.
    let shown = |listener: &UnixListener| {
        let (mut stream, request) = taken_by_the_window(listener);
        writeln!(stream, r#"{{"state":"shown"}}"#).unwrap();
        (stream, request)
    };
    let ended = |stream: &mut UnixStream, profile: &str, key: &str| {
        writeln!(
            stream,
            "{}",
            json!({ "state": "done", "result": { "serial": "ab12", "profile": profile, "key": key } })
        )
        .unwrap();
    };
    let asked = |profile: &str, key: Option<&str>| {
        let name = match profile {
            "ipsec-client" | "tls-client" => "alice@home.example",
            _ => "vpn.home.example",
        };
        let mut arguments = json!({ "profile": profile, "names": [name] });
        if let Some(key) = key {
            arguments["key"] = json!(key);
        }
        arguments
    };

    // No key named: the window gives it the usual one.
    let window = std::thread::spawn(move || {
        let (mut stream, request) = shown(&listener);
        ended(&mut stream, "ipsec-gateway", "rsa-3072");
        (listener, request)
    });
    let (failed, said) = agent.call("issue_certificate", asked("ipsec-gateway", None));
    assert!(!failed, "{said}");
    assert_eq!(said["state"], "done");
    assert!(!warned(&said), "{said}");
    let (back, request) = window.join().unwrap();
    listener = back;
    assert_eq!(request["ask"]["key"], Value::Null);

    // ECDSA asked for: said while the person decides, and not once they
    // have chosen RSA in the dialog after all. The name it had before
    // 1.0.6 is taken for P-384.
    for (profile, key) in [("ipsec-gateway", "ecdsa-p384"), ("ipsec-client", "ecdsa")] {
        let window = std::thread::spawn(move || {
            let (stream, request) = shown(&listener);
            (listener, stream, request)
        });
        let (failed, said) = agent.call("issue_certificate", asked(profile, Some(key)));
        assert!(!failed, "{said}");
        assert_eq!(said["state"], "waiting");
        assert!(warned(&said), "{profile}: {said}");
        let (back, mut stream, request) = window.join().unwrap();
        listener = back;
        assert_eq!(request["ask"]["key"], "ecdsa-p384");
        let id = said["request_id"].clone();
        let (failed, said) = agent.call("wait_for_request", json!({ "request_id": id }));
        assert!(!failed, "{said}");
        assert!(warned(&said), "{said}");
        ended(&mut stream, profile, "rsa-3072");
        let (failed, said) = agent.call("wait_for_request", json!({ "request_id": id }));
        assert!(!failed, "{said}");
        assert_eq!(said["state"], "done");
        assert!(!warned(&said), "{said}");
    }

    // Said of what was issued, whatever was asked for; and only of a VPN.
    let window = std::thread::spawn(move || {
        for (profile, key) in [
            ("ipsec-gateway", "ecdsa-p384"),
            ("ipsec-client", "ecdsa-p384"),
            ("tls-server", "ecdsa-p384"),
            ("ipsec-gateway", "rsa-2048"),
        ] {
            let (mut stream, _) = shown(&listener);
            ended(&mut stream, profile, key);
        }
    });
    for (profile, expected) in [
        ("ipsec-gateway", true),
        ("ipsec-client", true),
        ("tls-server", false),
        ("ipsec-gateway", false),
    ] {
        let (failed, said) = agent.call("issue_certificate", asked(profile, None));
        assert!(!failed, "{said}");
        assert_eq!(said["state"], "done");
        assert_eq!(warned(&said), expected, "{profile}: {said}");
    }
    window.join().unwrap();

    // The agent can know it before it asks.
    let listed = agent.ask("tools/list", json!({}));
    let issue = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "issue_certificate")
        .unwrap();
    let key = &issue["inputSchema"]["properties"]["key"];
    assert_eq!(key["enum"], json!(["rsa-3072", "rsa-2048", "ecdsa-p384"]));
    let about = key["description"].as_str().unwrap();
    assert!(
        about.contains("RSA 3072") && about.contains("iPhone") && about.contains("Android"),
        "{about}"
    );
}
