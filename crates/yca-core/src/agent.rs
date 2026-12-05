//! How a program working on a person's behalf asks for what only the
//! person can give.
//!
//! An AI agent, or any other program, can read a workspace and sort it by
//! itself, through the command line or the MCP server. A signature is
//! different: it takes the PIN of a YubiKey and a touch, and the PIN is
//! never given to a program. So whatever needs one is not done by the
//! program at all. It is handed to the app, which shows its own dialog
//! with what is asked and who asks; the person checks it, types the PIN
//! and touches the key, and the program is told how it went. The same goes
//! for what destroys something, and for a workspace started in a folder
//! the program names.
//!
//! The app listens on a socket in its own folder, which only its user can
//! reach. One line of JSON asks; lines of JSON answer: that the request
//! waits its turn or is shown, and in the end how it went. A program can
//! ask the app to show a dialog and nothing more: what is signed is
//! decided by whoever sits at the window.
//!
//! In the same folder the app notes which workspace is open. A program
//! that wants to look at a workspace, or asks for a new certificate,
//! can then do so without knowing where the workspace is.
//!
//! The person is never interrupted. A request that arrives while they are
//! in the middle of something waits until they are done, and one whose
//! program has gone away in the meantime is dropped: the connection is the
//! request, and closing it takes the request back.

use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::bounded::{Unread, read_ordinary_file};
use crate::device::CaRole;
use crate::{Error, ExportForm, LeafProfile};

/// The name the app goes by on its system: the identifier of its bundle,
/// and the name of its folder among its user's application data. It stays
/// what it is once a release is out: an app under another name would not
/// find what this one left, nor be found by the `yca` command of before.
pub const APP_IDENTIFIER: &str = "io.github.yca-app.yca";

/// The app's folder among its user's application data, which only that
/// user can reach. The app and the `yca` command find each other there.
/// `None` where it cannot be told.
pub fn app_folder() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    let data = if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else {
        match std::env::var_os("XDG_DATA_HOME") {
            Some(data) => PathBuf::from(data),
            None => home.join(".local/share"),
        }
    };
    Some(data.join(APP_IDENTIFIER))
}

/// Where the app listens for programs that ask on a person's behalf.
/// `None` where that folder cannot be told.
pub fn socket_path() -> Option<PathBuf> {
    Some(app_folder()?.join("agent.sock"))
}

/// The file in the app's folder that says which workspace is open.
const NOTE_FILE: &str = "open-workspace.json";

/// Far more than the longest path there can be.
const LARGEST_NOTE: u64 = 64 * 1024;

#[derive(Serialize, Deserialize)]
struct Note {
    path: PathBuf,
}

/// Notes in the app's folder which workspace is open in the window, for
/// programs that ask for something and name none. It stays noted when
/// the app is closed, as the one that was open last. `None` says that
/// none is open.
///
/// Where it cannot be noted, nothing stays noted: the workspace before
/// would be taken for the one that is open.
pub fn note_workspace(app_folder: &Path, workspace: Option<&Path>) -> Result<(), Error> {
    let note = app_folder.join(NOTE_FILE);
    let forget = || match std::fs::remove_file(&note) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(cannot("remove", &note, e)),
        _ => Ok(()),
    };
    let Some(workspace) = workspace else {
        return forget();
    };
    if noted_workspace(app_folder).is_ok_and(|noted| noted.as_deref() == Some(workspace)) {
        return Ok(());
    }
    write_note(app_folder, &note, workspace).inspect_err(|_| {
        let _ = forget();
    })
}

/// Writes the note in one step, so that nobody reads half of one, and for
/// nobody else to read.
fn write_note(app_folder: &Path, note: &Path, workspace: &Path) -> Result<(), Error> {
    let text = serde_json::to_vec(&Note {
        path: workspace.to_owned(),
    })
    .map_err(|e| Error::Store(format!("could not encode the open workspace: {e}")))?;
    std::fs::create_dir_all(app_folder)
        .and_then(|()| std::fs::set_permissions(app_folder, std::fs::Permissions::from_mode(0o700)))
        .map_err(|e| cannot("prepare", app_folder, e))?;
    let temporary = app_folder.join(format!("{NOTE_FILE}.tmp"));
    // Made anew, never opened, so that a link under that name is not
    // followed.
    let _ = std::fs::remove_file(&temporary);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .and_then(|mut file| {
            file.write_all(&text)?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&temporary, note));
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written.map_err(|e| cannot("write", note, e))
}

/// The workspace that is open in the app, or was open last, as noted in
/// the app's folder. `None` if none is. That a folder is noted says
/// nothing of whether it is still there, or still a workspace.
pub fn noted_workspace(app_folder: &Path) -> Result<Option<PathBuf>, Error> {
    let note = app_folder.join(NOTE_FILE);
    let text = match read_ordinary_file(&note, LARGEST_NOTE) {
        Ok(text) => text,
        Err(Unread::Io(e)) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(Unread::Io(e)) => return Err(cannot("read", &note, e)),
        Err(Unread::NotAFile | Unread::TooLarge) => return Err(no_note(&note)),
    };
    match serde_json::from_slice::<Note>(&text) {
        Ok(Note { path }) if path.is_absolute() => Ok(Some(path)),
        _ => Err(no_note(&note)),
    }
}

fn cannot(what: &str, path: &Path, why: std::io::Error) -> Error {
    Error::Store(format!("could not {what} {}: {why}", path.display()))
}

fn no_note(note: &Path) -> Error {
    Error::Store(format!(
        "{} does not say which workspace is open; opening one in the app writes it again",
        note.display()
    ))
}

/// What a program asks the app to put before the person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    /// The program's own name for the request. The app gives each request
    /// an id of its own as it reads it, and its answers carry none.
    pub id: String,
    /// Who asks, in the words the program gave for itself. Shown to the
    /// person; it is a claim, not a proof.
    pub from: String,
    /// The workspace it is about. The app opens it if another one is open.
    pub workspace: Option<String>,
    pub ask: Ask,
}

/// The things only a person at the window can do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum Ask {
    /// A new certificate with a new key.
    Issue {
        profile: LeafProfile,
        names: Vec<String>,
        /// What the device's upload form asks for, which decides the
        /// files that are written.
        #[serde(default)]
        files: ExportForm,
        #[serde(default)]
        days: Option<u32>,
        /// None is the usual key for the profile, which the window fills in.
        #[serde(default)]
        key: Option<KeyKind>,
        #[serde(default)]
        p12_compatible: bool,
        #[serde(default)]
        sign_with_root: bool,
        #[serde(default)]
        group: Option<String>,
    },
    /// A certificate for a request (CSR) a device made.
    SignRequest {
        csr_path: String,
        profile: LeafProfile,
        /// The names to certify; none means those the device asked for.
        #[serde(default)]
        names: Vec<String>,
        /// What the device's upload form asks for. There is no private
        /// key to hand over, so not everything in one `.p12` file.
        #[serde(default)]
        files: ExportForm,
        #[serde(default)]
        days: Option<u32>,
        #[serde(default)]
        sign_with_root: bool,
        #[serde(default)]
        group: Option<String>,
    },
    /// A certificate issued again for the key of an existing one.
    Reissue {
        serial: String,
        /// New names; none keeps the names as they are.
        #[serde(default)]
        names: Vec<String>,
        #[serde(default)]
        days: Option<u32>,
        #[serde(default)]
        revoke_old: bool,
    },
    /// The revocation list of one CA.
    SignList { role: CaRole },
    /// A certificate deleted from the register, its private key with it.
    Delete { serial: String },
    /// The wizard that creates a certificate authority on YubiKeys: a new
    /// one, or an issuing CA for the workspace that is open.
    Setup {
        #[serde(default)]
        issuing: bool,
    },
    /// A workspace started from the CAs on the connected YubiKeys, in the
    /// folder the request names, which holds no workspace yet. Nothing is
    /// signed and no PIN is asked for. It is the person's all the same:
    /// a folder is made on their disk and written to, and where that is
    /// was chosen by a program.
    Adopt {
        /// The YubiKey with the root CA, where more than one holds a root.
        #[serde(default)]
        root_device: Option<u32>,
        /// The YubiKey with the issuing CA to take along, where it is not
        /// to be the one of this root that is found connected.
        #[serde(default)]
        issuing_device: Option<u32>,
    },
}

/// The kind of key a new certificate gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyKind {
    /// RSA 2048.
    Rsa,
    /// ECDSA P-256.
    Ecdsa,
}

impl KeyKind {
    /// The key a new certificate gets unless another one is asked for:
    /// ECDSA P-256, which is stronger and smaller than RSA 2048, except
    /// for an IPsec gateway, which gets RSA 2048 because iPhones and iPads
    /// may not accept anything else from it.
    pub fn usual_for(profile: LeafProfile) -> KeyKind {
        match profile {
            LeafProfile::IpsecGateway => KeyKind::Rsa,
            LeafProfile::TlsServer | LeafProfile::TlsClient | LeafProfile::IpsecClient => {
                KeyKind::Ecdsa
            }
        }
    }

    /// Whether iPhones and iPads with a VPN set up by hand in Settings
    /// refuse a certificate with this key. They do not connect to an
    /// IPsec gateway (IKEv2) that shows them one with an ECDSA key, and
    /// give no reason; macOS and Windows connect.
    pub fn refused_by_iphones(self, profile: LeafProfile) -> bool {
        self == KeyKind::Ecdsa && profile == LeafProfile::IpsecGateway
    }
}

/// What the app says to a request: first where it stands, later how it
/// ended.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Reply {
    /// The person is in the middle of something else; the request is
    /// shown once they are done with it.
    Queued,
    /// The dialog is up; the person has not decided yet.
    Shown,
    /// Done, with what came of it.
    Done { result: serde_json::Value },
    /// The person closed the dialog without doing it.
    Declined,
    /// It could not be done, or not be shown.
    Failed { message: String },
}

impl Reply {
    /// Whether anything more follows this answer.
    pub fn is_final(&self) -> bool {
        !matches!(self, Reply::Queued | Reply::Shown)
    }
}

#[cfg(unix)]
pub use desk::Desk;

#[cfg(unix)]
mod desk {
    use std::io::{BufRead, BufReader, ErrorKind, Write};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    use super::{Reply, Request};
    use crate::Error;

    /// A request that is with the app, and the line its answers come on.
    #[derive(Debug)]
    pub struct Desk {
        answers: BufReader<UnixStream>,
        // What has arrived of an answer that is not whole yet.
        partial: String,
    }

    impl Desk {
        /// Hands a request to the app that listens at `socket`. Fails if no
        /// app does.
        pub fn ask(socket: &Path, request: &Request) -> Result<Self, Error> {
            let mut stream = UnixStream::connect(socket).map_err(|e| {
                Error::Store(format!(
                    "the app is not listening at {}: {e}",
                    socket.display()
                ))
            })?;
            let mut line = serde_json::to_string(request)
                .map_err(|e| Error::Store(format!("could not encode the request: {e}")))?;
            line.push('\n');
            stream
                .write_all(line.as_bytes())
                .map_err(|e| Error::Store(format!("could not reach the app: {e}")))?;
            Ok(Self {
                answers: BufReader::new(stream),
                partial: String::new(),
            })
        }

        /// Waits for the app's next answer, for as long as `patience`
        /// lasts. `None` if none came in that time; the request stays
        /// with the app and can be waited for again.
        pub fn wait(&mut self, patience: Duration) -> Result<Option<Reply>, Error> {
            let gone = |e| Error::Store(format!("the app stopped answering: {e}"));
            // An app that has said its last word and hung up leaves a
            // socket that takes no setting any more, on macOS at least.
            // What it said is still there to be read, and reading it does
            // not wait, so that is no reason to stop.
            let _ = self.answers.get_ref().set_read_timeout(Some(patience));
            match self.answers.read_line(&mut self.partial) {
                Ok(0) => Err(Error::Store(
                    "the app closed the request without an answer".to_owned(),
                )),
                Ok(_) if self.partial.ends_with('\n') => {
                    let line = std::mem::take(&mut self.partial);
                    serde_json::from_str(line.trim()).map(Some).map_err(|e| {
                        Error::Store(format!("the app gave an answer yca cannot read: {e}"))
                    })
                }
                // Out of patience in the middle of a line: the rest comes
                // with the next wait.
                Ok(_) => Ok(None),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    Ok(None)
                }
                Err(e) => Err(gone(e)),
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    use super::*;

    /// What the folder of the app holds by now, sorted.
    fn files_in(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn the_open_workspace_is_noted_until_another_one_is_or_none() {
        let dir = tempfile::tempdir().unwrap();
        // Not there before the app was ever started.
        let app = dir.path().join("app");
        assert_eq!(noted_workspace(&app).unwrap(), None);

        for workspace in ["/Users/demo/Home CA", "/Volumes/Údaje/\"CA\"\n2"] {
            note_workspace(&app, Some(Path::new(workspace))).unwrap();
            assert_eq!(
                noted_workspace(&app).unwrap().as_deref(),
                Some(Path::new(workspace))
            );
            assert_eq!(files_in(&app), [NOTE_FILE]);
        }

        note_workspace(&app, None).unwrap();
        assert_eq!(noted_workspace(&app).unwrap(), None);
        // And none once more is nothing to complain about.
        note_workspace(&app, None).unwrap();
    }

    #[test]
    fn only_its_user_can_reach_the_note() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("app");
        note_workspace(&app, Some(Path::new("/Users/demo/Home CA"))).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&app), 0o700);
        assert_eq!(mode(&app.join(NOTE_FILE)), 0o600);
    }

    #[test]
    fn the_same_workspace_again_is_not_written_again() {
        // The window notes it each time it looks at the workspace.
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let note = dir.path().join(NOTE_FILE);
        let workspace = Path::new("/Users/demo/Home CA");
        note_workspace(dir.path(), Some(workspace)).unwrap();
        let written = std::fs::metadata(&note).unwrap().ino();
        note_workspace(dir.path(), Some(workspace)).unwrap();
        assert_eq!(std::fs::metadata(&note).unwrap().ino(), written);
    }

    #[test]
    fn a_note_that_says_no_workspace_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let note = dir.path().join(NOTE_FILE);
        for said in [
            "",
            "/Users/demo/Home CA",
            "{}",
            r#"{"path":7}"#,
            r#"{"path":""}"#,
            r#"{"path":"Home CA"}"#,
        ] {
            std::fs::write(&note, said).unwrap();
            assert!(noted_workspace(dir.path()).is_err(), "{said:?}");
        }
        // Something that cannot be read like a file is not waited on.
        std::fs::remove_file(&note).unwrap();
        std::os::unix::fs::symlink("/dev/zero", &note).unwrap();
        assert!(noted_workspace(dir.path()).is_err());

        // The next workspace that is opened is noted all the same.
        let workspace = Path::new("/Users/demo/Home CA");
        note_workspace(dir.path(), Some(workspace)).unwrap();
        assert_eq!(
            noted_workspace(dir.path()).unwrap().as_deref(),
            Some(workspace)
        );
    }

    #[test]
    fn a_workspace_that_cannot_be_noted_leaves_none_noted() {
        // The one before would be taken for the one that is open. A
        // folder stands where the note is written first.
        let dir = tempfile::tempdir().unwrap();
        note_workspace(dir.path(), Some(Path::new("/Users/demo/Home CA"))).unwrap();
        std::fs::create_dir_all(dir.path().join(format!("{NOTE_FILE}.tmp/in the way"))).unwrap();

        assert!(note_workspace(dir.path(), Some(Path::new("/Users/demo/Work CA"))).is_err());
        assert_eq!(noted_workspace(dir.path()).unwrap(), None);
    }

    #[test]
    fn a_vpn_gateway_gets_an_rsa_key_unless_another_is_asked_for() {
        assert_eq!(KeyKind::usual_for(LeafProfile::IpsecGateway), KeyKind::Rsa);
        for profile in [
            LeafProfile::TlsServer,
            LeafProfile::TlsClient,
            LeafProfile::IpsecClient,
        ] {
            assert_eq!(KeyKind::usual_for(profile), KeyKind::Ecdsa);
            assert!(!KeyKind::Ecdsa.refused_by_iphones(profile));
        }
        assert!(KeyKind::Ecdsa.refused_by_iphones(LeafProfile::IpsecGateway));
        assert!(!KeyKind::Rsa.refused_by_iphones(LeafProfile::IpsecGateway));
    }

    #[test]
    fn a_request_reads_the_way_the_window_spells_it() {
        let request: Request = serde_json::from_str(
            r#"{"id":"7","from":"Claude Code","workspace":"/w",
                "ask":{"kind":"issue","profile":"tls-server","names":["nas.home.example"],
                       "files":"p12","p12Compatible":true,"group":"Office"}}"#,
        )
        .unwrap();
        assert_eq!(
            request.ask,
            Ask::Issue {
                profile: LeafProfile::TlsServer,
                names: vec!["nas.home.example".to_owned()],
                files: ExportForm::Pkcs12,
                days: None,
                key: None,
                p12_compatible: true,
                sign_with_root: false,
                group: Some("Office".to_owned()),
            }
        );
        let back = serde_json::to_value(&request).unwrap();
        assert_eq!(back["ask"]["kind"], "issue");
        assert_eq!(back["ask"]["signWithRoot"], false);
        assert_eq!(back["ask"]["files"], "p12");
        // A key that was not named is the usual one for what the
        // certificate is for, and the window decides which that is.
        assert_eq!(back["ask"]["key"], serde_json::Value::Null);
        assert_eq!(
            serde_json::from_value::<Ask>(serde_json::json!({
                "kind": "issue", "profile": "ipsec-gateway", "names": ["vpn.example"],
                "key": "ecdsa",
            }))
            .unwrap(),
            Ask::Issue {
                profile: LeafProfile::IpsecGateway,
                names: vec!["vpn.example".to_owned()],
                files: ExportForm::default(),
                days: None,
                key: Some(KeyKind::Ecdsa),
                p12_compatible: false,
                sign_with_root: false,
                group: None,
            }
        );
        assert_eq!(
            serde_json::to_value(Ask::SignList { role: CaRole::Root }).unwrap(),
            serde_json::json!({ "kind": "sign-list", "role": "root" })
        );
        assert_eq!(
            serde_json::from_str::<Reply>(r#"{"state":"failed","message":"no"}"#).unwrap(),
            Reply::Failed {
                message: "no".to_owned()
            }
        );
        assert_eq!(
            serde_json::from_str::<Reply>(r#"{"state":"queued"}"#).unwrap(),
            Reply::Queued
        );
        assert!(!Reply::Queued.is_final());
        assert!(!Reply::Shown.is_final());
        assert!(Reply::Declined.is_final());
    }

    #[test]
    fn a_request_is_answered_twice_first_shown_then_how_it_ended() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        // The app: shows the request at once, and takes its time over it.
        let app = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut lines = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            lines.read_line(&mut line).unwrap();
            let request: Request = serde_json::from_str(&line).unwrap();
            let mut stream = stream;
            writeln!(stream, r#"{{"state":"shown"}}"#).unwrap();
            std::thread::sleep(Duration::from_millis(250));
            // The answer need not come in one piece.
            write!(stream, r#"{{"state":"done","#).unwrap();
            stream.flush().unwrap();
            std::thread::sleep(Duration::from_millis(100));
            writeln!(stream, r#""result":{{"serial":"ab12"}}}}"#).unwrap();
            request
        });

        let request = Request {
            id: "1".to_owned(),
            from: "a test".to_owned(),
            workspace: None,
            ask: Ask::Delete {
                serial: "ab12".to_owned(),
            },
        };
        let mut desk = Desk::ask(&socket, &request).unwrap();
        assert_eq!(
            desk.wait(Duration::from_secs(5)).unwrap(),
            Some(Reply::Shown)
        );
        // The person has not decided yet.
        assert_eq!(desk.wait(Duration::from_millis(50)).unwrap(), None);
        let ended = loop {
            if let Some(reply) = desk.wait(Duration::from_millis(60)).unwrap() {
                break reply;
            }
        };
        assert_eq!(
            ended,
            Reply::Done {
                result: serde_json::json!({ "serial": "ab12" })
            }
        );
        assert_eq!(app.join().unwrap(), request);
        // The app is gone: no more answers, and nobody to ask.
        assert!(desk.wait(Duration::from_millis(50)).is_err());
        drop(dir);
        assert!(Desk::ask(&socket, &request).is_err());
    }
}
