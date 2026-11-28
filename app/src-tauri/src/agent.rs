//! The app's side of `yca_core::agent`: where a program working on a
//! person's behalf leaves what only the person can do.
//!
//! A request that comes in is passed to the window, which shows its usual
//! dialog filled in with what was asked and says who asks. Nothing is
//! signed, deleted or created here: that happens through the window's own
//! commands once the person has agreed, exactly as if they had started it
//! themselves. This file only carries the question in and the answer out,
//! and tells the window when the program that asked has gone, so that
//! nothing is put before the person that nobody waits for any more.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use tauri::{AppHandle, Emitter, Manager};
use yca_core::agent::{self, Reply, Request};
use yca_core::is_hidden;

/// The event that carries a request to the window.
const ASKED: &str = "yca://agent-request";
/// The event that tells the window a request's program has gone.
const GONE: &str = "yca://agent-gone";

/// How long a request waits for the window to come up, as when the app
/// was started for its sake.
const STARTING: Duration = Duration::from_secs(20);

// Whatever runs as the user can reach the socket, and nothing it sends
// there may take the app down or fill its memory. A request is a line of
// a few hundred bytes, a program has a handful of them at most, and there
// are a few programs. The bounds below are far from all of that, and what
// goes beyond them is not a program that means well.

/// The longest line a program may send.
const LONGEST_LINE: usize = 64 * 1024;
/// How many requests of one program may wait behind the one that is with
/// the window.
const MOST_WAITING: usize = 32;
/// How many connections are listened to at the same time. `yca mcp` opens
/// one for each request and keeps it for as long as the request is with
/// the window or waits its turn, so this is how many requests can be open
/// at once, of all programs together.
const MOST_CONNECTIONS: usize = 128;
/// How much of the name a program gives for itself is shown, in
/// characters. It stands in a line of the dialog, above the buttons.
const LONGEST_NAME: usize = 80;
/// How long a program may take to accept an answer it is sent.
const SLOWEST_LISTENER: Duration = Duration::from_secs(10);

/// What a connection hears about: from the program, and from the window.
enum Event {
    /// A line the program wrote: a request.
    Line(String),
    /// What the window says to the request with this id.
    Reply(String, Reply),
    /// The program hung up.
    Gone,
    /// The program wrote a line that is longer than a request can be.
    TooLong,
    /// The program has more requests waiting than a program has.
    TooMany,
}

/// The requests that are with the window, waiting for the person.
#[derive(Default)]
pub(crate) struct Desk {
    /// Whether the window is there to be shown anything yet.
    ready: AtomicBool,
    waiting: Mutex<HashMap<String, mpsc::Sender<Event>>>,
}

/// What a connection needs of the window. Apart from the app there is a
/// stand-in for tests.
trait Window {
    /// A name for a request that no other has had. The window knows a
    /// request by it, and so does the desk that routes its answers: it is
    /// the app's, not one that a program chose and another program could
    /// choose too.
    fn new_id(&self) -> String;
    /// Passes a request to the window. What the window says to it comes
    /// back through `told`.
    fn show(&self, request: &Request, told: mpsc::Sender<Event>) -> Result<(), String>;
    /// Brings the window before the person: there is something to look at.
    fn come_forward(&self);
    /// The request has been answered for good.
    fn settled(&self, id: &str);
    /// The program that made the request has gone without an answer.
    fn gone(&self, id: &str);
}

impl Window for AppHandle {
    fn new_id(&self) -> String {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        NEXT.fetch_add(1, Ordering::Relaxed).to_string()
    }

    fn show(&self, request: &Request, told: mpsc::Sender<Event>) -> Result<(), String> {
        let desk = self.state::<Desk>();
        // An app that was started for this request needs a moment.
        let started = Instant::now();
        while !desk.ready.load(Ordering::Acquire) {
            if started.elapsed() > STARTING {
                return Err("the app's window did not come up".to_owned());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        desk.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(request.id.clone(), told);
        self.emit(ASKED, request).map_err(|error| {
            self.settled(&request.id);
            format!("the window could not be shown the request: {error}")
        })
    }

    fn come_forward(&self) {
        if let Some(window) = self.get_webview_window("main") {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        }
    }

    fn settled(&self, id: &str) {
        self.state::<Desk>()
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }

    fn gone(&self, id: &str) {
        self.settled(id);
        let _ = self.emit(GONE, id);
    }
}

/// Starts listening for requests. Without a place to listen the app works
/// as before; programs are then told that it is not there.
pub(crate) fn listen(app: &AppHandle) {
    let Some(path) = agent::socket_path() else {
        return;
    };
    let Some(folder) = path.parent() else {
        return;
    };
    // Only the user of this computer may ask the app for anything.
    if std::fs::create_dir_all(folder).is_err() {
        return;
    }
    let _ = std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700));
    // A socket left behind by an earlier run would be in the way.
    let _ = std::fs::remove_file(&path);
    let Ok(listener) = UnixListener::bind(&path) else {
        return;
    };
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    let app = app.clone();
    std::thread::spawn(move || accept(listener, app));
}

/// Listens to the programs that connect, each for as long as it stays,
/// and to no more connections at a time than [`MOST_CONNECTIONS`]. One
/// that comes on top of that is told why it is turned away, and may come
/// again once others have ended.
fn accept(listener: UnixListener, window: impl Window + Clone + Send + 'static) {
    let listened_to = Arc::new(AtomicUsize::new(0));
    for mut stream in listener.incoming().flatten() {
        if listened_to.fetch_add(1, Ordering::AcqRel) >= MOST_CONNECTIONS {
            listened_to.fetch_sub(1, Ordering::AcqRel);
            // One short line, which the line takes without waiting for the
            // program to read it; and not a moment longer if it does not.
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            let _ = say(
                &mut stream,
                &Reply::Failed {
                    message: format!(
                        "the app has {MOST_CONNECTIONS} requests open already; try again when \
                         some of them have ended"
                    ),
                },
            );
            continue;
        }
        let place = Place(listened_to.clone());
        let window = window.clone();
        std::thread::spawn(move || {
            // Given back however the conversation ends.
            let _place = place;
            serve(&window, stream);
        });
    }
}

/// A place among the connections that are listened to, given back when
/// it is dropped.
struct Place(Arc<AtomicUsize>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Reads the next line a program wrote, without its end. A line that is
/// longer than a request can be is not read to its end, wherever that
/// would be.
fn next_line(program: &mut impl BufRead) -> Line {
    let mut line = Vec::new();
    match program
        .by_ref()
        .take(LONGEST_LINE as u64 + 1)
        .read_until(b'\n', &mut line)
    {
        Ok(0) | Err(_) => Line::None,
        Ok(_) if line.last() != Some(&b'\n') && line.len() > LONGEST_LINE => Line::TooLong,
        Ok(_) => match String::from_utf8(line) {
            Ok(line) => Line::Read(line.trim_end_matches(['\n', '\r']).to_owned()),
            Err(_) => Line::None,
        },
    }
}

/// What came of reading a line.
enum Line {
    Read(String),
    /// More than [`LONGEST_LINE`] bytes without an end.
    TooLong,
    /// The program hung up, or wrote what is no text.
    None,
}

/// The name a program gave for itself, as a dialog shows it: without the
/// characters that cannot be seen or that turn the text around them, which
/// would make the dialog's own sentence read otherwise, on one line, and
/// cut to what the dialog has room for.
fn shown_name(name: &str) -> String {
    let plain: String = name
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .filter(|&c| !is_hidden(c))
        .collect();
    let plain = plain.split_whitespace().collect::<Vec<_>>().join(" ");
    if plain.is_empty() {
        return "A program".to_owned();
    }
    if plain.chars().count() <= LONGEST_NAME {
        return plain;
    }
    let mut cut: String = plain.chars().take(LONGEST_NAME).collect();
    cut.push('…');
    cut
}

/// Takes the requests of one program for as long as it stays connected.
/// One request is with the window at a time; what the program asks on top
/// of it waits here. When the program hangs up, the request it has with
/// the window is taken back.
fn serve(window: &impl Window, stream: UnixStream) {
    let (Ok(reading), Ok(line)) = (stream.try_clone(), stream.try_clone()) else {
        return;
    };
    // A program that does not take its answers is not waited on for good.
    let _ = stream.set_write_timeout(Some(SLOWEST_LISTENER));
    converse(window, stream, reading);
    // Whichever way it ended, the line is closed in both directions: what
    // still reads from it then finds its end and goes away as well.
    let _ = line.shutdown(std::net::Shutdown::Both);
}

fn converse(window: &impl Window, mut answers: UnixStream, reading: UnixStream) {
    let (tell, events) = mpsc::channel();
    let lines = tell.clone();
    // The requests the program has sent that have not gone to the window
    // yet. Counted where they are read, so that they cannot pile up while
    // the window, or the program itself, keeps this end busy.
    let ahead = Arc::new(AtomicUsize::new(0));
    let read_ahead = ahead.clone();
    std::thread::spawn(move || {
        let mut program = BufReader::new(reading);
        let last = loop {
            match next_line(&mut program) {
                Line::Read(line) if line.trim().is_empty() => {}
                // One may be on its way to the window at this moment.
                Line::Read(_) if read_ahead.fetch_add(1, Ordering::AcqRel) > MOST_WAITING => {
                    break Event::TooMany;
                }
                Line::Read(line) => {
                    if lines.send(Event::Line(line)).is_err() {
                        return;
                    }
                }
                Line::TooLong => break Event::TooLong,
                Line::None => break Event::Gone,
            }
        };
        let _ = lines.send(last);
    });

    let mut with_window: Option<String> = None;
    let mut later: VecDeque<String> = VecDeque::new();
    for event in events {
        match event {
            Event::Line(line) => later.push_back(line),
            // An answer to a request that is not with the window any more
            // is nobody's to hear.
            Event::Reply(id, _) if with_window.as_deref() != Some(id.as_str()) => {}
            Event::Reply(id, reply) => {
                // The person is wanted at the window once there is
                // something to look at, not for a request that is turned
                // down unseen or still waits its turn.
                if matches!(reply, Reply::Shown) {
                    window.come_forward();
                }
                if say(&mut answers, &reply).is_err() {
                    window.gone(&id);
                    return;
                }
                if reply.is_final() {
                    window.settled(&id);
                    with_window = None;
                }
            }
            Event::Gone => {
                if let Some(id) = with_window {
                    window.gone(&id);
                }
                return;
            }
            // A program that sends what no request can be, or more
            // requests than anybody has, is told so and not listened to
            // any longer. The request it has with the window is taken
            // back, as when it hangs up.
            Event::TooLong | Event::TooMany => {
                let message = match event {
                    Event::TooLong => {
                        format!("a request can be {LONGEST_LINE} bytes long at most")
                    }
                    _ => {
                        format!("more than {MOST_WAITING} requests are waiting; no more are taken")
                    }
                };
                let _ = say(&mut answers, &Reply::Failed { message });
                if let Some(id) = with_window {
                    window.gone(&id);
                }
                return;
            }
        }
        // The next request goes to the window as soon as it has none.
        while with_window.is_none() {
            let Some(line) = later.pop_front() else {
                break;
            };
            ahead.fetch_sub(1, Ordering::AcqRel);
            let said = match serde_json::from_str::<Request>(&line) {
                Ok(mut request) => {
                    request.from = shown_name(&request.from);
                    // Under the id a program chose, another program could
                    // have been sent its answers, or taken its request back
                    // by hanging up. Its answers carry no id: the program
                    // never sees this one.
                    request.id = window.new_id();
                    match window.show(&request, tell.clone()) {
                        Ok(()) => {
                            with_window = Some(request.id);
                            Ok(())
                        }
                        Err(message) => say(&mut answers, &Reply::Failed { message }),
                    }
                }
                Err(error) => say(
                    &mut answers,
                    &Reply::Failed {
                        message: format!("the request cannot be read: {error}"),
                    },
                ),
            };
            if said.is_err() {
                // The program hung up.
                if let Some(id) = with_window {
                    window.gone(&id);
                }
                return;
            }
        }
    }
}

fn say(answers: &mut UnixStream, reply: &Reply) -> std::io::Result<()> {
    let mut line = serde_json::to_string(reply).map_err(std::io::Error::other)?;
    line.push('\n');
    answers.write_all(line.as_bytes())
}

/// The window is up and listening for requests.
#[tauri::command]
pub fn agent_ready(desk: tauri::State<'_, Desk>) {
    desk.ready.store(true, Ordering::Release);
}

/// What the window says to a request: that it waits its turn, that it is
/// shown, or how it ended. An answer to a request nobody waits for any
/// more, as when the program has gone, is dropped.
#[tauri::command]
pub fn answer_agent(desk: tauri::State<'_, Desk>, id: String, reply: Reply) {
    let waiting = desk.waiting.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(told) = waiting.get(&id) {
        let _ = told.send(Event::Reply(id, reply));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use yca_core::agent::Ask;

    use super::*;

    /// A window that notes what it is shown and told, and answers when
    /// the test says so.
    #[derive(Default)]
    struct Stand {
        /// How many ids it has given out: the requests get 1, 2, 3 and on,
        /// as a test that numbers its own requests so would name them.
        given: AtomicUsize,
        shown: Mutex<Vec<(String, mpsc::Sender<Event>)>>,
        log: Mutex<Vec<String>>,
        /// Who each request that was shown is said to be from.
        names: Mutex<Vec<String>>,
    }

    impl Stand {
        fn note(&self, what: String) {
            self.log.lock().unwrap().push(what);
        }
        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
        /// Answers the request with this id, as the window would.
        fn answer(&self, id: &str, reply: Reply) {
            let shown = self.shown.lock().unwrap();
            let (_, told) = shown.iter().find(|(shown, _)| shown == id).unwrap();
            told.send(Event::Reply(id.to_owned(), reply)).unwrap();
        }
        /// Waits until the log has this many entries.
        fn wait_for(&self, entries: usize) {
            let started = Instant::now();
            while self.log().len() < entries {
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "{:?}",
                    self.log()
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    impl Window for Arc<Stand> {
        fn new_id(&self) -> String {
            (self.given.fetch_add(1, Ordering::SeqCst) + 1).to_string()
        }
        fn show(&self, request: &Request, told: mpsc::Sender<Event>) -> Result<(), String> {
            self.names.lock().unwrap().push(request.from.clone());
            self.note(format!("show {}", request.id));
            self.shown.lock().unwrap().push((request.id.clone(), told));
            Ok(())
        }
        fn come_forward(&self) {
            self.note("forward".to_owned());
        }
        fn settled(&self, id: &str) {
            self.note(format!("settled {id}"));
        }
        fn gone(&self, id: &str) {
            self.note(format!("gone {id}"));
        }
    }

    fn request(id: &str) -> String {
        request_from(id, "a test")
    }

    fn request_from(id: &str, from: &str) -> String {
        let request = Request {
            id: id.to_owned(),
            from: from.to_owned(),
            workspace: None,
            ask: Ask::Delete {
                serial: "ab12".to_owned(),
            },
        };
        format!("{}\n", serde_json::to_string(&request).unwrap())
    }

    /// Whether the app has closed the line: nothing more comes over it.
    fn closed(answers: &mut BufReader<UnixStream>) -> bool {
        let mut line = String::new();
        matches!(answers.read_line(&mut line), Ok(0))
    }

    /// A program connected to a window that is stood in for.
    fn connected() -> (Arc<Stand>, UnixStream, BufReader<UnixStream>) {
        let stand = Arc::new(Stand::default());
        let (program, answers) = connected_to(&stand);
        (stand, program, answers)
    }

    /// Another program connected to the same window.
    fn connected_to(stand: &Arc<Stand>) -> (UnixStream, BufReader<UnixStream>) {
        let (program, app) = UnixStream::pair().unwrap();
        let window = stand.clone();
        std::thread::spawn(move || serve(&window, app));
        let answers = BufReader::new(program.try_clone().unwrap());
        (program, answers)
    }

    fn heard(answers: &mut BufReader<UnixStream>) -> Reply {
        let mut line = String::new();
        answers.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    #[test]
    fn one_request_is_with_the_window_at_a_time() {
        let (stand, mut program, mut answers) = connected();
        // Two requests at once, and something that is no request.
        program.write_all(request("1").as_bytes()).unwrap();
        program.write_all(request("2").as_bytes()).unwrap();
        program.write_all(b"nonsense\n").unwrap();
        stand.wait_for(1);
        assert_eq!(stand.log(), ["show 1"]);

        // The first waits its turn, is shown, and is done; only being
        // shown brings the window forward.
        stand.answer("1", Reply::Queued);
        assert_eq!(heard(&mut answers), Reply::Queued);
        stand.answer("1", Reply::Shown);
        assert_eq!(heard(&mut answers), Reply::Shown);
        stand.answer("1", Reply::Declined);
        assert_eq!(heard(&mut answers), Reply::Declined);
        // Then the second goes to the window.
        stand.wait_for(4);
        assert_eq!(stand.log(), ["show 1", "forward", "settled 1", "show 2"]);

        // A late word about the first is nobody's to hear.
        stand.answer("1", Reply::Shown);
        stand.answer(
            "2",
            Reply::Failed {
                message: "no such certificate".to_owned(),
            },
        );
        assert!(
            matches!(heard(&mut answers), Reply::Failed { message } if message.contains("no such"))
        );
        // What was no request is said to be none.
        assert!(
            matches!(heard(&mut answers), Reply::Failed { message } if message.contains("cannot be read"))
        );
        stand.wait_for(5);
        assert_eq!(stand.log()[4], "settled 2");
    }

    #[test]
    fn a_request_is_known_by_the_apps_own_id_not_by_the_programs() {
        // Two programs give their requests the same id; the second may
        // have guessed the first's.
        let stand = Arc::new(Stand::default());
        let (mut first, mut first_hears) = connected_to(&stand);
        first.write_all(request("7").as_bytes()).unwrap();
        stand.wait_for(1);
        let (mut second, mut second_hears) = connected_to(&stand);
        second.write_all(request("7").as_bytes()).unwrap();
        stand.wait_for(2);
        assert_eq!(stand.log(), ["show 1", "show 2"]);

        // What the window says to each reaches that one alone.
        stand.answer("1", Reply::Declined);
        assert_eq!(heard(&mut first_hears), Reply::Declined);
        stand.answer("2", Reply::Queued);
        assert_eq!(heard(&mut second_hears), Reply::Queued);

        // And the second hanging up takes back its own request only.
        drop(second);
        drop(second_hears);
        stand.wait_for(4);
        assert_eq!(stand.log(), ["show 1", "show 2", "settled 1", "gone 2"]);
    }

    #[test]
    fn a_program_that_hangs_up_takes_its_request_back() {
        let (stand, mut program, mut answers) = connected();
        program.write_all(request("1").as_bytes()).unwrap();
        program.write_all(request("2").as_bytes()).unwrap();
        stand.wait_for(1);
        stand.answer("1", Reply::Shown);
        assert_eq!(heard(&mut answers), Reply::Shown);

        // The program goes away while the person is still looking.
        drop(answers);
        program.shutdown(std::net::Shutdown::Both).unwrap();
        drop(program);
        stand.wait_for(3);
        // The window is told, and the request that waited behind it is
        // never shown.
        assert_eq!(stand.log(), ["show 1", "forward", "gone 1"]);
    }

    #[test]
    fn a_line_that_is_no_request_for_its_length_ends_the_conversation() {
        let (stand, mut program, mut answers) = connected();
        program.write_all(request("1").as_bytes()).unwrap();
        stand.wait_for(1);

        // A line without an end is not read to wherever its end would be.
        // What is written beyond what is read may find the line closed.
        let _ = program.write_all(&vec![b'x'; LONGEST_LINE + 10]);
        assert!(
            matches!(heard(&mut answers), Reply::Failed { message } if message.contains("bytes long at most"))
        );
        assert!(closed(&mut answers));
        // The request that was with the window is taken back.
        stand.wait_for(2);
        assert_eq!(stand.log(), ["show 1", "gone 1"]);
    }

    #[test]
    fn a_line_as_long_as_a_request_can_be_is_still_read() {
        let (stand, mut program, mut answers) = connected();
        // Not a request, but a line: it is answered as one that cannot be
        // read, and the program is listened to further.
        let mut line = vec![b'x'; LONGEST_LINE];
        line.push(b'\n');
        let writer = {
            let mut program = program.try_clone().unwrap();
            std::thread::spawn(move || program.write_all(&line).unwrap())
        };
        assert!(
            matches!(heard(&mut answers), Reply::Failed { message } if message.contains("cannot be read"))
        );
        writer.join().unwrap();
        program.write_all(request("1").as_bytes()).unwrap();
        stand.wait_for(1);
        assert_eq!(stand.log(), ["show 1"]);
    }

    #[test]
    fn more_requests_than_a_program_has_are_not_kept() {
        let (stand, mut program, mut answers) = connected();
        program.write_all(request("first").as_bytes()).unwrap();
        stand.wait_for(1);
        // One is with the window. Behind it wait as many as may, and two
        // more than that, for the one that may be on its way.
        let mut flood = String::new();
        for number in 0..MOST_WAITING + 2 {
            flood.push_str(&request(&format!("more-{number}")));
        }
        let _ = program.write_all(flood.as_bytes());

        assert!(
            matches!(heard(&mut answers), Reply::Failed { message } if message.contains("requests are waiting"))
        );
        assert!(closed(&mut answers));
        stand.wait_for(2);
        // None of them was shown, and the first is taken back.
        assert_eq!(stand.log(), ["show 1", "gone 1"]);
    }

    #[test]
    fn the_name_a_program_gives_for_itself_hides_nothing_and_turns_nothing() {
        // Marks that turn the text the other way, zero-width characters and
        // line breaks are left out: the name stands in a sentence of the
        // dialog, which it would otherwise read differently.
        assert_eq!(shown_name("Claude\u{202e}edoC"), "ClaudeedoC");
        assert_eq!(
            shown_name("Clau\u{200b}de\u{2066} Code\u{2069}"),
            "Claude Code"
        );
        assert_eq!(shown_name("Claude\nCode\t\u{1b}[2K"), "Claude Code [2K");
        // A name that is nothing else is no name.
        assert_eq!(shown_name("\u{200b}\u{202e} \n"), "A program");
        assert_eq!(shown_name(""), "A program");
    }

    #[test]
    fn the_name_a_program_gives_for_itself_is_cut_to_what_a_dialog_has_room_for() {
        assert_eq!(shown_name("Claude Code"), "Claude Code");
        let exactly = "é".repeat(LONGEST_NAME);
        assert_eq!(shown_name(&exactly), exactly);
        let long = shown_name(&"é".repeat(LONGEST_NAME + 1));
        assert_eq!(long.chars().count(), LONGEST_NAME + 1);
        assert!(long.ends_with('…'));

        // The window is shown the name as it is cut.
        let (stand, mut program, _answers) = connected();
        let endless = "A program with a very long name. ".repeat(1000);
        program
            .write_all(request_from("1", &endless).as_bytes())
            .unwrap();
        stand.wait_for(1);
        let names = stand.names.lock().unwrap().clone();
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].chars().count(), LONGEST_NAME + 1);
        assert!(names[0].starts_with("A program with a very long name. A program"));
    }

    #[test]
    fn no_more_requests_are_open_at_a_time_than_there_is_room_for() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let stand = Arc::new(Stand::default());
        let window = stand.clone();
        std::thread::spawn(move || accept(listener, window));

        // As many as there is room for, each with a request of its own.
        let mut programs = Vec::new();
        for number in 0..MOST_CONNECTIONS {
            let mut program = UnixStream::connect(&path).unwrap();
            program
                .write_all(request(&format!("p{number}")).as_bytes())
                .unwrap();
            programs.push(program);
        }
        stand.wait_for(MOST_CONNECTIONS);
        let shown = || {
            stand
                .log()
                .iter()
                .filter(|entry| entry.starts_with("show "))
                .count()
        };

        // One more is told why it is turned away, and its request is shown
        // to nobody.
        let mut late = UnixStream::connect(&path).unwrap();
        let _ = late.write_all(request("late").as_bytes());
        let mut answers = BufReader::new(late);
        assert!(
            matches!(heard(&mut answers), Reply::Failed { message } if message.contains("requests open already"))
        );
        assert!(closed(&mut answers));
        assert_eq!(shown(), MOST_CONNECTIONS);

        // Once one of the others has gone, there is room again.
        drop(programs.pop());
        stand.wait_for(MOST_CONNECTIONS + 1);
        let started = Instant::now();
        let mut again = 0;
        while shown() == MOST_CONNECTIONS {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "{:?}",
                stand.log()
            );
            // The place is given back a moment after the window was told.
            let mut program = UnixStream::connect(&path).unwrap();
            let _ = program.write_all(request(&format!("again{again}")).as_bytes());
            again += 1;
            std::thread::sleep(Duration::from_millis(50));
            programs.push(program);
        }
    }
}
