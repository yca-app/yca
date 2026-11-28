//! Reading a file that something other than yca may have put in the way.
//!
//! The files yca reads are named by others: a workspace folder that other
//! programs can write to, and the request file an agent names. Read in
//! whole, a device such as `/dev/zero` has no end and fills the memory, and
//! a pipe keeps whoever opens it for reading waiting until something
//! writes to it, which may be never. Whoever read either would be stopped,
//! and the app with it.

use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// The largest file of a workspace that is read: the register and the list
/// of CAs, a certificate, a revocation list or a key. A register of tens of
/// thousands of certificates fits, and so does a revocation list that names
/// as many.
pub(crate) const LARGEST_WORKSPACE_FILE: u64 = 64 * 1024 * 1024;

/// Why a file was not read.
#[derive(Debug)]
pub(crate) enum Unread {
    /// It is no ordinary file: a device, a pipe or a folder.
    NotAFile,
    /// It has more than the limit.
    TooLarge,
    /// The system could not read it.
    Io(std::io::Error),
}

/// Reads an ordinary file of at most `limit` bytes.
///
/// The file is opened without waiting, and only what was opened is asked
/// what it is. A pipe then opens at once and is refused: one that a link
/// leads to, and one put in place of a file between a look at it and the
/// opening, which a look before the opening would have missed. A file
/// that grows while it is read is not read beyond the limit.
pub(crate) fn read_ordinary_file(path: &Path, limit: u64) -> Result<Vec<u8>, Unread> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(Unread::Io)?;
    let metadata = file.metadata().map_err(Unread::Io)?;
    if !metadata.is_file() {
        return Err(Unread::NotAFile);
    }
    if metadata.len() > limit {
        return Err(Unread::TooLarge);
    }
    // Room for all of it from the start. A buffer that has to grow leaves
    // what it held where it was, and the file may hold a private key.
    let mut bytes = Vec::with_capacity(metadata.len() as usize + 1);
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(Unread::Io)?;
    if bytes.len() as u64 > limit {
        return Err(Unread::TooLarge);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    #[test]
    fn an_ordinary_file_is_read_up_to_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, b"twelve bytes").unwrap();
        assert_eq!(read_ordinary_file(&path, 12).unwrap(), b"twelve bytes");
        assert!(matches!(
            read_ordinary_file(&path, 11),
            Err(Unread::TooLarge)
        ));
        // A link to it is followed: it leads to an ordinary file.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(read_ordinary_file(&link, 12).unwrap(), b"twelve bytes");
    }

    #[test]
    fn what_is_no_ordinary_file_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        // A device without end, also behind a link; and a folder.
        let zero = dir.path().join("zero");
        std::os::unix::fs::symlink("/dev/zero", &zero).unwrap();
        for path in [Path::new("/dev/zero"), &zero, dir.path()] {
            assert!(
                matches!(read_ordinary_file(path, 1024), Err(Unread::NotAFile)),
                "{}",
                path.display()
            );
        }
        assert!(matches!(
            read_ordinary_file(&dir.path().join("nothing"), 1024),
            Err(Unread::Io(_))
        ));
    }

    #[test]
    fn a_pipe_is_not_waited_on() {
        // Nothing ever writes to it. Opened to be read the usual way, it
        // would keep the reader waiting until something did; here it is
        // refused at once, also behind a link.
        let dir = tempfile::tempdir().unwrap();
        let pipe = dir.path().join("pipe");
        assert!(
            Command::new("mkfifo")
                .arg(&pipe)
                .status()
                .unwrap()
                .success()
        );
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&pipe, &link).unwrap();
        for path in [pipe, link] {
            let (tell, told) = mpsc::channel();
            std::thread::spawn(move || tell.send(read_ordinary_file(&path, 1024)));
            let answer = told
                .recv_timeout(Duration::from_secs(10))
                .expect("the pipe is being waited on");
            assert!(matches!(answer, Err(Unread::NotAFile)), "{answer:?}");
        }
    }
}
