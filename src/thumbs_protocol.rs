//! How a mount and its thumbnail helper talk: length-prefixed messages over a named pipe.
//!
//! Compiled into both binaries. Each connection serves one thumbnail: `Open`, then `Read`s.
//! Pipe I/O is overlapped so that neither side can be stuck on a silent peer: `stop` and the
//! deadline are checked while waiting.

use std::{
    io,
    time::{Duration, Instant},
};

use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE,
            WAIT_TIMEOUT,
        },
        Storage::FileSystem::{ReadFile, WriteFile},
        System::{
            IO::{CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED},
            Pipes::ConnectNamedPipe,
            Threading::CreateEventW,
        },
    },
    core::{GUID, HRESULT},
};

/// The helper's COM class, named by each sync root's `ThumbnailProvider` registry value.
pub const HANDLER_CLSID: GUID = GUID::from_u128(0xb6d4c5a8_4e2b_4a77_9c13_2f0f6de1a94c);
pub const HELPER_EXE: &str = "lazy-sshfs-thumbs.exe";

/// What one thumbnail may read from the server. Above this it needs an embedded thumbnail.
pub const MAX_BYTES: u64 = 64 << 20;
/// What one `Read` may return.
pub const MAX_READ: u32 = 1 << 20;
const MAX_MESSAGE: u32 = MAX_READ + 1024;
const POLL: Duration = Duration::from_millis(100);

const OPEN: u8 = 1;
const READ: u8 = 2;
const OK: u8 = 0;
const FAILED: u8 = 1;

/// The pipe of a sync root, from its id. COM starts the helper with none of the mount's
/// environment, so this can't depend on the state directory. Pipe names are shared by all users
/// of the machine; the id holds the user's SID. Lowercase: ids are registry keys, and a mount's
/// spelling can differ from what was registered.
pub fn pipe_name(sync_root_id: &str) -> String {
    format!(
        r"\\.\pipe\lazy-sshfs-thumbs-{}",
        blake3::hash(sync_root_id.to_lowercase().as_bytes()).to_hex()
    )
}

/// The user SID within a `provider!sid!account` sync root id.
pub fn sid_of(sync_root_id: &str) -> Option<&str> {
    sync_root_id
        .split('!')
        .nth(1)
        .filter(|s| s.starts_with("S-"))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    /// A file's local path, as UTF-16: Windows paths needn't be valid Unicode.
    Open(Vec<u16>),
    Read {
        offset: u64,
        len: u32,
    },
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Request::Open(path) => {
                let mut out = vec![OPEN];
                out.extend(path.iter().flat_map(|c| c.to_le_bytes()));
                out
            }
            Request::Read { offset, len } => {
                let mut out = vec![READ];
                out.extend_from_slice(&offset.to_le_bytes());
                out.extend_from_slice(&len.to_le_bytes());
                out
            }
        }
    }

    pub fn decode(message: &[u8]) -> Option<Request> {
        let (&op, rest) = message.split_first()?;
        match op {
            OPEN if rest.len() % 2 == 0 => Some(Request::Open(
                rest.as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_le_bytes(c))
                    .collect(),
            )),
            READ if rest.len() == 12 => Some(Request::Read {
                offset: u64::from_le_bytes(rest[..8].try_into().unwrap()),
                len: u32::from_le_bytes(rest[8..].try_into().unwrap()),
            }),
            _ => None,
        }
    }
}

pub fn ok_reply(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + data.len());
    out.push(OK);
    out.extend_from_slice(data);
    out
}

pub fn error_reply(error: &str) -> Vec<u8> {
    let mut out = vec![FAILED];
    out.extend_from_slice(error.as_bytes());
    out
}

/// A reply's data, or the error the other side sent.
pub fn parse_reply(message: Vec<u8>) -> io::Result<Vec<u8>> {
    match message.split_first() {
        Some((&OK, data)) => Ok(data.to_vec()),
        Some((&FAILED, error)) => Err(io::Error::other(
            String::from_utf8_lossy(error).into_owned(),
        )),
        _ => Err(io::Error::from(io::ErrorKind::InvalidData)),
    }
}

/// One end of a pipe opened for overlapped I/O.
pub struct Pipe {
    handle: HANDLE,
    event: HANDLE,
}

// The handles are only used through kernel calls, which may come from any thread.
unsafe impl Send for Pipe {}

fn os_error(e: windows::core::Error) -> io::Error {
    io::Error::from_raw_os_error(e.code().0 & 0xFFFF)
}

impl Pipe {
    /// Takes ownership of `handle`.
    pub fn new(handle: HANDLE) -> io::Result<Pipe> {
        match unsafe { CreateEventW(None, true, false, None) } {
            Ok(event) => Ok(Pipe { handle, event }),
            Err(e) => {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                Err(os_error(e))
            }
        }
    }

    pub fn handle(&self) -> HANDLE {
        self.handle
    }

    /// Waits for an operation to finish. It must finish before this returns even when giving
    /// up, since the kernel still holds `overlapped` and the caller's buffer.
    fn finish(
        &self,
        overlapped: &OVERLAPPED,
        deadline: Option<Instant>,
        stop: &dyn Fn() -> bool,
    ) -> io::Result<u32> {
        let mut transferred = 0;
        loop {
            let waited = unsafe {
                GetOverlappedResultEx(
                    self.handle,
                    overlapped,
                    &mut transferred,
                    POLL.as_millis() as u32,
                    false,
                )
            };
            match waited {
                Ok(()) => return Ok(transferred),
                Err(e) if e.code() == HRESULT::from_win32(WAIT_TIMEOUT.0) => {
                    let expired = deadline.is_some_and(|d| Instant::now() >= d);
                    if !expired && !stop() {
                        continue;
                    }
                    unsafe {
                        let _ = CancelIoEx(self.handle, Some(overlapped));
                        let _ =
                            GetOverlappedResult(self.handle, overlapped, &mut transferred, true);
                    }
                    return Err(io::Error::from(io::ErrorKind::TimedOut));
                }
                Err(e) => return Err(os_error(e)),
            }
        }
    }

    fn overlapped(&self) -> OVERLAPPED {
        OVERLAPPED {
            hEvent: self.event,
            ..Default::default()
        }
    }

    /// Server side: waits for a client until `stop`, without a deadline.
    pub fn accept(&self, stop: &dyn Fn() -> bool) -> io::Result<()> {
        let overlapped = self.overlapped();
        match unsafe { ConnectNamedPipe(self.handle, Some(&overlapped as *const _ as *mut _)) } {
            Ok(()) => Ok(()),
            // Connected between creating the instance and this call.
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => Ok(()),
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {
                self.finish(&overlapped, None, stop).map(|_| ())
            }
            Err(e) => Err(os_error(e)),
        }
    }

    fn read_exact(
        &self,
        mut buffer: &mut [u8],
        deadline: Instant,
        stop: &dyn Fn() -> bool,
    ) -> io::Result<()> {
        while !buffer.is_empty() {
            let overlapped = self.overlapped();
            let started = unsafe {
                ReadFile(
                    self.handle,
                    Some(&mut *buffer),
                    None,
                    Some(&overlapped as *const _ as *mut _),
                )
            };
            if let Err(e) = started {
                if e.code() == ERROR_BROKEN_PIPE.to_hresult() {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                if e.code() != ERROR_IO_PENDING.to_hresult() {
                    return Err(os_error(e));
                }
            }
            let got = self
                .finish(&overlapped, Some(deadline), stop)
                .map_err(|e| {
                    if e.raw_os_error() == Some(ERROR_BROKEN_PIPE.0 as i32) {
                        io::Error::from(io::ErrorKind::UnexpectedEof)
                    } else {
                        e
                    }
                })?;
            buffer = &mut buffer[got as usize..];
        }
        Ok(())
    }

    fn write_all(
        &self,
        mut data: &[u8],
        deadline: Instant,
        stop: &dyn Fn() -> bool,
    ) -> io::Result<()> {
        while !data.is_empty() {
            let overlapped = self.overlapped();
            let started = unsafe {
                WriteFile(
                    self.handle,
                    Some(data),
                    None,
                    Some(&overlapped as *const _ as *mut _),
                )
            };
            if let Err(e) = started
                && e.code() != ERROR_IO_PENDING.to_hresult()
            {
                return Err(os_error(e));
            }
            let put = self.finish(&overlapped, Some(deadline), stop)?;
            data = &data[put as usize..];
        }
        Ok(())
    }

    pub fn read_message(&self, deadline: Instant, stop: &dyn Fn() -> bool) -> io::Result<Vec<u8>> {
        let mut len = [0; 4];
        self.read_exact(&mut len, deadline, stop)?;
        let len = u32::from_le_bytes(len);
        if len > MAX_MESSAGE {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let mut message = vec![0; len as usize];
        self.read_exact(&mut message, deadline, stop)?;
        Ok(message)
    }

    pub fn write_message(
        &self,
        message: &[u8],
        deadline: Instant,
        stop: &dyn Fn() -> bool,
    ) -> io::Result<()> {
        if message.len() > MAX_MESSAGE as usize {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let mut framed = Vec::with_capacity(4 + message.len());
        framed.extend_from_slice(&(message.len() as u32).to_le_bytes());
        framed.extend_from_slice(message);
        self.write_all(&framed, deadline, stop)
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.handle);
            let _ = CloseHandle(self.event);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicU32, Ordering},
        },
        thread,
    };

    use windows::{
        Win32::{
            Foundation::{GENERIC_READ, GENERIC_WRITE},
            Storage::FileSystem::{
                CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING,
                PIPE_ACCESS_DUPLEX,
            },
            System::Pipes::{CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT},
        },
        core::HSTRING,
    };

    use super::*;

    const SOON: Duration = Duration::from_secs(5);

    fn never() -> bool {
        false
    }

    fn server_end(name: &str) -> Pipe {
        let handle = unsafe {
            CreateNamedPipeW(
                &HSTRING::from(name),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                4096,
                4096,
                0,
                None,
            )
        };
        assert!(!handle.is_invalid());
        Pipe::new(handle).unwrap()
    }

    fn client_end(name: &str) -> Pipe {
        let handle = unsafe {
            CreateFileW(
                &HSTRING::from(name),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                None,
            )
        }
        .unwrap();
        Pipe::new(handle).unwrap()
    }

    fn unique_name() -> String {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        format!(
            r"\\.\pipe\lazy-sshfs-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn connected() -> (Pipe, Pipe) {
        let name = unique_name();
        let server = server_end(&name);
        let client = client_end(&name);
        server.accept(&never).unwrap();
        (server, client)
    }

    #[test]
    fn messages_cross_a_pipe_whole_even_past_its_buffers() {
        let (server, client) = connected();
        let big = vec![0x5A; MAX_READ as usize];
        let sender = {
            let big = big.clone();
            thread::spawn(move || {
                client
                    .write_message(&big, Instant::now() + SOON, &never)
                    .unwrap();
                client
            })
        };
        let got = server.read_message(Instant::now() + SOON, &never).unwrap();
        assert_eq!(got, big);
        drop(sender.join().unwrap());
    }

    /// Without this, a silent helper would hold up `stop` until it timed out.
    #[test]
    fn stop_interrupts_a_read_from_a_silent_peer() {
        let (server, _client) = connected();
        let stopping = Arc::new(AtomicBool::new(false));
        let flag = stopping.clone();
        let started = Instant::now();
        let reader = thread::spawn(move || {
            server.read_message(Instant::now() + Duration::from_secs(60), &|| {
                flag.load(Ordering::Relaxed)
            })
        });
        thread::sleep(Duration::from_millis(150));
        stopping.store(true, Ordering::Relaxed);
        let error = reader.join().unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn the_deadline_ends_a_read_from_a_silent_peer() {
        let (server, _client) = connected();
        let started = Instant::now();
        let error = server
            .read_message(Instant::now() + Duration::from_millis(150), &never)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn stop_interrupts_waiting_for_a_client() {
        let server = server_end(&unique_name());
        let started = Instant::now();
        let deadline = started + Duration::from_millis(150);
        let error = server.accept(&|| Instant::now() >= deadline).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_client_hanging_up_ends_the_conversation() {
        let (server, client) = connected();
        drop(client);
        let error = server
            .read_message(Instant::now() + SOON, &never)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn an_oversized_message_is_refused() {
        let (server, client) = connected();
        let frame = (MAX_MESSAGE + 1).to_le_bytes();
        client
            .write_all(&frame, Instant::now() + SOON, &never)
            .unwrap();
        let error = server
            .read_message(Instant::now() + SOON, &never)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn requests_round_trip() {
        for request in [
            Request::Open(vec![0x43, 0xD800, 0x5C]), // an unpaired surrogate stays intact
            Request::Open(vec![]),
            Request::Read {
                offset: u64::MAX - 1,
                len: MAX_READ,
            },
        ] {
            assert_eq!(Request::decode(&request.encode()), Some(request));
        }
    }

    #[test]
    fn malformed_requests_are_rejected() {
        assert_eq!(Request::decode(&[]), None);
        assert_eq!(Request::decode(&[99]), None);
        assert_eq!(Request::decode(&[OPEN, 1]), None); // half a UTF-16 unit
        assert_eq!(Request::decode(&[READ, 0, 0]), None);
    }

    #[test]
    fn replies_carry_data_or_the_error() {
        assert_eq!(parse_reply(ok_reply(b"data")).unwrap(), b"data");
        assert_eq!(
            parse_reply(error_reply("gone")).unwrap_err().to_string(),
            "gone"
        );
        assert!(parse_reply(vec![]).is_err());
        assert!(parse_reply(vec![7]).is_err());
    }

    #[test]
    fn pipes_differ_by_account_but_not_by_spelling() {
        let dev = pipe_name("LazySSHFS!S-1-5-21-1!dev");
        assert_eq!(dev, pipe_name("lazysshfs!s-1-5-21-1!DEV"));
        assert_ne!(dev, pipe_name("LazySSHFS!S-1-5-21-2!dev"));
        assert_ne!(dev, pipe_name("LazySSHFS!S-1-5-21-1!prod"));
    }

    #[test]
    fn the_sid_comes_from_the_id() {
        assert_eq!(sid_of("LazySSHFS!S-1-5-21-1!a!b"), Some("S-1-5-21-1"));
        assert_eq!(sid_of("LazySSHFS"), None);
        assert_eq!(sid_of("a!b!c"), None);
    }
}
