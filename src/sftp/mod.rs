//! A blocking SFTP v3 client over any byte stream (in practice, `ssh.exe -s sftp`).
//!
//! Requests can be issued from many threads at once. A reader thread routes each reply to the
//! request that is waiting for it, so [Sftp::read_range] can keep several reads in flight.
//! Paths and names are raw bytes: Unix filenames need not be UTF-8.

mod wire;

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    io::{self, Read, Write},
    ops::Range,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
        mpsc,
    },
    thread,
};

use wire::*;
pub use wire::{Attrs, FileType};

/// Largest packet accepted from the server; OpenSSH caps its own at 256 KiB.
const MAX_PACKET: usize = 1 << 20;
/// Read size every server must accept.
const DEFAULT_READ_LEN: u32 = 32 * 1024;
/// Upper bound on read size even if the server advertises more.
const MAX_READ_LEN: u32 = 256 * 1024;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The server answered with a failure status.
    Status {
        code: u32,
        message: String,
    },
    /// The server sent something this client cannot make sense of.
    Protocol(String),
    /// The connection is gone; every pending and later request fails with this.
    Disconnected(String),
}

impl Error {
    pub fn is_not_found(&self) -> bool {
        matches!(
            self,
            Error::Status {
                code: FX_NO_SUCH_FILE,
                ..
            }
        )
    }

    pub fn is_permission_denied(&self) -> bool {
        matches!(
            self,
            Error::Status {
                code: FX_PERMISSION_DENIED,
                ..
            }
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Status { code, message } => write!(f, "server error {code}: {message}"),
            Error::Protocol(msg) => write!(f, "SFTP protocol error: {msg}"),
            Error::Disconnected(reason) => write!(f, "SFTP connection lost: {reason}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// An open remote file or directory.
#[derive(Debug)]
pub struct Handle(Vec<u8>);

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: Vec<u8>,
    pub attrs: Attrs,
}

/// A reply: packet type and the payload after the request id.
type Reply = (u8, Vec<u8>);
type Waiter = mpsc::Receiver<Result<Reply>>;

struct Pending {
    waiters: HashMap<u32, mpsc::Sender<Result<Reply>>>,
    /// Set once the reader thread stops, with the reason.
    closed: Option<String>,
}

struct Inner {
    writer: Mutex<Box<dyn Write + Send>>,
    pending: Mutex<Pending>,
    next_id: AtomicU32,
}

pub struct Sftp {
    inner: Arc<Inner>,
    extensions: HashMap<String, Vec<u8>>,
    read_len: u32,
    write_len: u32,
    packet_len: usize,
}

impl Sftp {
    /// Runs the version handshake on the stream, then starts the reader thread.
    pub fn new(
        mut reader: impl Read + Send + 'static,
        mut writer: impl Write + Send + 'static,
    ) -> Result<Self> {
        let mut init = PacketWriter::new(FXP_INIT);
        init.u32(3);
        writer.write_all(&init.finish())?;
        writer.flush()?;

        let (packet_type, body) = read_packet(&mut reader)?;
        if packet_type != FXP_VERSION {
            return Err(Error::Protocol(format!(
                "expected VERSION, got packet type {packet_type}"
            )));
        }
        let mut r = PacketReader::new(&body);
        let version = r.u32()?;
        if version != 3 {
            return Err(Error::Protocol(format!(
                "server speaks SFTP version {version}, need 3"
            )));
        }
        let mut extensions = HashMap::new();
        while !r.is_empty() {
            let name = String::from_utf8_lossy(r.bytes()?).into_owned();
            extensions.insert(name, r.bytes()?.to_vec());
        }

        let inner = Arc::new(Inner {
            writer: Mutex::new(Box::new(writer)),
            pending: Mutex::new(Pending {
                waiters: HashMap::new(),
                closed: None,
            }),
            next_id: AtomicU32::new(1),
        });
        let reader_inner = inner.clone();
        thread::Builder::new()
            .name("sftp-reader".into())
            .spawn(move || reader_loop(reader, &reader_inner))?;

        let mut sftp = Sftp {
            inner,
            extensions,
            read_len: DEFAULT_READ_LEN,
            write_len: DEFAULT_READ_LEN,
            packet_len: MAX_PACKET,
        };
        if sftp.supports("limits@openssh.com") {
            let limits = sftp.limits()?;
            if limits.max_read_len > 0 {
                sftp.read_len = limits.max_read_len.min(MAX_READ_LEN as u64) as u32;
            }
            if limits.max_write_len > 0 {
                sftp.write_len = limits.max_write_len.min(MAX_READ_LEN as u64) as u32;
            }
            if limits.max_packet_len > 0 {
                sftp.packet_len = limits.max_packet_len.min(MAX_PACKET as u64) as usize;
                sftp.read_len = sftp
                    .read_len
                    .min(sftp.packet_len.saturating_sub(13) as u32)
                    .max(1);
            }
        }
        Ok(sftp)
    }

    /// Bytes asked for per READ request.
    pub fn read_len(&self) -> u32 {
        self.read_len
    }

    /// Why the connection ended, once it has.
    pub fn disconnected(&self) -> Option<String> {
        self.inner.pending.lock().unwrap().closed.clone()
    }

    pub fn realpath(&self, path: &[u8]) -> Result<Vec<u8>> {
        let mut names = self.call_name(FXP_REALPATH, path)?;
        names
            .pop()
            .map(|e| e.name)
            .ok_or_else(|| Error::Protocol("empty REALPATH reply".into()))
    }

    pub fn stat(&self, path: &[u8]) -> Result<Attrs> {
        self.call_attrs(FXP_STAT, path)
    }

    pub fn lstat(&self, path: &[u8]) -> Result<Attrs> {
        self.call_attrs(FXP_LSTAT, path)
    }

    /// STATs many paths with all the requests in flight at once, one result per path.
    pub fn stat_many(&self, paths: &[Vec<u8>]) -> Vec<Result<Attrs>> {
        let waiters: Vec<_> = paths
            .iter()
            .map(|path| self.send(FXP_STAT, |w| _ = w.bytes(path)))
            .collect();
        waiters
            .into_iter()
            .map(|rx| rx.and_then(|rx| self.wait(rx)).and_then(parse_attrs))
            .collect()
    }

    pub fn readlink(&self, path: &[u8]) -> Result<Vec<u8>> {
        let mut names = self.call_name(FXP_READLINK, path)?;
        names
            .pop()
            .map(|e| e.name)
            .ok_or_else(|| Error::Protocol("empty READLINK reply".into()))
    }

    /// Lists a directory, without `.` and `..`.
    pub fn read_dir(&self, path: &[u8]) -> Result<Vec<DirEntry>> {
        let handle = self.call_handle(self.send(FXP_OPENDIR, |w| {
            w.bytes(path);
        })?)?;
        let mut entries = Vec::new();
        let listed = loop {
            let reply = self.send(FXP_READDIR, |w| {
                w.bytes(&handle.0);
            });
            match reply.and_then(|rx| self.wait(rx)).and_then(parse_name) {
                Ok(batch) => entries.extend(batch),
                Err(Error::Status { code: FX_EOF, .. }) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        let closed = self.close(handle);
        listed.and(closed)?;
        entries.retain(|e| e.name != b"." && e.name != b"..");
        Ok(entries)
    }

    pub fn open_read(&self, path: &[u8]) -> Result<Handle> {
        self.call_handle(self.send(FXP_OPEN, |w| {
            w.bytes(path).u32(FXF_READ).u32(0);
        })?)
    }

    pub fn close(&self, handle: Handle) -> Result<()> {
        parse_status(self.wait(self.send(FXP_CLOSE, |w| {
            w.bytes(&handle.0);
        })?)?)
    }

    pub fn supports(&self, extension: &str) -> bool {
        self.extensions.get(extension).is_some_and(|v| v == b"1")
    }

    /// Never truncates an existing destination: uploads are staged under unique names.
    pub fn create(&self, path: &[u8]) -> Result<Handle> {
        self.call_handle(self.send(FXP_OPEN, |w| {
            w.bytes(path).u32(FXF_WRITE | FXF_CREAT | FXF_EXCL).u32(0);
        })?)
    }

    pub fn open_write(&self, path: &[u8]) -> Result<Handle> {
        self.call_handle(self.send(FXP_OPEN, |w| {
            w.bytes(path).u32(FXF_WRITE).u32(0);
        })?)
    }

    pub fn write_from(
        &self,
        handle: &Handle,
        mut source: impl Read,
        max_inflight: usize,
    ) -> Result<u64> {
        let overhead = 25 + handle.0.len();
        let chunk = (self.write_len as usize).min(self.packet_len.saturating_sub(overhead));
        if chunk == 0 {
            return Err(Error::Protocol(
                "server packet limit is too small for WRITE".into(),
            ));
        }
        let mut buf = vec![0; chunk];
        let mut pending = VecDeque::new();
        let mut offset = 0;
        let result = (|| {
            loop {
                let n = source.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                pending.push_back(self.send(FXP_WRITE, |w| {
                    w.bytes(&handle.0).u64(offset).bytes(&buf[..n]);
                })?);
                offset += n as u64;
                if pending.len() >= max_inflight.clamp(1, 64) {
                    parse_status(self.wait(pending.pop_front().unwrap())?)?;
                }
            }
            Ok(())
        })();
        let mut outcome = result;
        for waiter in pending {
            let reply = self.wait(waiter).and_then(parse_status);
            if outcome.is_ok() {
                outcome = reply;
            }
        }
        outcome.map(|_| offset)
    }

    pub fn fsetstat(&self, handle: &Handle, attrs: &Attrs) -> Result<()> {
        parse_status(self.wait(self.send(FXP_FSETSTAT, |w| {
            w.bytes(&handle.0);
            attrs.write(w);
        })?)?)
    }

    pub fn fsync(&self, handle: &Handle) -> Result<()> {
        if !self.supports("fsync@openssh.com") {
            return Ok(());
        }
        parse_status(self.wait(self.send(FXP_EXTENDED, |w| {
            w.bytes(b"fsync@openssh.com").bytes(&handle.0);
        })?)?)
    }

    pub fn mkdir(&self, path: &[u8]) -> Result<()> {
        parse_status(self.wait(self.send(FXP_MKDIR, |w| {
            w.bytes(path).u32(0);
        })?)?)
    }

    pub fn remove(&self, path: &[u8]) -> Result<()> {
        self.path_status(FXP_REMOVE, path)
    }
    pub fn rmdir(&self, path: &[u8]) -> Result<()> {
        self.path_status(FXP_RMDIR, path)
    }

    fn path_status(&self, kind: u8, path: &[u8]) -> Result<()> {
        parse_status(self.wait(self.send(kind, |w| {
            w.bytes(path);
        })?)?)
    }

    /// Standard v3 rename refuses existing destinations; replacement requires the extension.
    pub fn rename(&self, from: &[u8], to: &[u8], replace: bool) -> Result<()> {
        if replace && !self.supports("posix-rename@openssh.com") {
            return Err(Error::Protocol(
                "atomic replacement requires posix-rename@openssh.com v1".into(),
            ));
        }
        parse_status(self.wait(self.send(
            if replace { FXP_EXTENDED } else { FXP_RENAME },
            |w| {
                if replace {
                    w.bytes(b"posix-rename@openssh.com");
                }
                w.bytes(from).bytes(to);
            },
        )?)?)
    }

    /// One READ request. Returns `None` at end of file; may return fewer bytes than asked.
    pub fn read_at(&self, handle: &Handle, offset: u64, len: u32) -> Result<Option<Vec<u8>>> {
        parse_data(self.wait(self.send_read(handle, offset, len)?)?)
    }

    /// Reads `range` with up to `max_inflight` requests outstanding, handing the data to `sink`
    /// strictly in order. Ending early (the file shrank) is an error.
    pub fn read_range(
        &self,
        handle: &Handle,
        range: Range<u64>,
        max_inflight: usize,
        mut sink: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let chunk = self.read_len as u64;
        let mut inflight: VecDeque<(u64, u32, Waiter)> = VecDeque::new();
        let mut next = range.start;
        while next < range.end || !inflight.is_empty() {
            while inflight.len() < max_inflight.max(1) && next < range.end {
                let len = chunk.min(range.end - next) as u32;
                inflight.push_back((next, len, self.send_read(handle, next, len)?));
                next += len as u64;
            }
            let (offset, len, rx) = inflight.pop_front().expect("a request is in flight");
            let end = offset + len as u64;
            let mut position = offset;
            let mut reply = Some(rx);
            // A short read leaves a gap before the next queued request; fill it right away.
            while position < end {
                let data = match reply.take() {
                    Some(rx) => parse_data(self.wait(rx)?)?,
                    None => self.read_at(handle, position, (end - position) as u32)?,
                };
                let data = data.ok_or_else(|| {
                    Error::Protocol(format!("file ended at {position}, expected {}", range.end))
                })?;
                if data.is_empty() || data.len() as u64 > end - position {
                    return Err(Error::Protocol(format!(
                        "READ at {position} returned {} bytes for a {} byte request",
                        data.len(),
                        end - position
                    )));
                }
                sink(position, &data)?;
                position += data.len() as u64;
            }
        }
        Ok(())
    }

    fn limits(&self) -> Result<Limits> {
        let (packet_type, body) = self.wait(self.send(FXP_EXTENDED, |w| {
            w.bytes(b"limits@openssh.com");
        })?)?;
        if packet_type != FXP_EXTENDED_REPLY {
            return Err(unexpected(packet_type, &body, "EXTENDED_REPLY"));
        }
        let mut r = PacketReader::new(&body);
        Ok(Limits {
            max_packet_len: r.u64()?,
            max_read_len: r.u64()?,
            max_write_len: r.u64()?,
            _max_open_handles: r.u64()?,
        })
    }

    fn send_read(&self, handle: &Handle, offset: u64, len: u32) -> Result<Waiter> {
        self.send(FXP_READ, |w| {
            w.bytes(&handle.0).u64(offset).u32(len);
        })
    }

    fn call_name(&self, packet_type: u8, path: &[u8]) -> Result<Vec<DirEntry>> {
        parse_name(self.wait(self.send(packet_type, |w| {
            w.bytes(path);
        })?)?)
    }

    fn call_attrs(&self, packet_type: u8, path: &[u8]) -> Result<Attrs> {
        parse_attrs(self.wait(self.send(packet_type, |w| {
            w.bytes(path);
        })?)?)
    }

    fn call_handle(&self, rx: Waiter) -> Result<Handle> {
        let (packet_type, body) = self.wait(rx)?;
        if packet_type != FXP_HANDLE {
            return Err(unexpected(packet_type, &body, "HANDLE"));
        }
        Ok(Handle(PacketReader::new(&body).bytes()?.to_vec()))
    }

    /// Writes one request and returns where its reply will arrive.
    fn send(&self, packet_type: u8, fields: impl FnOnce(&mut PacketWriter)) -> Result<Waiter> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        {
            let mut pending = self.inner.pending.lock().unwrap();
            if let Some(reason) = &pending.closed {
                return Err(Error::Disconnected(reason.clone()));
            }
            pending.waiters.insert(id, tx);
        }

        let mut w = PacketWriter::new(packet_type);
        w.u32(id);
        fields(&mut w);
        let packet = w.finish();
        if packet.len() > self.packet_len {
            self.inner.pending.lock().unwrap().waiters.remove(&id);
            return Err(Error::Protocol(
                "request exceeds server packet limit".into(),
            ));
        }
        let written = {
            let mut writer = self.inner.writer.lock().unwrap();
            writer.write_all(&packet).and_then(|_| writer.flush())
        };
        if let Err(e) = written {
            self.inner.pending.lock().unwrap().waiters.remove(&id);
            return Err(Error::Disconnected(format!("writing request: {e}")));
        }
        Ok(rx)
    }

    fn wait(&self, rx: Waiter) -> Result<Reply> {
        rx.recv()
            .unwrap_or_else(|_| Err(Error::Disconnected("reader thread stopped".into())))
    }
}

struct Limits {
    max_packet_len: u64,
    max_read_len: u64,
    max_write_len: u64,
    _max_open_handles: u64,
}

fn read_packet(r: &mut impl Read) -> Result<(u8, Vec<u8>)> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_PACKET {
        return Err(Error::Protocol(format!("bad packet length {len}")));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    let packet_type = buf.remove(0);
    Ok((packet_type, buf))
}

fn reader_loop(mut reader: impl Read, inner: &Inner) {
    let reason = loop {
        let (packet_type, body) = match read_packet(&mut reader) {
            Ok(packet) => packet,
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                break "server closed the connection".to_string();
            }
            Err(e) => break e.to_string(),
        };
        if body.len() < 4 {
            break format!("reply of type {packet_type} has no request id");
        }
        let id = u32::from_be_bytes(body[..4].try_into().unwrap());
        let waiter = inner.pending.lock().unwrap().waiters.remove(&id);
        // A missing waiter means the caller gave up (e.g. a cancelled read); drop the reply.
        if let Some(tx) = waiter {
            _ = tx.send(Ok((packet_type, body[4..].to_vec())));
        }
    };

    let mut pending = inner.pending.lock().unwrap();
    for (_, tx) in pending.waiters.drain() {
        _ = tx.send(Err(Error::Disconnected(reason.clone())));
    }
    pending.closed = Some(reason);
}

fn parse_status((packet_type, body): Reply) -> Result<()> {
    if packet_type != FXP_STATUS {
        return Err(unexpected(packet_type, &body, "STATUS"));
    }
    match status_error(&body)? {
        None => Ok(()),
        Some(e) => Err(e),
    }
}

fn parse_data((packet_type, body): Reply) -> Result<Option<Vec<u8>>> {
    match packet_type {
        FXP_DATA => Ok(Some(PacketReader::new(&body).bytes()?.to_vec())),
        FXP_STATUS => match status_error(&body)? {
            Some(Error::Status { code: FX_EOF, .. }) => Ok(None),
            Some(e) => Err(e),
            None => Err(Error::Protocol(
                "READ answered with OK status and no data".into(),
            )),
        },
        _ => Err(unexpected(packet_type, &body, "DATA")),
    }
}

fn parse_attrs((packet_type, body): Reply) -> Result<Attrs> {
    if packet_type != FXP_ATTRS {
        return Err(unexpected(packet_type, &body, "ATTRS"));
    }
    Attrs::parse(&mut PacketReader::new(&body))
}

fn parse_name((packet_type, body): Reply) -> Result<Vec<DirEntry>> {
    if packet_type != FXP_NAME {
        return Err(unexpected(packet_type, &body, "NAME"));
    }
    let mut r = PacketReader::new(&body);
    let count = r.u32()?;
    let mut entries = Vec::with_capacity(count.min(1024) as usize);
    for _ in 0..count {
        let name = r.bytes()?.to_vec();
        r.bytes()?; // longname: the server's `ls -l` line, not needed
        let attrs = Attrs::parse(&mut r)?;
        entries.push(DirEntry { name, attrs });
    }
    Ok(entries)
}

/// `None` for an OK status, otherwise the status as an error.
fn status_error(body: &[u8]) -> Result<Option<Error>> {
    let mut r = PacketReader::new(body);
    let code = r.u32()?;
    if code == FX_OK {
        return Ok(None);
    }
    // Some servers omit the message and language fields.
    let message = r
        .bytes()
        .map(|m| String::from_utf8_lossy(m).into_owned())
        .unwrap_or_default();
    Ok(Some(Error::Status { code, message }))
}

/// A failure status where a different reply was expected becomes that status; anything else
/// is a protocol error.
fn unexpected(packet_type: u8, body: &[u8], expected: &str) -> Error {
    if packet_type == FXP_STATUS {
        match status_error(body) {
            Ok(Some(e)) => return e,
            Ok(None) => return Error::Protocol(format!("expected {expected}, got OK status")),
            Err(e) => return e,
        }
    }
    Error::Protocol(format!(
        "expected {expected}, got packet type {packet_type}"
    ))
}

#[cfg(test)]
mod tests;
