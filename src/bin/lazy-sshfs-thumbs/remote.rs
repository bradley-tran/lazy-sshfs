//! A remote file as a COM stream, fetched from the running mount only as the decoder reads it.

use std::{
    collections::VecDeque,
    ffi::c_void,
    io,
    mem::size_of,
    os::windows::ffi::OsStrExt,
    path::Path,
    sync::{Mutex, RwLock},
    thread,
    time::{Duration, Instant},
};

use cloud_filter::root::active_roots;
use windows::{
    Win32::{
        Foundation::{
            E_FAIL, E_NOTIMPL, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, HLOCAL, LocalFree,
            S_FALSE, S_OK, STG_E_ACCESSDENIED, STG_E_INVALIDFUNCTION,
        },
        Security::{
            Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT},
            OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE,
            OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
        },
        System::{
            Com::{
                ISequentialStream_Impl, IStream, IStream_Impl, LOCKTYPE, STATFLAG, STATSTG, STGC,
                STGM_READ, STGTY_STREAM, STREAM_SEEK, STREAM_SEEK_CUR, STREAM_SEEK_END,
                STREAM_SEEK_SET,
            },
            Pipes::WaitNamedPipeW,
        },
    },
    core::{HRESULT, HSTRING, PWSTR, Result as WinResult, implement},
};

use crate::thumbs_protocol::{MAX_READ, Pipe, Request, parse_reply, pipe_name, sid_of};

const PROVIDER: &str = "LazySSHFS";
/// Fetched at a time: decoders make many small reads, and each trip to the server costs a round
/// trip. Most of an image's header fits in one.
const BLOCK: u64 = 256 * 1024;
/// Blocks kept: decoders jump back and forth a little, between metadata and image data.
const BLOCKS: usize = 4;
/// The mount gives up on a thumbnail before this, so this only catches a stuck mount.
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Where the bytes come from; separate so the cache can be tested without a mount.
pub trait Fetch: Send {
    /// Up to `len` bytes at `offset`. Fewer only at the end of the file.
    fn fetch(&mut self, offset: u64, len: u32) -> io::Result<Vec<u8>>;
}

impl Fetch for Box<dyn Fetch> {
    fn fetch(&mut self, offset: u64, len: u32) -> io::Result<Vec<u8>> {
        (**self).fetch(offset, len)
    }
}

struct BlockCache<F> {
    source: F,
    size: u64,
    /// By block number, most recently used first.
    blocks: VecDeque<(u64, Vec<u8>)>,
}

impl<F: Fetch> BlockCache<F> {
    fn new(source: F, size: u64) -> Self {
        BlockCache {
            source,
            size,
            blocks: VecDeque::new(),
        }
    }

    fn block(&mut self, number: u64) -> io::Result<&[u8]> {
        if let Some(index) = self.blocks.iter().position(|(n, _)| *n == number) {
            let block = self.blocks.remove(index).unwrap();
            self.blocks.push_front(block);
        } else {
            let data = self.source.fetch(number * BLOCK, BLOCK as u32)?;
            self.blocks.truncate(BLOCKS - 1);
            self.blocks.push_front((number, data));
        }
        Ok(&self.blocks[0].1)
    }

    /// Copies from `offset` into `out`, returning how many bytes there were.
    fn read(&mut self, mut offset: u64, mut out: &mut [u8]) -> io::Result<usize> {
        let mut copied = 0;
        while !out.is_empty() && offset < self.size {
            let block = self.block(offset / BLOCK)?;
            let start = (offset % BLOCK) as usize;
            if start >= block.len() {
                break; // shorter than it said
            }
            let n = out.len().min(block.len() - start);
            out[..n].copy_from_slice(&block[start..start + n]);
            out = &mut out[n..];
            offset += n as u64;
            copied += n;
        }
        Ok(copied)
    }
}

struct Position {
    cache: BlockCache<Box<dyn Fetch>>,
    at: u64,
}

#[implement(IStream)]
pub struct RemoteStream {
    state: Mutex<Position>,
}

pub fn stream(source: Box<dyn Fetch>, size: u64) -> IStream {
    RemoteStream {
        state: Mutex::new(Position {
            cache: BlockCache::new(source, size),
            at: 0,
        }),
    }
    .into()
}

impl ISequentialStream_Impl for RemoteStream_Impl {
    fn Read(&self, buffer: *mut c_void, len: u32, read: *mut u32) -> HRESULT {
        if buffer.is_null() {
            return E_FAIL;
        }
        let mut state = self.state.lock().unwrap();
        let out = unsafe { std::slice::from_raw_parts_mut(buffer as *mut u8, len as usize) };
        let at = state.at;
        match state.cache.read(at, out) {
            Ok(n) => {
                state.at += n as u64;
                if !read.is_null() {
                    unsafe { *read = n as u32 };
                }
                if n == len as usize { S_OK } else { S_FALSE }
            }
            Err(e) => {
                log!("reading a thumbnail: {e}");
                E_FAIL
            }
        }
    }

    fn Write(&self, _: *const c_void, _: u32, _: *mut u32) -> HRESULT {
        STG_E_ACCESSDENIED
    }
}

impl IStream_Impl for RemoteStream_Impl {
    fn Seek(&self, distance: i64, origin: STREAM_SEEK, position: *mut u64) -> WinResult<()> {
        let mut state = self.state.lock().unwrap();
        let base = match origin {
            STREAM_SEEK_SET => 0,
            STREAM_SEEK_CUR => state.at as i64,
            STREAM_SEEK_END => state.cache.size as i64,
            _ => return Err(STG_E_INVALIDFUNCTION.into()),
        };
        let target = base
            .checked_add(distance)
            .filter(|&t| t >= 0)
            .ok_or(windows::core::Error::from(STG_E_INVALIDFUNCTION))?;
        state.at = target as u64;
        if !position.is_null() {
            unsafe { *position = state.at };
        }
        Ok(())
    }

    fn SetSize(&self, _: u64) -> WinResult<()> {
        Err(STG_E_ACCESSDENIED.into())
    }

    fn CopyTo(&self, _: Option<&IStream>, _: u64, _: *mut u64, _: *mut u64) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn Commit(&self, _: &STGC) -> WinResult<()> {
        Ok(())
    }

    fn Revert(&self) -> WinResult<()> {
        Ok(())
    }

    fn LockRegion(&self, _: u64, _: u64, _: &LOCKTYPE) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn UnlockRegion(&self, _: u64, _: u64, _: u32) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn Stat(&self, stat: *mut STATSTG, _: &STATFLAG) -> WinResult<()> {
        if stat.is_null() {
            return Err(E_FAIL.into());
        }
        let state = self.state.lock().unwrap();
        unsafe {
            *stat = STATSTG {
                r#type: STGTY_STREAM.0 as u32,
                cbSize: state.cache.size,
                grfMode: STGM_READ,
                ..Default::default()
            };
        }
        Ok(())
    }

    fn Clone(&self) -> WinResult<IStream> {
        Err(E_NOTIMPL.into())
    }
}

/// One thumbnail's connection to its mount.
struct Mount {
    pipe: Pipe,
}

impl Mount {
    fn request(&self, request: &Request) -> io::Result<Vec<u8>> {
        let deadline = Instant::now() + IO_TIMEOUT;
        let never = || false;
        self.pipe
            .write_message(&request.encode(), deadline, &never)?;
        parse_reply(self.pipe.read_message(deadline, &never)?)
    }
}

impl Fetch for Mount {
    fn fetch(&mut self, mut offset: u64, len: u32) -> io::Result<Vec<u8>> {
        let mut data = Vec::with_capacity(len as usize);
        while data.len() < len as usize {
            let want = (len - data.len() as u32).min(MAX_READ);
            let part = self.request(&Request::Read { offset, len: want })?;
            if part.is_empty() {
                break;
            }
            offset += part.len() as u64;
            data.extend_from_slice(&part);
        }
        Ok(data)
    }
}

/// Sync roots of this provider as `(lowercase folder, id)`.
static ROOTS: RwLock<Vec<(String, String)>> = RwLock::new(Vec::new());

fn find_root(path: &str, roots: &[(String, String)]) -> Option<String> {
    let path = path.to_lowercase();
    roots
        .iter()
        .find(|(folder, _)| {
            path.strip_prefix(folder.as_str())
                .is_some_and(|rest| rest.starts_with('\\'))
        })
        .map(|(_, id)| id.clone())
}

fn root_id(path: &str) -> io::Result<String> {
    if let Some(id) = find_root(path, &ROOTS.read().unwrap()) {
        return Ok(id);
    }
    // A mount made since the last look.
    let roots: Vec<_> = active_roots()
        .map_err(|e| io::Error::other(e.to_string()))?
        .into_iter()
        .filter_map(|info| {
            let id = info.id().to_os_string().to_string_lossy().into_owned();
            let folder = info
                .path()
                .to_string_lossy()
                .trim_end_matches('\\')
                .to_lowercase();
            (id.split('!').next() == Some(PROVIDER)).then_some((folder, id))
        })
        .collect();
    let found = find_root(path, &roots);
    *ROOTS.write().unwrap() = roots;
    found.ok_or_else(|| io::Error::other("not in a mount"))
}

/// Connects to the mount answering on `name`. Fails right away if it isn't running.
fn connect(name: &str, sid: &str) -> io::Result<Pipe> {
    let wide = HSTRING::from(name);
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let handle = loop {
        // SECURITY_IDENTIFICATION: whoever owns the pipe may learn who connected, nothing more.
        let flags = FILE_FLAG_OVERLAPPED.0 | SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0;
        let opened = unsafe {
            CreateFileW(
                &wide,
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(flags),
                None,
            )
        };
        match opened {
            Ok(handle) => break handle,
            Err(e) if e.code() == ERROR_PIPE_BUSY.to_hresult() && Instant::now() < deadline => {
                if !unsafe { WaitNamedPipeW(&wide, 200) }.as_bool() {
                    thread::sleep(Duration::from_millis(20));
                }
            }
            Err(e) => return Err(io::Error::from_raw_os_error(e.code().0 & 0xFFFF)),
        }
    };
    let pipe = Pipe::new(handle)?;
    check_owner(&pipe, sid)?;
    Ok(pipe)
}

/// The pipe's name is predictable, so another user could have created it first. Their "image"
/// shouldn't reach a decoder.
fn check_owner(pipe: &Pipe, sid: &str) -> io::Result<()> {
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let result = unsafe {
        GetSecurityInfo(
            pipe.handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        )
    };
    result
        .ok()
        .map_err(|e| io::Error::other(format!("reading the pipe's owner: {e}")))?;
    let mut text = PWSTR::null();
    let converted = unsafe { ConvertSidToStringSidW(owner, &mut text) };
    let same = converted.is_ok()
        && unsafe { text.to_string() }.is_ok_and(|owner| owner.eq_ignore_ascii_case(sid));
    unsafe {
        if !text.is_null() {
            let _ = LocalFree(HLOCAL(text.0 as *mut c_void));
        }
        let _ = LocalFree(HLOCAL(descriptor.0));
    }
    if same {
        Ok(())
    } else {
        Err(io::Error::other(
            "the thumbnail pipe belongs to someone else",
        ))
    }
}

/// The file behind a placeholder as a stream, and its size.
pub fn open(path: &Path) -> io::Result<(IStream, u64)> {
    let id = root_id(&path.to_string_lossy())?;
    let sid = sid_of(&id).ok_or_else(|| io::Error::other("sync root id has no SID"))?;
    let mount = Mount {
        pipe: connect(&pipe_name(&id), sid)?,
    };
    let reply = mount.request(&Request::Open(path.as_os_str().encode_wide().collect()))?;
    let size = <[u8; size_of::<u64>()]>::try_from(reply.as_slice())
        .map(u64::from_le_bytes)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    Ok((stream(Box::new(mount), size), size))
}

#[cfg(test)]
pub mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };

    use windows::Win32::System::Com::STREAM_SEEK_SET;

    use super::*;

    /// Serves `data`, counting what is asked for.
    pub struct Counting {
        pub data: Vec<u8>,
        pub fetched: Arc<AtomicU64>,
    }

    impl Fetch for Counting {
        fn fetch(&mut self, offset: u64, len: u32) -> io::Result<Vec<u8>> {
            let start = (offset as usize).min(self.data.len());
            let end = (start + len as usize).min(self.data.len());
            self.fetched
                .fetch_add((end - start) as u64, Ordering::Relaxed);
            Ok(self.data[start..end].to_vec())
        }
    }

    struct Failing;

    impl Fetch for Failing {
        fn fetch(&mut self, _: u64, _: u32) -> io::Result<Vec<u8>> {
            Err(io::Error::other("no"))
        }
    }

    fn cache(size: usize) -> (BlockCache<Counting>, Arc<AtomicU64>, Vec<u8>) {
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let fetched = Arc::new(AtomicU64::new(0));
        let source = Counting {
            data: data.clone(),
            fetched: fetched.clone(),
        };
        (BlockCache::new(source, size as u64), fetched, data)
    }

    #[test]
    fn small_reads_share_one_fetch() {
        let (mut cache, fetched, data) = cache(BLOCK as usize * 3);
        let mut out = [0; 16];
        for i in 0..100u64 {
            assert_eq!(cache.read(i * 16, &mut out).unwrap(), 16);
            assert_eq!(out, data[i as usize * 16..][..16]);
        }
        assert_eq!(fetched.load(Ordering::Relaxed), BLOCK);
    }

    #[test]
    fn reads_cross_blocks_and_stop_at_the_end() {
        let (mut cache, _, data) = cache(BLOCK as usize + 100);
        let mut out = vec![0; 200];
        assert_eq!(cache.read(BLOCK - 50, &mut out).unwrap(), 150);
        assert_eq!(out[..150], data[BLOCK as usize - 50..]);
        assert_eq!(cache.read(BLOCK + 100, &mut out).unwrap(), 0);
        assert_eq!(cache.read(u64::MAX - 1, &mut out).unwrap(), 0);
    }

    #[test]
    fn recent_blocks_stay_and_old_ones_go() {
        let (mut cache, fetched, _) = cache(BLOCK as usize * (BLOCKS + 2));
        let mut out = [0; 1];
        let visit = |cache: &mut BlockCache<Counting>, block: u64, out: &mut [u8]| {
            cache.read(block * BLOCK, out).unwrap();
        };
        for block in 0..BLOCKS as u64 {
            visit(&mut cache, block, &mut out);
        }
        let all = fetched.load(Ordering::Relaxed);
        visit(&mut cache, 0, &mut out);
        assert_eq!(fetched.load(Ordering::Relaxed), all, "still cached");
        visit(&mut cache, BLOCKS as u64, &mut out); // pushes out block 1, least recently used
        visit(&mut cache, 0, &mut out);
        assert_eq!(fetched.load(Ordering::Relaxed), all + BLOCK);
        visit(&mut cache, 1, &mut out);
        assert_eq!(fetched.load(Ordering::Relaxed), all + BLOCK * 2);
    }

    #[test]
    fn the_stream_reads_seeks_and_reports_its_size() {
        let (_, _, data) = cache(1000);
        let source = Counting {
            data: data.clone(),
            fetched: Arc::new(AtomicU64::new(0)),
        };
        let stream = stream(Box::new(source), 1000);
        unsafe {
            let mut position = 0;
            stream
                .Seek(990, STREAM_SEEK_SET, Some(&mut position))
                .unwrap();
            assert_eq!(position, 990);
            let mut out = [0u8; 20];
            let mut read = 0;
            let hr = stream.Read(out.as_mut_ptr() as *mut c_void, 20, Some(&mut read));
            assert_eq!((hr, read), (S_FALSE, 10), "short read at the end");
            assert_eq!(out[..10], data[990..]);
            assert!(stream.Seek(-1, STREAM_SEEK_SET, None).is_err());
            let mut stat = STATSTG::default();
            stream
                .Stat(&mut stat, windows::Win32::System::Com::STATFLAG_NONAME)
                .unwrap();
            assert_eq!(stat.cbSize, 1000);
        }
    }

    #[test]
    fn a_failed_fetch_fails_the_read() {
        let stream = stream(Box::new(Failing), 1000);
        let mut out = [0u8; 4];
        let hr = unsafe { stream.Read(out.as_mut_ptr() as *mut c_void, 4, None) };
        assert_eq!(hr, E_FAIL);
    }

    #[test]
    fn paths_match_their_own_root_only() {
        let roots = [
            (r"c:\mounts\dev".to_string(), "dev-id".to_string()),
            (r"c:\mounts\dev2".to_string(), "dev2-id".to_string()),
        ];
        assert_eq!(
            find_root(r"C:\Mounts\DEV2\a.png", &roots).as_deref(),
            Some("dev2-id")
        );
        assert_eq!(
            find_root(r"c:\mounts\dev\sub\a.png", &roots).as_deref(),
            Some("dev-id")
        );
        assert_eq!(find_root(r"c:\mounts\dev3\a.png", &roots), None);
        assert_eq!(find_root(r"c:\mounts\dev", &roots), None);
    }
}
