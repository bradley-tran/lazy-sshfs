//! Client tests against a fake in-process SFTP server over pipes.

use std::{
    collections::HashMap,
    io::{self, Write},
    thread,
};

use super::*;

#[derive(Clone, Default)]
struct FakeServer {
    files: HashMap<Vec<u8>, Vec<u8>>,
    dirs: HashMap<Vec<u8>, Vec<Vec<u8>>>,
    /// Entries per READDIR reply.
    dir_batch: usize,
    /// Cap on bytes per READ reply, to force short reads.
    short_read: Option<usize>,
    /// Hold READ replies and send each pair in reverse order.
    swap_read_pairs: bool,
    /// Hang up after this many requests.
    hang_up_after: Option<usize>,
    advertise_limits: Option<u64>,
}

impl FakeServer {
    fn with_file(mut self, path: &str, data: Vec<u8>) -> Self {
        self.files.insert(path.as_bytes().to_vec(), data);
        self
    }

    fn start(self) -> Sftp {
        let (client_read, mut server_write) = io::pipe().unwrap();
        let (mut server_read, client_write) = io::pipe().unwrap();
        thread::spawn(move || self.serve(&mut server_read, &mut server_write));
        Sftp::new(client_read, client_write).unwrap()
    }

    fn serve(self, r: &mut impl Read, w: &mut impl Write) {
        let mut send = |packet: PacketWriter| w.write_all(&packet.finish()).and_then(|_| w.flush());
        let Ok((FXP_INIT, _)) = read_packet(r) else {
            return;
        };
        let mut version = PacketWriter::new(FXP_VERSION);
        version.u32(3);
        if self.advertise_limits.is_some() {
            version.bytes(b"limits@openssh.com").bytes(b"1");
        }
        send(version).unwrap();

        let mut handles: HashMap<Vec<u8>, (Vec<u8>, usize)> = HashMap::new();
        let mut held_read: Option<PacketWriter> = None;
        let mut served = 0;
        while let Ok((packet_type, body)) = read_packet(r) {
            served += 1;
            if self.hang_up_after.is_some_and(|n| served > n) {
                return;
            }
            let mut req = PacketReader::new(&body);
            let id = req.u32().unwrap();
            let status = |code: u32| {
                let mut p = PacketWriter::new(FXP_STATUS);
                p.u32(id).u32(code).bytes(b"fake status").bytes(b"");
                p
            };
            let reply = match packet_type {
                FXP_EXTENDED => {
                    let mut p = PacketWriter::new(FXP_EXTENDED_REPLY);
                    p.u32(id)
                        .u64(256 * 1024)
                        .u64(self.advertise_limits.unwrap())
                        .u64(0)
                        .u64(0);
                    p
                }
                FXP_OPEN | FXP_OPENDIR => {
                    let path = req.bytes().unwrap().to_vec();
                    let exists = if packet_type == FXP_OPEN {
                        self.files.contains_key(&path)
                    } else {
                        self.dirs.contains_key(&path)
                    };
                    if exists {
                        // Binary, non-UTF-8 handle on purpose.
                        let handle = vec![0xC8, handles.len() as u8];
                        handles.insert(handle.clone(), (path, 0));
                        let mut p = PacketWriter::new(FXP_HANDLE);
                        p.u32(id).bytes(&handle);
                        p
                    } else {
                        status(FX_NO_SUCH_FILE)
                    }
                }
                FXP_READDIR => {
                    let handle = req.bytes().unwrap();
                    let (path, cursor) = handles.get_mut(handle).unwrap();
                    let names = &self.dirs[path.as_slice()];
                    if *cursor >= names.len() {
                        status(FX_EOF)
                    } else {
                        let batch = &names[*cursor..(*cursor + self.dir_batch).min(names.len())];
                        *cursor += batch.len();
                        let mut p = PacketWriter::new(FXP_NAME);
                        p.u32(id).u32(batch.len() as u32);
                        for name in batch {
                            p.bytes(name).bytes(b"longname").u32(0x4).u32(0o100644);
                        }
                        p
                    }
                }
                FXP_READ => {
                    let handle = req.bytes().unwrap();
                    let offset = req.u64().unwrap() as usize;
                    let len = req.u32().unwrap() as usize;
                    let data = &self.files[handles[handle].0.as_slice()];
                    if offset >= data.len() {
                        status(FX_EOF)
                    } else {
                        let len = len.min(self.short_read.unwrap_or(usize::MAX));
                        let mut p = PacketWriter::new(FXP_DATA);
                        p.u32(id)
                            .bytes(&data[offset..(offset + len).min(data.len())]);
                        if self.swap_read_pairs {
                            match held_read.take() {
                                None => {
                                    held_read = Some(p);
                                    continue;
                                }
                                Some(first) => {
                                    send(p).unwrap();
                                    first
                                }
                            }
                        } else {
                            p
                        }
                    }
                }
                FXP_CLOSE => {
                    handles.remove(req.bytes().unwrap());
                    status(FX_OK)
                }
                FXP_STAT => match self.files.get(req.bytes().unwrap()) {
                    Some(data) => {
                        let mut p = PacketWriter::new(FXP_ATTRS);
                        p.u32(id)
                            .u32(0x1 | 0x4)
                            .u64(data.len() as u64)
                            .u32(0o100644);
                        p
                    }
                    None => status(FX_NO_SUCH_FILE),
                },
                _ => status(8), // OP_UNSUPPORTED
            };
            if send(reply).is_err() {
                return;
            }
        }
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn collect_range(sftp: &Sftp, path: &str, range: Range<u64>, inflight: usize) -> Result<Vec<u8>> {
    let handle = sftp.open_read(path.as_bytes())?;
    let mut out = Vec::new();
    let result = sftp.read_range(&handle, range.clone(), inflight, |offset, data| {
        assert_eq!(
            offset,
            range.start + out.len() as u64,
            "data delivered out of order"
        );
        out.extend_from_slice(data);
        Ok(())
    });
    sftp.close(handle)?;
    result.map(|_| out)
}

#[test]
fn reads_a_range_with_replies_out_of_order() {
    let data = pattern(8 * DEFAULT_READ_LEN as usize);
    let sftp = FakeServer {
        swap_read_pairs: true,
        ..Default::default()
    }
    .with_file("/f", data.clone())
    .start();
    let got = collect_range(&sftp, "/f", 0..data.len() as u64, 4).unwrap();
    assert_eq!(got, data);
}

#[test]
fn fills_gaps_left_by_short_reads() {
    let data = pattern(3 * DEFAULT_READ_LEN as usize + 100);
    let sftp = FakeServer {
        short_read: Some(10_000),
        ..Default::default()
    }
    .with_file("/f", data.clone())
    .start();
    let got = collect_range(&sftp, "/f", 5..data.len() as u64, 8).unwrap();
    assert_eq!(got, data[5..]);
}

#[test]
fn file_shorter_than_range_is_an_error() {
    let sftp = FakeServer::default().with_file("/f", pattern(1000)).start();
    let err = collect_range(&sftp, "/f", 0..2000, 4).unwrap_err();
    assert!(matches!(err, Error::Protocol(_)), "{err}");
}

#[test]
fn uses_advertised_read_limit() {
    let sftp = FakeServer {
        advertise_limits: Some(64 * 1024),
        ..Default::default()
    }
    .start();
    assert_eq!(sftp.read_len(), 64 * 1024);
    let capped = FakeServer {
        advertise_limits: Some(1 << 30),
        ..Default::default()
    }
    .start();
    assert_eq!(capped.read_len(), MAX_READ_LEN);
}

#[test]
fn lists_a_directory_across_batches() {
    let mut names: Vec<Vec<u8>> = vec![b".".to_vec(), b"..".to_vec(), b"caf\xe9".to_vec()];
    names.extend((0..10).map(|i| format!("n{i}").into_bytes()));
    let mut server = FakeServer {
        dir_batch: 3,
        ..Default::default()
    };
    server.dirs.insert(b"/d".to_vec(), names);
    let sftp = server.start();

    let entries = sftp.read_dir(b"/d").unwrap();
    assert_eq!(entries.len(), 11);
    assert_eq!(entries[0].name, b"caf\xe9"); // Latin-1 name survives untouched
    assert_eq!(entries[0].attrs.file_type(), FileType::File);
}

#[test]
fn stat_many_answers_each_path() {
    let sftp = FakeServer::default()
        .with_file("/a", pattern(3))
        .with_file("/b", pattern(5))
        .start();
    let paths = ["/a", "/missing", "/b"].map(|p| p.as_bytes().to_vec());
    let results = sftp.stat_many(&paths);
    assert_eq!(results[0].as_ref().unwrap().size, Some(3));
    assert!(results[1].as_ref().unwrap_err().is_not_found());
    assert_eq!(results[2].as_ref().unwrap().size, Some(5));
}

#[test]
fn missing_file_is_not_found() {
    let sftp = FakeServer::default().start();
    assert!(sftp.open_read(b"/nope").unwrap_err().is_not_found());
}

#[test]
fn hang_up_fails_pending_and_later_requests() {
    let sftp = FakeServer {
        hang_up_after: Some(1),
        ..Default::default()
    }
    .with_file("/f", pattern(10))
    .start();
    let handle = sftp.open_read(b"/f").unwrap();
    assert!(matches!(
        sftp.read_at(&handle, 0, 10),
        Err(Error::Disconnected(_))
    ));
    assert!(matches!(sftp.open_read(b"/f"), Err(Error::Disconnected(_))));
    assert!(sftp.disconnected().is_some());
}
