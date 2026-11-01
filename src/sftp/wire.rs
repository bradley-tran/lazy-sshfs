//! SFTP v3 wire encoding (draft-ietf-secsh-filexfer-02).

use super::Error;

pub const FXP_INIT: u8 = 1;
pub const FXP_VERSION: u8 = 2;
pub const FXP_OPEN: u8 = 3;
pub const FXP_CLOSE: u8 = 4;
pub const FXP_READ: u8 = 5;
pub const FXP_WRITE: u8 = 6;
pub const FXP_LSTAT: u8 = 7;
pub const FXP_FSETSTAT: u8 = 10;
pub const FXP_OPENDIR: u8 = 11;
pub const FXP_READDIR: u8 = 12;
pub const FXP_REMOVE: u8 = 13;
pub const FXP_MKDIR: u8 = 14;
pub const FXP_RMDIR: u8 = 15;
pub const FXP_REALPATH: u8 = 16;
pub const FXP_STAT: u8 = 17;
pub const FXP_RENAME: u8 = 18;
pub const FXP_READLINK: u8 = 19;
pub const FXP_STATUS: u8 = 101;
pub const FXP_HANDLE: u8 = 102;
pub const FXP_DATA: u8 = 103;
pub const FXP_NAME: u8 = 104;
pub const FXP_ATTRS: u8 = 105;
pub const FXP_EXTENDED: u8 = 200;
pub const FXP_EXTENDED_REPLY: u8 = 201;

pub const FX_OK: u32 = 0;
pub const FX_EOF: u32 = 1;
pub const FX_NO_SUCH_FILE: u32 = 2;
pub const FX_PERMISSION_DENIED: u32 = 3;

pub const FXF_READ: u32 = 0x1;
pub const FXF_WRITE: u32 = 0x2;
pub const FXF_CREAT: u32 = 0x8;
pub const FXF_EXCL: u32 = 0x20;

const ATTR_SIZE: u32 = 0x1;
const ATTR_UIDGID: u32 = 0x2;
const ATTR_PERMISSIONS: u32 = 0x4;
const ATTR_ACMODTIME: u32 = 0x8;
const ATTR_EXTENDED: u32 = 0x8000_0000;

/// Builds one packet: length prefix, type byte, then the fields.
pub struct PacketWriter(Vec<u8>);

impl PacketWriter {
    pub fn new(packet_type: u8) -> Self {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&[0, 0, 0, 0, packet_type]);
        Self(buf)
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.u32(v.len() as u32);
        self.0.extend_from_slice(v);
        self
    }

    pub fn finish(mut self) -> Vec<u8> {
        let len = (self.0.len() - 4) as u32;
        self.0[..4].copy_from_slice(&len.to_be_bytes());
        self.0
    }
}

/// Reads fields from a packet body, failing with [Error::Protocol] on truncation.
pub struct PacketReader<'a>(&'a [u8]);

impl<'a> PacketReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self(buf)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Protocol(format!(
                "packet truncated: wanted {n} bytes, {} left",
                self.0.len()
            )));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    File,
    Dir,
    Symlink,
    /// Sockets, FIFOs, devices.
    Other,
    /// The server sent no permissions.
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Attrs {
    pub size: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub permissions: Option<u32>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
}

impl Attrs {
    pub fn write(&self, w: &mut PacketWriter) {
        let mut flags = 0;
        if self.size.is_some() {
            flags |= ATTR_SIZE;
        }
        if self.uid.is_some() && self.gid.is_some() {
            flags |= ATTR_UIDGID;
        }
        if self.permissions.is_some() {
            flags |= ATTR_PERMISSIONS;
        }
        if self.atime.is_some() && self.mtime.is_some() {
            flags |= ATTR_ACMODTIME;
        }
        w.u32(flags);
        if let Some(v) = self.size {
            w.u64(v);
        }
        if flags & ATTR_UIDGID != 0 {
            w.u32(self.uid.unwrap()).u32(self.gid.unwrap());
        }
        if let Some(v) = self.permissions {
            w.u32(v);
        }
        if flags & ATTR_ACMODTIME != 0 {
            w.u32(self.atime.unwrap()).u32(self.mtime.unwrap());
        }
    }

    pub fn parse(r: &mut PacketReader) -> Result<Self, Error> {
        let flags = r.u32()?;
        let mut attrs = Attrs::default();
        if flags & ATTR_SIZE != 0 {
            attrs.size = Some(r.u64()?);
        }
        if flags & ATTR_UIDGID != 0 {
            attrs.uid = Some(r.u32()?);
            attrs.gid = Some(r.u32()?);
        }
        if flags & ATTR_PERMISSIONS != 0 {
            attrs.permissions = Some(r.u32()?);
        }
        if flags & ATTR_ACMODTIME != 0 {
            attrs.atime = Some(r.u32()?);
            attrs.mtime = Some(r.u32()?);
        }
        if flags & ATTR_EXTENDED != 0 {
            for _ in 0..r.u32()? {
                r.bytes()?;
                r.bytes()?;
            }
        }
        Ok(attrs)
    }

    pub fn file_type(&self) -> FileType {
        match self.permissions.map(|p| p & 0o170000) {
            None => FileType::Unknown,
            Some(0o100000) => FileType::File,
            Some(0o040000) => FileType::Dir,
            Some(0o120000) => FileType::Symlink,
            Some(_) => FileType::Other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_round_trip() {
        let mut w = PacketWriter::new(FXP_READ);
        w.u32(7).bytes(b"handle").u64(1 << 40).u32(32768);
        let packet = w.finish();

        assert_eq!(
            u32::from_be_bytes(packet[..4].try_into().unwrap()) as usize,
            packet.len() - 4
        );
        assert_eq!(packet[4], FXP_READ);
        let mut r = PacketReader::new(&packet[5..]);
        assert_eq!(r.u32().unwrap(), 7);
        assert_eq!(r.bytes().unwrap(), b"handle");
        assert_eq!(r.u64().unwrap(), 1 << 40);
        assert_eq!(r.u32().unwrap(), 32768);
        assert!(r.is_empty());
    }

    #[test]
    fn truncated_packet_is_an_error() {
        let mut r = PacketReader::new(&[0, 0, 0, 9, b'x']);
        assert!(matches!(r.bytes(), Err(Error::Protocol(_))));
    }

    #[test]
    fn attrs_with_every_field() {
        let mut w = PacketWriter::new(0);
        w.u32(ATTR_SIZE | ATTR_UIDGID | ATTR_PERMISSIONS | ATTR_ACMODTIME | ATTR_EXTENDED)
            .u64(1234)
            .u32(1000)
            .u32(100)
            .u32(0o100644)
            .u32(1)
            .u32(2)
            .u32(1)
            .bytes(b"name@example.com")
            .bytes(b"value");
        let packet = w.finish();
        let mut r = PacketReader::new(&packet[5..]);
        let attrs = Attrs::parse(&mut r).unwrap();

        assert!(r.is_empty());
        assert_eq!(attrs.size, Some(1234));
        assert_eq!((attrs.uid, attrs.gid), (Some(1000), Some(100)));
        assert_eq!((attrs.atime, attrs.mtime), (Some(1), Some(2)));
        assert_eq!(attrs.file_type(), FileType::File);
    }

    #[test]
    fn file_types_from_mode_bits() {
        let of = |mode| {
            Attrs {
                permissions: Some(mode),
                ..Default::default()
            }
            .file_type()
        };
        assert_eq!(of(0o040755), FileType::Dir);
        assert_eq!(of(0o120777), FileType::Symlink);
        assert_eq!(of(0o140755), FileType::Other); // socket
        assert_eq!(Attrs::default().file_type(), FileType::Unknown);
    }
}
