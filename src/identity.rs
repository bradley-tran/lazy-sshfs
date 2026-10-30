//! What each placeholder remembers about its remote file: the "file identity" blob Windows
//! stores with it and hands back in every callback.

use cloud_filter::placeholder_create_info::PlaceholderCreateInfo;

const FORMAT: u8 = 2;
const HEADER: usize = 1 + 8 + 8 + 1;
/// Windows' limit on the blob (`CF_PLACEHOLDER_MAX_FILE_IDENTITY_LENGTH`).
const MAX_BLOB: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Path below the mount's remote root, `/`-separated, no leading slash.
    pub path: Vec<u8>,
    /// Size and mtime when the placeholder was made, to notice remote changes later.
    pub size: u64,
    pub mtime: u64,
    /// Symlinked folders on the way here; bounds how deep a symlink loop can be followed.
    pub links: u8,
}

impl Identity {
    /// `None` if the path is too long to fit in a placeholder.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if HEADER + self.path.len() > MAX_BLOB {
            return None;
        }
        let mut blob = Vec::with_capacity(HEADER + self.path.len());
        blob.push(FORMAT);
        blob.extend_from_slice(&self.size.to_le_bytes());
        blob.extend_from_slice(&self.mtime.to_le_bytes());
        blob.push(self.links);
        blob.extend_from_slice(&self.path);
        Some(blob)
    }

    pub fn decode(blob: &[u8]) -> Option<Self> {
        if blob.len() < HEADER || blob[0] != FORMAT {
            return None;
        }
        Some(Identity {
            size: u64::from_le_bytes(blob[1..9].try_into().unwrap()),
            mtime: u64::from_le_bytes(blob[9..17].try_into().unwrap()),
            links: blob[17],
            path: blob[HEADER..].to_vec(),
        })
    }

    /// The identity of `name` inside this directory. `via_link`: it is a symlinked folder.
    pub fn child(&self, name: &[u8], size: u64, mtime: u64, via_link: bool) -> Identity {
        let mut path = self.path.clone();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(name);
        Identity {
            path,
            size,
            mtime,
            links: self.links.saturating_add(via_link as u8),
        }
    }

    /// The mount root, which is not a placeholder and has no blob.
    pub fn root() -> Identity {
        Identity {
            path: Vec::new(),
            size: 0,
            mtime: 0,
            links: 0,
        }
    }

    pub fn attach(&self, info: PlaceholderCreateInfo) -> Option<PlaceholderCreateInfo> {
        Some(info.blob(self.encode()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let id = Identity {
            path: b"a/caf\xe9".to_vec(),
            size: 1 << 40,
            mtime: 1_767_225_600,
            links: 3,
        };
        assert_eq!(Identity::decode(&id.encode().unwrap()), Some(id));
    }

    #[test]
    fn rejects_foreign_blobs() {
        assert_eq!(Identity::decode(b""), None);
        assert_eq!(Identity::decode(b"docs/notes.md-but-long-enough"), None);
    }

    #[test]
    fn too_long_paths_do_not_encode() {
        let id = Identity {
            path: vec![b'x'; MAX_BLOB],
            size: 0,
            mtime: 0,
            links: 0,
        };
        assert_eq!(id.encode(), None);
    }

    #[test]
    fn children_join_with_slashes() {
        let dir = Identity::root().child(b"docs", 0, 0, true);
        assert_eq!((dir.path.as_slice(), dir.links), (&b"docs"[..], 1));
        let file = dir.child(b"notes.md", 5, 6, false);
        assert_eq!(
            (file.path.as_slice(), file.links),
            (&b"docs/notes.md"[..], 1)
        );
    }
}
