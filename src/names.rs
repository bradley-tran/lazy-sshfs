//! Which remote names Explorer can show as they are. Names it can't are skipped for now; M3
//! maps them instead.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejected {
    NotUtf8,
    InvalidChar(char),
    TrailingDotOrSpace,
    Reserved,
}

impl fmt::Display for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rejected::NotUtf8 => write!(f, "not valid UTF-8"),
            Rejected::InvalidChar(c) => write!(f, "contains {c:?}, which Windows forbids"),
            Rejected::TrailingDotOrSpace => write!(f, "ends with a dot or space"),
            Rejected::Reserved => write!(f, "is a reserved Windows device name"),
        }
    }
}

/// The name as Windows would show it, or why it can't be.
pub fn windows_name(name: &[u8]) -> Result<&str, Rejected> {
    let name = std::str::from_utf8(name).map_err(|_| Rejected::NotUtf8)?;
    if let Some(c) = name.chars().find(|&c| c < ' ' || "<>:\"/\\|?*".contains(c)) {
        return Err(Rejected::InvalidChar(c));
    }
    if name.ends_with(['.', ' ']) {
        return Err(Rejected::TrailingDotOrSpace);
    }
    // `CON`, `con.txt` and `NUL .tar` all name the device.
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let reserved = matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
    ) || stem.len() == 4
        && ["COM", "LPT"].contains(&stem[..3].to_ascii_uppercase().as_str())
        && stem.as_bytes()[3].is_ascii_digit();
    if reserved {
        return Err(Rejected::Reserved);
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_names_pass() {
        for name in [
            "README.md",
            ".bashrc",
            "café",
            "a b",
            "con2",
            "COMx",
            "LPT10",
            "console",
        ] {
            assert_eq!(windows_name(name.as_bytes()), Ok(name));
        }
    }

    #[test]
    fn rejects_what_windows_cannot_hold() {
        assert_eq!(windows_name(b"caf\xe9"), Err(Rejected::NotUtf8));
        assert_eq!(windows_name(b"a:b"), Err(Rejected::InvalidChar(':')));
        assert_eq!(
            windows_name(b"back\\slash"),
            Err(Rejected::InvalidChar('\\'))
        );
        assert_eq!(windows_name(b"tab\there"), Err(Rejected::InvalidChar('\t')));
        assert_eq!(windows_name(b"dots."), Err(Rejected::TrailingDotOrSpace));
        assert_eq!(windows_name(b"space "), Err(Rejected::TrailingDotOrSpace));
        assert_eq!(windows_name(b"CON"), Err(Rejected::Reserved));
        assert_eq!(windows_name(b"nul.txt"), Err(Rejected::Reserved));
        assert_eq!(windows_name(b"com1.tar.gz"), Err(Rejected::Reserved));
        assert_eq!(windows_name(b"Lpt9"), Err(Rejected::Reserved));
    }
}
