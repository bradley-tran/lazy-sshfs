//! Showing remote names in Explorer.
//!
//! Names Windows can't hold are mapped to similar-looking ones. The placeholder's identity
//! keeps the real remote name, so the mapping never has to be reversed; it only has to avoid
//! collisions.

use std::collections::HashSet;

/// Windows' forbidden characters, C0 controls and non-UTF-8 bytes map into the private use
/// area at U+F000 + the character (or byte). This is the scheme Cygwin and WSL use, so mapped
/// names look the same there. Characters land in U+F000..U+F07F and bytes in U+F080..U+F0FF.
fn private(c: u32) -> char {
    char::from_u32(0xF000 + c).expect("U+F000..U+F0FF are valid chars")
}

/// The name as Explorer shows it.
pub fn windows_name(name: &[u8]) -> String {
    let mut out = String::with_capacity(name.len());
    for chunk in name.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c < ' ' || "<>:\"\\|?*".contains(c) {
                out.push(private(c as u32));
            } else {
                out.push(c);
            }
        }
        for &b in chunk.invalid() {
            out.push(private(b as u32));
        }
    }
    // Windows silently drops a trailing dot or space.
    if out.ends_with(['.', ' ']) {
        let c = out.pop().unwrap();
        out.push(private(c as u32));
    }
    // `CON`, `con.txt` and `NUL .tar` all name a device; change the stem's last letter.
    let stem_len = out.find('.').unwrap_or(out.len());
    let stem = out[..stem_len].trim_end_matches(' ');
    if is_reserved(stem) {
        let last = stem.len() - 1;
        let c = out[last..].chars().next().unwrap();
        out.replace_range(last..last + 1, &private(c as u32).to_string());
    }
    out
}

fn is_reserved(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit()
}

/// Makes names unique the way Windows compares them, case-insensitively. The first of each
/// group keeps its name; the others become `name (2).ext`, `name (3).ext`, … avoiding every
/// name already in the list.
pub fn unique(names: &[String]) -> Vec<String> {
    let taken: HashSet<String> = names.iter().map(|n| n.to_uppercase()).collect();
    let mut used = HashSet::new();
    names
        .iter()
        .map(|name| {
            if used.insert(name.to_uppercase()) {
                return name.clone();
            }
            (2..)
                .map(|n| numbered(name, n))
                .find(|candidate| {
                    let key = candidate.to_uppercase();
                    !taken.contains(&key) && used.insert(key)
                })
                .unwrap()
        })
        .collect()
}

fn numbered(name: &str, n: usize) -> String {
    match name.rfind('.') {
        Some(dot) if dot > 0 => format!("{} ({n}){}", &name[..dot], &name[dot..]),
        _ => format!("{name} ({n})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_names_are_unchanged() {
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
            assert_eq!(windows_name(name.as_bytes()), name);
        }
    }

    #[test]
    fn maps_what_windows_cannot_hold() {
        assert_eq!(windows_name(b"a:b"), "a\u{F03A}b");
        assert_eq!(windows_name(b"what?*"), "what\u{F03F}\u{F02A}");
        assert_eq!(windows_name(b"back\\slash"), "back\u{F05C}slash");
        assert_eq!(windows_name(b"tab\there"), "tab\u{F009}here");
        assert_eq!(windows_name(b"caf\xe9"), "caf\u{F0E9}");
        assert_eq!(windows_name(b"dots.."), "dots.\u{F02E}");
        assert_eq!(windows_name(b"space "), "space\u{F020}");
    }

    #[test]
    fn maps_reserved_device_names() {
        assert_eq!(windows_name(b"CON"), "CO\u{F04E}");
        assert_eq!(windows_name(b"nul.txt"), "nu\u{F06C}.txt");
        assert_eq!(windows_name(b"com1.tar.gz"), "com\u{F031}.tar.gz");
        assert_eq!(windows_name(b"NUL .tar"), "NU\u{F04C} .tar");
    }

    #[test]
    fn mapping_never_merges_distinct_names() {
        // A literal U+F03A in a remote name looks just like a mapped ':'; `unique` keeps them
        // apart.
        let names: Vec<_> = [&b"a:b"[..], "a\u{F03A}b".as_bytes()]
            .iter()
            .map(|n| windows_name(n))
            .collect();
        let shown = unique(&names);
        assert_ne!(shown[0].to_uppercase(), shown[1].to_uppercase());
    }

    #[test]
    fn unique_numbers_case_collisions() {
        let names = ["README", "readme", "Readme.md", "README.MD", "readme (2)"].map(String::from);
        assert_eq!(
            unique(&names),
            [
                "README",
                "readme (3)",
                "Readme.md",
                "README (2).MD",
                "readme (2)"
            ]
        );
    }

    #[test]
    fn numbered_keeps_extensions_and_dotfiles() {
        assert_eq!(numbered("a.tar.gz", 2), "a.tar (2).gz");
        assert_eq!(numbered(".bashrc", 2), ".bashrc (2)");
        assert_eq!(numbered("Makefile", 3), "Makefile (3)");
    }
}
