//! Hydrated files go to the handler Windows normally uses for their type.
//!
//! This can't go through the shell: asking it about a file in a sync root comes straight back
//! here. Handlers differ in how they take a file (photos a stream, video an item), so all three
//! ways are tried. No handler is the normal case for most types, and gets the type's icon.

use std::path::Path;

use windows::{
    Win32::{
        Foundation::E_FAIL,
        Graphics::Gdi::HBITMAP,
        System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, STGM_READ, STGM_SHARE_DENY_NONE},
        UI::Shell::{
            ASSOCF_NONE, ASSOCSTR_SHELLEXTENSION, AssocQueryStringW, IInitializeWithItem,
            IShellItem, IThumbnailProvider,
            PropertiesSystem::{IInitializeWithFile, IInitializeWithStream},
            SHCreateItemFromParsingName, SHCreateStreamOnFileEx, WTS_ALPHATYPE,
        },
    },
    core::{GUID, HSTRING, Interface, PWSTR, Result, w},
};

/// The handler registered for a file extension, through the association API so ProgIDs and
/// perceived types are followed as the shell would.
fn handler_for(path: &Path) -> Option<GUID> {
    let extension = format!(".{}", path.extension()?.to_str()?);
    let mut buffer = [0u16; 64];
    let mut len = buffer.len() as u32;
    unsafe {
        AssocQueryStringW(
            ASSOCF_NONE,
            ASSOCSTR_SHELLEXTENSION,
            &HSTRING::from(extension),
            w!("{e357fccd-a995-4576-b01f-234630154e96}"), // IThumbnailProvider
            PWSTR(buffer.as_mut_ptr()),
            &mut len,
        )
    }
    .ok()
    .ok()?;
    let end = buffer.iter().position(|&c| c == 0)?;
    parse_clsid(&String::from_utf16_lossy(&buffer[..end]))
}

/// A `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` from the registry, which any program can write to.
/// Not `GUID::from`, which panics on a malformed one.
fn parse_clsid(text: &str) -> Option<GUID> {
    let hex = text.trim_matches(['{', '}']);
    let groups: Vec<_> = hex.split('-').map(str::len).collect();
    if groups != [8, 4, 4, 4, 12] {
        return None;
    }
    u128::from_str_radix(&hex.replace('-', ""), 16)
        .ok()
        .map(GUID::from_u128)
}

pub fn thumbnail(path: &Path, size: u32) -> Result<(HBITMAP, WTS_ALPHATYPE)> {
    let clsid = handler_for(path).ok_or(windows::core::Error::from(E_FAIL))?;
    let wide = HSTRING::from(path);
    unsafe {
        let provider: IThumbnailProvider = CoCreateInstance(&clsid, None, CLSCTX_INPROC_SERVER)?;
        if let Ok(init) = provider.cast::<IInitializeWithStream>() {
            let stream = SHCreateStreamOnFileEx(
                &wide,
                (STGM_READ | STGM_SHARE_DENY_NONE).0,
                0,
                false,
                None,
            )?;
            init.Initialize(&stream, STGM_READ.0)?;
        } else if let Ok(init) = provider.cast::<IInitializeWithItem>() {
            let item: IShellItem = SHCreateItemFromParsingName(&wide, None)?;
            init.Initialize(&item, STGM_READ.0)?;
        } else {
            provider
                .cast::<IInitializeWithFile>()?
                .Initialize(&wide, STGM_READ.0)?;
        }
        let mut bitmap = HBITMAP::default();
        let mut alpha = WTS_ALPHATYPE(0);
        provider.GetThumbnail(size, &mut bitmap, &mut alpha)?;
        Ok((bitmap, alpha))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clsids_parse_and_bad_ones_are_refused() {
        assert_eq!(
            parse_clsid("{e357fccd-a995-4576-b01f-234630154e96}"),
            Some(IThumbnailProvider::IID)
        );
        for bad in [
            "",
            "{}",
            "not a guid",
            "{e357fccd-a995-4576-b01f}",
            "{e357fccd-a995-4576-b01f-234630154e9z}",
            "{e357fccd-a995-4576-b01f-234630154e966}",
            "{+357fccd-a995-4576-b01f-234630154e96}a",
        ] {
            assert_eq!(parse_clsid(bad), None, "{bad}");
        }
    }

    #[test]
    fn common_types_resolve_as_the_shell_does() {
        assert!(handler_for(Path::new(r"C:\a.jpg")).is_some());
        assert!(handler_for(Path::new(r"C:\a.lazy-sshfs-unknown")).is_none());
        assert!(handler_for(Path::new(r"C:\no-extension")).is_none());
    }
}
