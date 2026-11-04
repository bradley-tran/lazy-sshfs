//! Turning an image stream into a thumbnail bitmap with Windows' Imaging Component.
//!
//! A camera JPEG usually carries a small preview near its start, and using it reads only the
//! header. Without one big enough the whole image has to be read and decoded, within limits.

use std::{collections::HashSet, ffi::c_void, mem::size_of, path::Path, sync::OnceLock};

use windows::{
    Win32::{
        Foundation::{E_FAIL, E_OUTOFMEMORY},
        Graphics::{
            Gdi::{
                BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateDIBSection, DIB_RGB_COLORS, HBITMAP,
            },
            Imaging::{
                CLSID_WICImagingFactory, GUID_WICPixelFormat32bppBGRA,
                GUID_WICPixelFormat32bppPBGRA, IWICBitmapCodecInfo, IWICBitmapFrameDecode,
                IWICBitmapSource, IWICImagingFactory, WICBitmapCacheOnLoad,
                WICBitmapDitherTypeNone, WICBitmapInterpolationModeFant,
                WICBitmapPaletteTypeCustom, WICBitmapTransformFlipHorizontal,
                WICBitmapTransformFlipVertical, WICBitmapTransformOptions,
                WICBitmapTransformRotate0, WICBitmapTransformRotate90, WICBitmapTransformRotate180,
                WICBitmapTransformRotate270, WICComponentEnumerateDefault,
                WICDecodeMetadataCacheOnDemand, WICDecoder,
            },
        },
        System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IStream},
    },
    core::{IUnknown, Interface, PCWSTR, PROPVARIANT, Result, w},
};

use crate::thumbs_protocol::MAX_BYTES;

/// Images larger than this aren't decoded in full: a small file can expand enormously.
const MAX_PIXELS: u64 = 200_000_000;
/// Where JPEG and TIFF keep their orientation.
const ORIENTATION_QUERIES: [PCWSTR; 2] = [w!("/app1/ifd/{ushort=274}"), w!("/ifd/{ushort=274}")];

fn factory() -> Result<IWICImagingFactory> {
    unsafe { CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER) }
}

fn decoder_extensions() -> Result<HashSet<String>> {
    let mut extensions = HashSet::new();
    unsafe {
        let components = factory()?.CreateComponentEnumerator(
            WICDecoder.0 as u32,
            WICComponentEnumerateDefault.0 as u32,
        )?;
        loop {
            let mut next: [Option<IUnknown>; 1] = [None];
            let mut fetched = 0;
            let result = components.Next(&mut next, Some(&mut fetched));
            if result.is_err() || fetched == 0 {
                break;
            }
            let Some(Ok(info)) = next[0].take().map(|c| c.cast::<IWICBitmapCodecInfo>()) else {
                continue;
            };
            // Sized generously: asking for the length first needs a null pointer, which an
            // empty slice isn't.
            let mut text = [0u16; 1024];
            let mut len = 0;
            if info.GetFileExtensions(&mut text, &mut len).is_ok() {
                let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
                let text = String::from_utf16_lossy(&text[..end]);
                extensions.extend(text.split(',').map(|e| e.trim().to_lowercase()));
            }
        }
    }
    Ok(extensions)
}

/// Whether this machine has a decoder for the file's extension. Answered without asking the
/// server, so a folder of other files costs nothing.
pub fn can_decode(path: &Path) -> bool {
    static EXTENSIONS: OnceLock<HashSet<String>> = OnceLock::new();
    let extensions = EXTENSIONS.get_or_init(|| {
        decoder_extensions().unwrap_or_else(|e| {
            log!("!! listing image decoders: {e}");
            HashSet::new()
        })
    });
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| extensions.contains(&format!(".{}", e.to_lowercase())))
}

/// Undoes EXIF orientation 1-8. Orientations 5 and 7 mirror across a diagonal; WIC flips before
/// it rotates, which the pairings below account for.
fn transform_for(orientation: u16) -> WICBitmapTransformOptions {
    let combine = |a: WICBitmapTransformOptions, b: WICBitmapTransformOptions| {
        WICBitmapTransformOptions(a.0 | b.0)
    };
    match orientation {
        2 => WICBitmapTransformFlipHorizontal,
        3 => WICBitmapTransformRotate180,
        4 => WICBitmapTransformFlipVertical,
        5 => combine(
            WICBitmapTransformRotate270,
            WICBitmapTransformFlipHorizontal,
        ),
        6 => WICBitmapTransformRotate90,
        7 => combine(WICBitmapTransformRotate90, WICBitmapTransformFlipHorizontal),
        8 => WICBitmapTransformRotate270,
        _ => WICBitmapTransformRotate0,
    }
}

fn orientation(frame: &IWICBitmapFrameDecode) -> u16 {
    let Ok(reader) = (unsafe { frame.GetMetadataQueryReader() }) else {
        return 1;
    };
    ORIENTATION_QUERIES
        .iter()
        .find_map(|query| {
            let mut value = PROPVARIANT::default();
            unsafe { reader.GetMetadataByName(*query, &mut value) }.ok()?;
            u16::try_from(&value).ok()
        })
        .unwrap_or(1)
}

fn long_edge(source: &IWICBitmapSource) -> Result<u32> {
    let (mut width, mut height) = (0, 0);
    unsafe { source.GetSize(&mut width, &mut height)? };
    Ok(width.max(height))
}

/// A width and height whose long edge is at most `size`, never enlarging.
fn fitted(width: u32, height: u32, size: u32) -> (u32, u32) {
    let long = width.max(height).max(1);
    if long <= size {
        return (width.max(1), height.max(1));
    }
    let scale = |edge: u32| ((edge as u64 * size as u64 + long as u64 / 2) / long as u64).max(1);
    (scale(width) as u32, scale(height) as u32)
}

/// Scaled to fit `size`, upright, in the format Explorer takes.
fn render(
    factory: &IWICImagingFactory,
    source: &IWICBitmapSource,
    orientation: u16,
    size: u32,
) -> Result<HBITMAP> {
    unsafe {
        // Scaled premultiplied, or transparent pixels' hidden colours bleed into edges.
        let premultiplied = factory.CreateFormatConverter()?;
        premultiplied.Initialize(
            source,
            &GUID_WICPixelFormat32bppPBGRA,
            WICBitmapDitherTypeNone,
            None,
            0.0,
            WICBitmapPaletteTypeCustom,
        )?;
        let (mut width, mut height) = (0, 0);
        source.GetSize(&mut width, &mut height)?;
        let (width, height) = fitted(width, height, size);
        let scaler = factory.CreateBitmapScaler()?;
        scaler.Initialize(
            &premultiplied,
            width,
            height,
            WICBitmapInterpolationModeFant,
        )?;
        let straight = factory.CreateFormatConverter()?;
        straight.Initialize(
            &scaler,
            &GUID_WICPixelFormat32bppBGRA,
            WICBitmapDitherTypeNone,
            None,
            0.0,
            WICBitmapPaletteTypeCustom,
        )?;
        // In memory first: flipping reads rows out of order, and this also makes any failure to
        // read the source happen here rather than halfway through the bitmap.
        let loaded = factory.CreateBitmapFromSource(&straight, WICBitmapCacheOnLoad)?;
        let upright = factory.CreateBitmapFlipRotator()?;
        upright.Initialize(&loaded, transform_for(orientation))?;
        to_bitmap(&upright.cast()?)
    }
}

fn to_bitmap(source: &IWICBitmapSource) -> Result<HBITMAP> {
    let (mut width, mut height) = (0u32, 0u32);
    unsafe { source.GetSize(&mut width, &mut height)? };
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width as i32,
            biHeight: -(height as i32), // top-down
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    let stride = width
        .checked_mul(4)
        .ok_or(windows::core::Error::from(E_OUTOFMEMORY))?;
    let bytes = stride as usize * height as usize;
    let mut bits: *mut c_void = std::ptr::null_mut();
    unsafe {
        let bitmap = CreateDIBSection(None, &info, DIB_RGB_COLORS, &mut bits, None, 0)?;
        let pixels = std::slice::from_raw_parts_mut(bits as *mut u8, bytes);
        if let Err(e) = source.CopyPixels(std::ptr::null(), stride, pixels) {
            let _ = windows::Win32::Graphics::Gdi::DeleteObject(bitmap);
            return Err(e);
        }
        Ok(bitmap)
    }
}

/// A thumbnail whose long edge is at most `size`, from an image `length` bytes long.
pub fn thumbnail(stream: &IStream, length: u64, size: u32) -> Result<HBITMAP> {
    let factory = factory()?;
    let frame = unsafe {
        factory
            .CreateDecoderFromStream(stream, std::ptr::null(), WICDecodeMetadataCacheOnDemand)?
            .GetFrame(0)?
    };
    let orientation = orientation(&frame);
    let embedded = unsafe { frame.GetThumbnail() }.ok();
    if let Some(preview) = &embedded
        && long_edge(preview)? >= size
    {
        return render(&factory, preview, orientation, size);
    }
    let (mut width, mut height) = (0u32, 0u32);
    unsafe { frame.GetSize(&mut width, &mut height)? };
    let affordable = length <= MAX_BYTES && width as u64 * height as u64 <= MAX_PIXELS;
    let full = if affordable {
        render(&factory, &frame.cast()?, orientation, size)
    } else {
        Err(E_FAIL.into())
    };
    // A small preview beats no preview.
    match (full, embedded) {
        (Ok(bitmap), _) => Ok(bitmap),
        (Err(_), Some(preview)) => render(&factory, &preview, orientation, size),
        (Err(e), None) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };

    use windows::Win32::{
        Graphics::{
            Gdi::{BITMAP, DeleteObject, GetObjectW, HGDIOBJ},
            Imaging::{
                GUID_ContainerFormatJpeg, GUID_ContainerFormatPng, IWICBitmap,
                WICBitmapEncoderNoCache,
            },
        },
        System::Com::{COINIT_MULTITHREADED, CoInitializeEx, STATFLAG_NONAME, STATSTG},
        UI::Shell::SHCreateMemStream,
    };

    use super::*;
    use crate::remote::{stream, tests::Counting};

    /// Each test runs on its own thread, which COM needs telling about.
    fn com() {
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
            .ok()
            .unwrap();
    }

    fn memory_bitmap(width: u32, height: u32, pixel: impl Fn(u32, u32) -> u32) -> IWICBitmap {
        let mut pixels = Vec::with_capacity((width * height * 4) as usize);
        for y in 0..height {
            for x in 0..width {
                pixels.extend_from_slice(&pixel(x, y).to_le_bytes());
            }
        }
        unsafe {
            factory()
                .unwrap()
                .CreateBitmapFromMemory(
                    width,
                    height,
                    &GUID_WICPixelFormat32bppBGRA,
                    width * 4,
                    &pixels,
                )
                .unwrap()
        }
    }

    fn encode_bitmap(container: &windows::core::GUID, source: &IWICBitmap) -> Vec<u8> {
        let source: IWICBitmapSource = source.cast().unwrap();
        unsafe {
            let factory = factory().unwrap();
            let out = SHCreateMemStream(None).unwrap();
            let encoder = factory.CreateEncoder(container, std::ptr::null()).unwrap();
            encoder.Initialize(&out, WICBitmapEncoderNoCache).unwrap();
            let mut frame = None;
            encoder
                .CreateNewFrame(&mut frame, std::ptr::null_mut())
                .unwrap();
            let frame = frame.unwrap();
            frame.Initialize(None).unwrap();
            frame.WriteSource(&source, std::ptr::null()).unwrap();
            frame.Commit().unwrap();
            encoder.Commit().unwrap();
            read_all(&out)
        }
    }

    fn encode(container: &windows::core::GUID, width: u32, height: u32, pixel: u32) -> Vec<u8> {
        encode_bitmap(container, &memory_bitmap(width, height, |_, _| pixel))
    }

    fn read_all(stream: &IStream) -> Vec<u8> {
        unsafe {
            let mut stat = STATSTG::default();
            stream.Stat(&mut stat, STATFLAG_NONAME).unwrap();
            stream
                .Seek(0, windows::Win32::System::Com::STREAM_SEEK_SET, None)
                .unwrap();
            let mut data = vec![0u8; stat.cbSize as usize];
            let mut read = 0;
            stream
                .Read(
                    data.as_mut_ptr() as *mut c_void,
                    data.len() as u32,
                    Some(&mut read),
                )
                .ok()
                .unwrap();
            data.truncate(read as usize);
            data
        }
    }

    /// Width, height and pixels of a bitmap made by [thumbnail].
    fn pixels(bitmap: HBITMAP) -> (u32, u32, Vec<u32>) {
        unsafe {
            let mut info = BITMAP::default();
            let got = GetObjectW(
                HGDIOBJ(bitmap.0),
                size_of::<BITMAP>() as i32,
                Some(&mut info as *mut _ as *mut c_void),
            );
            assert!(got > 0);
            let (w, h) = (info.bmWidth as u32, info.bmHeight as u32);
            let bits = std::slice::from_raw_parts(info.bmBits as *const u32, (w * h) as usize);
            let copy = bits.to_vec();
            let _ = DeleteObject(HGDIOBJ(bitmap.0));
            (w, h, copy)
        }
    }

    /// Wraps `preview` (a JPEG) as an EXIF thumbnail, with an orientation, inside `main` (a
    /// JPEG), the way a camera writes it.
    fn with_exif(main: &[u8], preview: &[u8], orientation: u16) -> Vec<u8> {
        fn entry(out: &mut Vec<u8>, tag: u16, kind: u16, count: u32, value: u32) {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&value.to_le_bytes());
        }
        const SHORT: u16 = 3;
        const LONG: u16 = 4;
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II*\0");
        tiff.extend_from_slice(&8u32.to_le_bytes());
        // IFD0: the orientation.
        let ifd1 = 8 + 2 + 12 + 4;
        tiff.extend_from_slice(&1u16.to_le_bytes());
        entry(&mut tiff, 0x0112, SHORT, 1, orientation as u32);
        tiff.extend_from_slice(&(ifd1 as u32).to_le_bytes());
        // IFD1: where the preview is.
        let preview_at = ifd1 + 2 + 3 * 12 + 4;
        tiff.extend_from_slice(&3u16.to_le_bytes());
        entry(&mut tiff, 0x0103, SHORT, 1, 6); // JPEG compression
        entry(&mut tiff, 0x0201, LONG, 1, preview_at as u32);
        entry(&mut tiff, 0x0202, LONG, 1, preview.len() as u32);
        tiff.extend_from_slice(&0u32.to_le_bytes());
        tiff.extend_from_slice(preview);

        let mut out = vec![0xFF, 0xD8, 0xFF, 0xE1];
        out.extend_from_slice(&((2 + 6 + tiff.len()) as u16).to_be_bytes());
        out.extend_from_slice(b"Exif\0\0");
        out.extend_from_slice(&tiff);
        out.extend_from_slice(&main[2..]); // past the main image's SOI
        out
    }

    #[test]
    fn this_machine_decodes_the_common_formats() {
        com();
        for name in ["a.png", "a.JPG", "a.jpeg", "a.bmp", "a.gif", "a.tiff"] {
            assert!(can_decode(Path::new(name)), "{name}");
        }
        for name in ["a.txt", "a.rs", "a", "a.mp4", ".png.exe"] {
            assert!(!can_decode(Path::new(name)), "{name}");
        }
    }

    #[test]
    fn sizes_fit_without_enlarging() {
        assert_eq!(fitted(1000, 500, 256), (256, 128));
        assert_eq!(fitted(500, 1000, 256), (128, 256));
        assert_eq!(fitted(64, 32, 256), (64, 32));
        assert_eq!(fitted(10000, 1, 256), (256, 1));
        assert_eq!(fitted(0, 0, 256), (1, 1));
    }

    /// What each orientation means, from the EXIF definition of where row 0 and column 0 of the
    /// stored image belong: `stored` must come out looking like `upright`.
    #[test]
    fn every_orientation_comes_out_upright() {
        com();
        // Stored dimensions for an upright 3x2 image; rotated orientations store 2x3.
        const W: u32 = 3;
        const H: u32 = 2;
        let colour = |x: u32, y: u32| 0xFF00_0000 | (x + 1) << 16 | (y + 1) << 8;
        for orientation in 1..=8u16 {
            // Where an upright (x, y) is stored, per the EXIF definition.
            let stored_at = |x: u32, y: u32| match orientation {
                1 => (x, y),
                2 => (W - 1 - x, y),
                3 => (W - 1 - x, H - 1 - y),
                4 => (x, H - 1 - y),
                5 => (y, x),
                6 => (y, W - 1 - x),
                7 => (H - 1 - y, W - 1 - x),
                _ => (H - 1 - y, x),
            };
            let (sw, sh) = if orientation >= 5 { (H, W) } else { (W, H) };
            let mut image = vec![0u32; (sw * sh) as usize];
            for y in 0..H {
                for x in 0..W {
                    let (sx, sy) = stored_at(x, y);
                    image[(sy * sw + sx) as usize] = colour(x, y);
                }
            }
            let source = memory_bitmap(sw, sh, |x, y| image[(y * sw + x) as usize]);
            let factory = factory().unwrap();
            let bitmap = render(&factory, &source.cast().unwrap(), orientation, 256).unwrap();
            let (w, h, got) = pixels(bitmap);
            assert_eq!((w, h), (W, H), "orientation {orientation}");
            for y in 0..H {
                for x in 0..W {
                    assert_eq!(
                        got[(y * W + x) as usize],
                        colour(x, y),
                        "orientation {orientation} at ({x}, {y})"
                    );
                }
            }
        }
    }

    #[test]
    fn an_image_without_a_preview_is_decoded_and_scaled() {
        com();
        let png = encode(&GUID_ContainerFormatPng, 512, 256, 0xFF10_2030);
        let source = unsafe { SHCreateMemStream(Some(&png)) }.unwrap();
        let (w, h, got) = pixels(thumbnail(&source, png.len() as u64, 128).unwrap());
        assert_eq!((w, h), (128, 64));
        assert_eq!(got[got.len() / 2], 0xFF10_2030);
    }

    #[test]
    fn transparency_survives() {
        com();
        let png = encode(&GUID_ContainerFormatPng, 8, 8, 0x8010_2030);
        let source = unsafe { SHCreateMemStream(Some(&png)) }.unwrap();
        let (_, _, got) = pixels(thumbnail(&source, png.len() as u64, 8).unwrap());
        assert_eq!(got[0] >> 24, 0x80);
    }

    #[test]
    fn garbage_fails_cleanly() {
        com();
        let source = unsafe { SHCreateMemStream(Some(&[0x42; 4096])) }.unwrap();
        assert!(thumbnail(&source, 4096, 256).is_err());
        let empty = unsafe { SHCreateMemStream(Some(&[])) }.unwrap();
        assert!(thumbnail(&empty, 0, 256).is_err());
    }

    fn counted(data: Vec<u8>) -> (IStream, u64, Arc<AtomicU64>) {
        let fetched = Arc::new(AtomicU64::new(0));
        let length = data.len() as u64;
        let source = Counting {
            data,
            fetched: fetched.clone(),
        };
        (stream(Box::new(source), length), length, fetched)
    }

    /// The point of the lazy stream: a big file with a good preview costs about a block.
    #[test]
    fn a_big_preview_avoids_reading_the_image() {
        com();
        let preview = encode(&GUID_ContainerFormatJpeg, 256, 128, 0xFF00_00FF);
        // Noise doesn't compress, making the main image big.
        let noise = memory_bitmap(4000, 3000, |x, y| {
            let mixed = x.wrapping_mul(2_654_435_761) ^ y.wrapping_mul(2_246_822_519);
            0xFF00_0000 | (mixed ^ (mixed >> 13)) & 0xFF_FFFF
        });
        let main = encode_bitmap(&GUID_ContainerFormatJpeg, &noise);
        let file = with_exif(&main, &preview, 1);
        let (source, length, fetched) = counted(file);
        assert!(length > 4 << 20, "test image too small: {length}");

        let (w, h, got) = pixels(thumbnail(&source, length, 256).unwrap());
        assert_eq!((w, h), (256, 128));
        let [b, g, r, _] = got[got.len() / 2].to_le_bytes();
        assert!(b > 200 && g < 60 && r < 60, "not the preview: {r} {g} {b}");
        let read = fetched.load(Ordering::Relaxed);
        assert!(
            read < length / 4,
            "read {read} of {length} bytes to use a preview"
        );
    }

    #[test]
    fn a_small_preview_loses_to_the_real_image() {
        com();
        let preview = encode(&GUID_ContainerFormatJpeg, 32, 32, 0xFF00_00FF);
        let main = encode(&GUID_ContainerFormatJpeg, 512, 512, 0xFF00_FF00);
        let file = with_exif(&main, &preview, 1);
        let source = unsafe { SHCreateMemStream(Some(&file)) }.unwrap();
        let (w, _, got) = pixels(thumbnail(&source, file.len() as u64, 256).unwrap());
        assert_eq!(w, 256);
        let [_, g, r, _] = got[got.len() / 2].to_le_bytes();
        assert!(g > 200 && r < 60, "not the main image");
    }

    #[test]
    fn a_small_preview_is_used_when_the_image_is_too_big_to_read() {
        com();
        let preview = encode(&GUID_ContainerFormatJpeg, 32, 32, 0xFF00_00FF);
        let main = encode(&GUID_ContainerFormatJpeg, 512, 512, 0xFF00_FF00);
        let file = with_exif(&main, &preview, 1);
        let source = unsafe { SHCreateMemStream(Some(&file)) }.unwrap();
        // Claim to be past the budget, as a huge remote file would.
        let (w, _, got) = pixels(thumbnail(&source, MAX_BYTES + 1, 256).unwrap());
        assert_eq!(w, 32);
        let [b, g, _, _] = got[got.len() / 2].to_le_bytes();
        assert!(b > 200 && g < 60, "not the preview");
    }

    #[test]
    fn an_image_too_big_to_read_without_a_preview_fails() {
        com();
        let png = encode(&GUID_ContainerFormatPng, 64, 64, 0xFF10_2030);
        let source = unsafe { SHCreateMemStream(Some(&png)) }.unwrap();
        assert!(thumbnail(&source, MAX_BYTES + 1, 256).is_err());
    }

    #[test]
    fn exif_orientation_is_applied_to_files() {
        com();
        let preview = encode(&GUID_ContainerFormatJpeg, 256, 128, 0xFF00_00FF);
        let main = encode(&GUID_ContainerFormatJpeg, 512, 256, 0xFF00_FF00);
        let file = with_exif(&main, &preview, 6);
        let source = unsafe { SHCreateMemStream(Some(&file)) }.unwrap();
        let (w, h, _) = pixels(thumbnail(&source, file.len() as u64, 256).unwrap());
        assert_eq!((w, h), (128, 256), "rotated a quarter turn");
    }
}
