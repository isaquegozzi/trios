//! Zero-dependency PNG encoder (uncompressed zlib stored blocks + CRC32 + Adler32)
//! for exporting the TriOS 800x500 32-bit ARGB bare-metal linear framebuffer.

use std::fs;
use std::io;
use std::path::Path;

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + b as u32) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    (s2 << 16) | s1
}

fn push_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(payload);
    let crc = crc32(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Writes a 32-bit `0xAARRGGBB` (little-endian `[B, G, R, A]`) linear framebuffer as a valid RGB PNG.
pub fn write_argb_png(path: &Path, width: u32, height: u32, argb_bytes: &[u8]) -> io::Result<()> {
    let w = width as usize;
    let h = height as usize;
    let row_bytes = 1 + w * 3; // filter byte (0=None) + RGB24
    let mut raw = Vec::with_capacity(row_bytes * h);

    for y in 0..h {
        raw.push(0); // PNG filter type 0 (None)
        for x in 0..w {
            let off = (y * w + x) * 4;
            let b = argb_bytes[off];
            let g = argb_bytes[off + 1];
            let r = argb_bytes[off + 2];
            raw.push(r);
            raw.push(g);
            raw.push(b);
        }
    }

    // Wrap raw scanlines in valid RFC 1950 zlib stream with RFC 1951 stored blocks (max 65535B each)
    let mut zlib = Vec::with_capacity(raw.len() + 256);
    zlib.push(0x78); // CMF: deflate, 32K window
    zlib.push(0x01); // FLG: no dict, valid header checksum (0x7801 % 31 == 0)

    let mut pos = 0;
    while pos < raw.len() {
        let rem = raw.len() - pos;
        let block_len = rem.min(65535);
        let is_final = if pos + block_len >= raw.len() { 1u8 } else { 0u8 };
        zlib.push(is_final); // BFINAL | BTYPE=00 (stored)
        let len16 = block_len as u16;
        let nlen16 = !len16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&nlen16.to_le_bytes());
        zlib.extend_from_slice(&raw[pos..pos + block_len]);
        pos += block_len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 128);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]); // PNG signature

    // IHDR: width, height, bit_depth=8, color_type=2 (Truecolor RGB), compression=0, filter=0, interlace=0
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 2;
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, png)
}
