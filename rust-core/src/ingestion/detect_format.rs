use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::source::IngestionError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InputFormat {
    Zip,
    ZipRecovered,
    GzipText,
    GzipTar,
    PlainText,
}

impl InputFormat {
    pub fn display_name(&self) -> &'static str {
        match self {
            InputFormat::Zip => "ZIP archive",
            InputFormat::ZipRecovered => "ZIP archive (partial recovery)",
            InputFormat::GzipText => "GZIP compressed text",
            InputFormat::GzipTar => "TAR.GZ archive",
            InputFormat::PlainText => "Plain text bugreport",
        }
    }
}

/// Detect input format strictly from magic bytes / content sniffing — never trusting file extension.
pub fn detect_format(path: &Path) -> Result<InputFormat, IngestionError> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 4];
    let n = file.read(&mut header)?;
    if n == 0 {
        return Err(IngestionError::EmptyFile);
    }

    // ZIP local file header (PK\x03\x04), empty archive (PK\x05\x06), or spanned (PK\x07\x08)
    if n >= 4
        && header[0] == 0x50
        && header[1] == 0x4B
        && matches!(
            (header[2], header[3]),
            (0x03, 0x04) | (0x05, 0x06) | (0x07, 0x08)
        )
    {
        return Ok(InputFormat::Zip);
    }

    // GZIP magic bytes: 1F 8B
    if n >= 2 && header[0] == 0x1F && header[1] == 0x8B {
        file.seek(SeekFrom::Start(0))?;
        let mut gz = flate2::read::GzDecoder::new(file);
        let mut probe = [0u8; 512];
        let read_bytes = read_up_to(&mut gz, &mut probe)?;
        if read_bytes >= 263 && &probe[257..262] == b"ustar" {
            return Ok(InputFormat::GzipTar);
        }
        return Ok(InputFormat::GzipText);
    }

    // Otherwise probe as plain text bugreport (check first 64 KiB)
    file.seek(SeekFrom::Start(0))?;
    let mut probe = vec![0u8; 64 * 1024];
    let read_bytes = read_up_to(&mut file, &mut probe)?;
    probe.truncate(read_bytes);

    if looks_like_bugreport_text(&probe) {
        return Ok(InputFormat::PlainText);
    }

    // Even if header is unusual, if it's mostly printable text, still attempt plain text parsing
    // rather than rejecting outright.
    let non_text = probe
        .iter()
        .filter(|&&b| b == 0 || (b < 0x09) || (b > 0x0D && b < 0x20))
        .count();
    if read_bytes > 0 && (non_text * 20) < read_bytes {
        return Ok(InputFormat::PlainText);
    }

    Err(IngestionError::UnsupportedFormat(
        "Unrecognized binary format (not ZIP, GZIP, or text bugreport)".into(),
    ))
}

fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if total > 0 {
                    break;
                }
                return Err(e);
            }
        }
    }
    Ok(total)
}

pub fn looks_like_bugreport_text(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    const MARKERS: &[&str] = &[
        "== dumpstate:",
        "------ SYSTEM LOG",
        "------ PROCESSES",
        "------ SYSTEM PROPERTIES",
        "------ DUMPSYS",
        "------ UPTIME",
        "------ MEMORY INFO",
        "Build fingerprint:",
        "[ro.build.",
        "dumpstate ",
    ];
    MARKERS.iter().any(|m| text.contains(m))
}
