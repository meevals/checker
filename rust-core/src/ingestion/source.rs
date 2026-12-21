use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use thiserror::Error;
use zip::ZipArchive;

use super::detect_format::{detect_format, InputFormat};

const STREAM_BUF_SIZE: usize = 64 * 1024;
const MAX_FS_FILE_CACHE_BYTES: usize = 2 * 1024 * 1024;
const MAX_EXTRA_TEXT_ENTRY_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum IngestionError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Empty input file")]
    EmptyFile,
    #[error("Unsupported format: {0}")]
    UnsupportedFormat(String),
    #[error("ZIP archive error: {0}")]
    Zip(String),
    #[error("No readable text entry found in archive")]
    MissingBugreportText,
}

/// Unified streaming abstraction over ZIP, recovered broken ZIP, GZIP, TAR.GZ, and plain-text files.
pub trait BugreportSource {
    fn format(&self) -> InputFormat;
    fn file_size_bytes(&self) -> u64;
    fn has_fs_snapshot(&self) -> bool;
    fn main_entry_name(&self) -> String;
    fn ingestion_warnings(&self) -> &[String];
    fn fs_entry_paths(&self) -> &[String];

    /// Stream the primary text entry line-by-line without loading the whole file into memory.
    /// Callback receives `(line, 1_based_line_number, bytes_read)`.
    fn stream_main_text(
        &mut self,
        on_line: &mut dyn FnMut(&str, u64, u64),
    ) -> Result<u64, IngestionError>;

    /// Stream additional text-like entries inside an archive (e.g. configs, logs, json, FS/ files)
    /// for custom rule & artifact scanning. Callback receives `(entry_name, 1_based_line_number, line)`.
    fn stream_extra_text_entries(
        &mut self,
        _on_line: &mut dyn FnMut(&str, u64, &str),
    ) -> Result<(), IngestionError> {
        Ok(())
    }

    /// Read a specific relative path under `FS/` (e.g. `proc/mounts` or `FS/proc/mounts`),
    /// bounded by `max_bytes`.
    fn read_fs_file(
        &mut self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Option<String>, IngestionError>;

    /// Stream a window of lines `[target_line - radius ..= target_line + radius]` from `entry_name`
    /// for the jump-to-line viewer without loading the full file into memory.
    fn read_lines_window(
        &mut self,
        entry_name: &str,
        target_line: u64,
        radius: u64,
    ) -> Result<Vec<(u64, String)>, IngestionError>;
}

pub fn open_source(path: &Path) -> Result<Box<dyn BugreportSource>, IngestionError> {
    let format = detect_format(path)?;
    match format {
        InputFormat::Zip | InputFormat::ZipRecovered => Ok(Box::new(ZipSource::open(path)?)),
        InputFormat::PlainText => Ok(Box::new(PlainTextSource::open(path)?)),
        InputFormat::GzipText => Ok(Box::new(GzipTextSource::open(path)?)),
        InputFormat::GzipTar => Ok(Box::new(GzipTarSource::open(path)?)),
    }
}

fn normalize_fs_path(path: &str) -> String {
    let trimmed = path.trim_start_matches("./").trim_start_matches('/');
    if let Some(pos) = trimmed.find("/FS/") {
        trimmed[pos + 4..].to_string()
    } else if let Some(stripped) = trimmed.strip_prefix("FS/") {
        stripped.to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_main_bugreport_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    if base.starts_with("bugreport-") && base.ends_with(".txt") {
        return true;
    }
    if base == "bugreport.txt" || base == "dumpstate.txt" {
        return true;
    }
    false
}

fn is_scannable_text_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with('/') {
        return false;
    }
    const TEXT_EXTS: &[&str] = &[
        ".txt", ".log", ".json", ".xml", ".cfg", ".conf", ".ini", ".prop", ".sh", ".rc", ".csv",
        ".yaml", ".yml", ".md",
    ];
    TEXT_EXTS.iter().any(|ext| lower.ends_with(ext))
        || lower.ends_with("mounts")
        || lower.ends_with("mountinfo")
        || lower.ends_with("cmdline")
        || lower.ends_with("last_log")
        || lower.ends_with("last_kmsg")
}

/// Helper to stream lines from any `BufRead` using a single reusable buffer (zero per-line allocation).
fn stream_lines_reusing_buf<R: BufRead>(
    mut reader: R,
    on_line: &mut dyn FnMut(&str, u64, u64),
) -> Result<u64, IngestionError> {
    let mut line_buf = Vec::with_capacity(4096);
    let mut line_num: u64 = 0;
    let mut bytes_read: u64 = 0;
    loop {
        line_buf.clear();
        let n = reader.read_until(b'\n', &mut line_buf)?;
        if n == 0 {
            break;
        }
        bytes_read += n as u64;
        line_num += 1;
        while matches!(line_buf.last(), Some(b'\n' | b'\r')) {
            line_buf.pop();
        }
        let line = String::from_utf8_lossy(&line_buf);
        on_line(&line, line_num, bytes_read);
    }
    Ok(line_num)
}

fn collect_window<R: BufRead>(
    mut reader: R,
    target_line: u64,
    radius: u64,
) -> Result<Vec<(u64, String)>, IngestionError> {
    let start = target_line.saturating_sub(radius).max(1);
    let end = target_line.saturating_add(radius);
    let mut out = Vec::new();
    let mut line_buf = Vec::with_capacity(4096);
    let mut line_num: u64 = 0;

    loop {
        line_buf.clear();
        let n = reader.read_until(b'\n', &mut line_buf)?;
        if n == 0 {
            break;
        }
        line_num += 1;
        if line_num > end {
            break;
        }
        if line_num >= start {
            while matches!(line_buf.last(), Some(b'\n' | b'\r')) {
                line_buf.pop();
            }
            out.push((line_num, String::from_utf8_lossy(&line_buf).into_owned()));
        }
    }
    Ok(out)
}

// ============================================================================
// PlainTextSource
// ============================================================================

pub struct PlainTextSource {
    path: PathBuf,
    display_name: String,
    file_size: u64,
    warnings: Vec<String>,
}

impl PlainTextSource {
    pub fn open(path: &Path) -> Result<Self, IngestionError> {
        let meta = std::fs::metadata(path)?;
        let display_name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "input.txt".into());
        Ok(Self {
            path: path.to_path_buf(),
            display_name,
            file_size: meta.len(),
            warnings: vec![
                "Plain text input: no FS/ snapshot directory present; filesystem-dependent checks will be marked Unsupported.".into(),
            ],
        })
    }
}

impl BugreportSource for PlainTextSource {
    fn format(&self) -> InputFormat {
        InputFormat::PlainText
    }
    fn file_size_bytes(&self) -> u64 {
        self.file_size
    }
    fn has_fs_snapshot(&self) -> bool {
        false
    }
    fn main_entry_name(&self) -> String {
        self.display_name.clone()
    }
    fn ingestion_warnings(&self) -> &[String] {
        &self.warnings
    }
    fn fs_entry_paths(&self) -> &[String] {
        &[]
    }
    fn stream_main_text(
        &mut self,
        on_line: &mut dyn FnMut(&str, u64, u64),
    ) -> Result<u64, IngestionError> {
        let file = File::open(&self.path)?;
        let reader = BufReader::with_capacity(STREAM_BUF_SIZE, file);
        stream_lines_reusing_buf(reader, on_line)
    }
    fn read_fs_file(
        &mut self,
        _rel_path: &str,
        _max_bytes: usize,
    ) -> Result<Option<String>, IngestionError> {
        Ok(None)
    }
    fn read_lines_window(
        &mut self,
        _entry_name: &str,
        target_line: u64,
        radius: u64,
    ) -> Result<Vec<(u64, String)>, IngestionError> {
        let file = File::open(&self.path)?;
        let reader = BufReader::with_capacity(STREAM_BUF_SIZE, file);
        collect_window(reader, target_line, radius)
    }
}

// ============================================================================
// GzipTextSource
// ============================================================================

pub struct GzipTextSource {
    path: PathBuf,
    display_name: String,
    file_size: u64,
    warnings: Vec<String>,
}

impl GzipTextSource {
    pub fn open(path: &Path) -> Result<Self, IngestionError> {
        let meta = std::fs::metadata(path)?;
        let display_name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "input.gz".into());
        Ok(Self {
            path: path.to_path_buf(),
            display_name,
            file_size: meta.len(),
            warnings: vec![
                "GZIP text input: no FS/ snapshot directory present; filesystem-dependent checks will be marked Unsupported.".into(),
            ],
        })
    }
}

impl BugreportSource for GzipTextSource {
    fn format(&self) -> InputFormat {
        InputFormat::GzipText
    }
    fn file_size_bytes(&self) -> u64 {
        self.file_size
    }
    fn has_fs_snapshot(&self) -> bool {
        false
    }
    fn main_entry_name(&self) -> String {
        self.display_name.clone()
    }
    fn ingestion_warnings(&self) -> &[String] {
        &self.warnings
    }
    fn fs_entry_paths(&self) -> &[String] {
        &[]
    }
    fn stream_main_text(
        &mut self,
        on_line: &mut dyn FnMut(&str, u64, u64),
    ) -> Result<u64, IngestionError> {
        let file = File::open(&self.path)?;
        let gz = GzDecoder::new(BufReader::with_capacity(STREAM_BUF_SIZE, file));
        let reader = BufReader::with_capacity(STREAM_BUF_SIZE, gz);
        stream_lines_reusing_buf(reader, on_line)
    }
    fn read_fs_file(
        &mut self,
        _rel_path: &str,
        _max_bytes: usize,
    ) -> Result<Option<String>, IngestionError> {
        Ok(None)
    }
    fn read_lines_window(
        &mut self,
        _entry_name: &str,
        target_line: u64,
        radius: u64,
    ) -> Result<Vec<(u64, String)>, IngestionError> {
        let file = File::open(&self.path)?;
        let gz = GzDecoder::new(BufReader::with_capacity(STREAM_BUF_SIZE, file));
        let reader = BufReader::with_capacity(STREAM_BUF_SIZE, gz);
        collect_window(reader, target_line, radius)
    }
}

// ============================================================================
// ZipSource (standard streaming + broken/truncated ZIP local-header recovery)
// ============================================================================

pub struct ZipSource {
    path: PathBuf,
    file_size: u64,
    format: InputFormat,
    main_entry_name: Option<String>,
    extra_text_entries: Vec<String>,
    fs_entries: Vec<String>,
    recovered_fs_cache: HashMap<String, String>,
    warnings: Vec<String>,
    temp_nested_path: Option<PathBuf>,
}

impl Drop for ZipSource {
    fn drop(&mut self) {
        if let Some(ref p) = self.temp_nested_path {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl ZipSource {
    pub fn open(path: &Path) -> Result<Self, IngestionError> {
        let meta = std::fs::metadata(path)?;
        let file = File::open(path)?;

        match ZipArchive::new(file) {
            Ok(mut archive) => {
                let mut main_entry: Option<(String, u64)> = None;
                let mut fallback_txt: Option<(String, u64)> = None;
                let mut nested_bugreport_zip: Option<(String, u64)> = None;
                let mut fs_entries = Vec::new();
                let mut all_text_entries = Vec::new();
                let mut warnings = Vec::new();

                for i in 0..archive.len() {
                    match archive.by_index_raw(i) {
                        Ok(entry) => {
                            let name = entry.name().to_string();
                            let size = entry.size();
                            if name.ends_with('/') {
                                continue;
                            }
                            let lower_base = name.rsplit('/').next().unwrap_or(&name).to_ascii_lowercase();
                            if lower_base.starts_with("bugreport") && lower_base.ends_with(".zip") {
                                if nested_bugreport_zip.as_ref().map(|(_, s)| size > *s).unwrap_or(true) {
                                    nested_bugreport_zip = Some((name.clone(), size));
                                }
                            }
                            if name.starts_with("FS/") || name.contains("/FS/") {
                                fs_entries.push(name.clone());
                            }
                            if is_main_bugreport_entry(&name) {
                                if main_entry.as_ref().map(|(_, s)| size > *s).unwrap_or(true) {
                                    main_entry = Some((name.clone(), size));
                                }
                            } else if is_scannable_text_entry(&name) {
                                if fallback_txt.as_ref().map(|(_, s)| size > *s).unwrap_or(true) {
                                    fallback_txt = Some((name.clone(), size));
                                }
                            }
                            if is_scannable_text_entry(&name) && size <= MAX_EXTRA_TEXT_ENTRY_BYTES {
                                all_text_entries.push(name);
                            }
                        }
                        Err(e) => {
                            warnings.push(format!("Skipped unreadable ZIP entry #{i}: {e}"));
                        }
                    }
                }

                // Auto-unwrap nested Xiaomi/HyperOS bugreport-*.zip (streaming to a temp file on disk, never RAM!)
                if main_entry.is_none() && fs_entries.is_empty() {
                    if let Some((nested_name, _)) = nested_bugreport_zip {
                        if let Ok(mut inner_entry) = archive.by_name(&nested_name) {
                            let temp_dir = path.parent().unwrap_or_else(|| Path::new("/tmp"));
                            let nested_path = temp_dir.join(format!(
                                ".nested_bugreport_{}.zip",
                                std::process::id()
                            ));
                            if let Ok(mut out_f) = File::create(&nested_path) {
                                if std::io::copy(&mut inner_entry, &mut out_f).is_ok() {
                                    drop(out_f);
                                    if let Ok(mut inner_src) = ZipSource::open(&nested_path) {
                                        inner_src.temp_nested_path = Some(nested_path);
                                        return Ok(inner_src);
                                    }
                                }
                                let _ = std::fs::remove_file(&nested_path);
                            }
                        }
                    }
                }

                let chosen_main = main_entry.or(fallback_txt).map(|(n, _)| n);
                let extra_text_entries: Vec<String> = all_text_entries
                    .into_iter()
                    .filter(|n| chosen_main.as_deref() != Some(n.as_str()))
                    .take(256)
                    .collect();

                if chosen_main.is_none() && fs_entries.is_empty() {
                    warnings.push(
                        "No primary text entry found in ZIP; archive may contain only binary files.".into(),
                    );
                }

                Ok(Self {
                    path: path.to_path_buf(),
                    file_size: meta.len(),
                    format: InputFormat::Zip,
                    main_entry_name: chosen_main,
                    extra_text_entries,
                    fs_entries,
                    recovered_fs_cache: HashMap::new(),
                    warnings,
                    temp_nested_path: None,
                })
            }
            Err(zip_err) => {
                let mut warnings = vec![format!(
                    "ZIP central directory unreadable ({zip_err}); using streaming local-header partial recovery."
                )];
                let mut fs_entries = Vec::new();
                let mut main_entry_name: Option<String> = None;
                let mut recovered_fs_cache = HashMap::new();

                let f = File::open(path)?;
                let mut reader = BufReader::with_capacity(STREAM_BUF_SIZE, f);
                let mut recovered_count = 0usize;

                loop {
                    match zip::read::read_zipfile_from_stream(&mut reader) {
                        Ok(Some(mut entry)) => {
                            recovered_count += 1;
                            let name = entry.name().to_string();
                            if name.starts_with("FS/") && !name.ends_with('/') {
                                let norm = normalize_fs_path(&name);
                                fs_entries.push(name.clone());
                                if is_interesting_fs_file(&norm) {
                                    let mut buf = Vec::new();
                                    let mut limited = entry.take(MAX_FS_FILE_CACHE_BYTES as u64);
                                    if limited.read_to_end(&mut buf).is_ok() {
                                        recovered_fs_cache.insert(
                                            norm,
                                            String::from_utf8_lossy(&buf).into_owned(),
                                        );
                                    }
                                } else {
                                    let _ = std::io::copy(&mut entry, &mut std::io::sink());
                                }
                            } else if is_main_bugreport_entry(&name)
                                || (main_entry_name.is_none() && is_scannable_text_entry(&name))
                            {
                                main_entry_name = Some(name);
                                let _ = std::io::copy(&mut entry, &mut std::io::sink());
                            } else {
                                let _ = std::io::copy(&mut entry, &mut std::io::sink());
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            warnings.push(format!(
                                "Recovery stopped after {recovered_count} readable entries due to archive corruption/truncation: {e}"
                            ));
                            break;
                        }
                    }
                }

                if main_entry_name.is_none() && fs_entries.is_empty() {
                    return Err(IngestionError::Zip(format!(
                        "Archive completely unreadable: {zip_err}"
                    )));
                }

                Ok(Self {
                    path: path.to_path_buf(),
                    file_size: meta.len(),
                    format: InputFormat::ZipRecovered,
                    main_entry_name,
                    extra_text_entries: Vec::new(),
                    fs_entries,
                    recovered_fs_cache,
                    warnings,
                    temp_nested_path: None,
                })
            }
        }
    }
}

fn is_interesting_fs_file(norm_path: &str) -> bool {
    matches!(
        norm_path,
        "proc/mounts"
            | "proc/self/mountinfo"
            | "proc/1/mountinfo"
            | "proc/cmdline"
            | "proc/version"
            | "cache/recovery/last_log"
            | "cache/recovery/last_kmsg"
    ) || norm_path.ends_with("/mountinfo")
}

impl BugreportSource for ZipSource {
    fn format(&self) -> InputFormat {
        self.format
    }
    fn file_size_bytes(&self) -> u64 {
        self.file_size
    }
    fn has_fs_snapshot(&self) -> bool {
        !self.fs_entries.is_empty()
    }
    fn main_entry_name(&self) -> String {
        self.main_entry_name
            .clone()
            .unwrap_or_else(|| "archive".into())
    }
    fn ingestion_warnings(&self) -> &[String] {
        &self.warnings
    }
    fn fs_entry_paths(&self) -> &[String] {
        &self.fs_entries
    }

    fn stream_main_text(
        &mut self,
        on_line: &mut dyn FnMut(&str, u64, u64),
    ) -> Result<u64, IngestionError> {
        let Some(ref target_name) = self.main_entry_name.clone() else {
            return Ok(0);
        };

        if self.format == InputFormat::Zip {
            let file = File::open(&self.path)?;
            let mut archive =
                ZipArchive::new(file).map_err(|e| IngestionError::Zip(e.to_string()))?;
            let entry = archive
                .by_name(target_name)
                .map_err(|e| IngestionError::Zip(e.to_string()))?;
            let reader = BufReader::with_capacity(STREAM_BUF_SIZE, entry);
            return stream_lines_reusing_buf(reader, on_line);
        }

        let file = File::open(&self.path)?;
        let mut reader = BufReader::with_capacity(STREAM_BUF_SIZE, file);
        loop {
            match zip::read::read_zipfile_from_stream(&mut reader) {
                Ok(Some(mut entry)) => {
                    if entry.name() == target_name {
                        let buf_reader = BufReader::with_capacity(STREAM_BUF_SIZE, entry);
                        return match stream_lines_reusing_buf(buf_reader, on_line) {
                            Ok(lines) => Ok(lines),
                            Err(IngestionError::Io(e)) => {
                                self.warnings.push(format!(
                                    "Primary text entry truncated during streaming recovery: {e}"
                                ));
                                Ok(0)
                            }
                            Err(other) => Err(other),
                        };
                    } else {
                        let _ = std::io::copy(&mut entry, &mut std::io::sink());
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    self.warnings.push(format!(
                        "Truncated while seeking primary text entry: {e}"
                    ));
                    break;
                }
            }
        }
        Ok(0)
    }

    fn stream_extra_text_entries(
        &mut self,
        on_line: &mut dyn FnMut(&str, u64, &str),
    ) -> Result<(), IngestionError> {
        if self.format != InputFormat::Zip || self.extra_text_entries.is_empty() {
            return Ok(());
        }
        let file = File::open(&self.path)?;
        let mut archive =
            ZipArchive::new(file).map_err(|e| IngestionError::Zip(e.to_string()))?;
        let entries = self.extra_text_entries.clone();
        for name in entries {
            if let Ok(entry) = archive.by_name(&name) {
                let reader = BufReader::with_capacity(STREAM_BUF_SIZE, entry);
                let _ = stream_lines_reusing_buf(reader, &mut |line, line_num, _| {
                    on_line(&name, line_num, line);
                });
            }
        }
        Ok(())
    }

    fn read_fs_file(
        &mut self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Option<String>, IngestionError> {
        let norm = normalize_fs_path(rel_path);

        if self.format == InputFormat::ZipRecovered {
            return Ok(self.recovered_fs_cache.get(&norm).cloned());
        }

        let target = self
            .fs_entries
            .iter()
            .find(|p| normalize_fs_path(p) == norm)
            .cloned();

        let Some(entry_name) = target else {
            return Ok(None);
        };

        let file = File::open(&self.path)?;
        let mut archive =
            ZipArchive::new(file).map_err(|e| IngestionError::Zip(e.to_string()))?;
        let entry = match archive.by_name(&entry_name) {
            Ok(e) => e,
            Err(e) => {
                self.warnings
                    .push(format!("Could not read FS entry {entry_name}: {e}"));
                return Ok(None);
            }
        };
        let mut buf = Vec::new();
        entry.take(max_bytes as u64).read_to_end(&mut buf)?;
        Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
    }

    fn read_lines_window(
        &mut self,
        entry_name: &str,
        target_line: u64,
        radius: u64,
    ) -> Result<Vec<(u64, String)>, IngestionError> {
        let target = if entry_name.is_empty() {
            self.main_entry_name()
        } else {
            entry_name.to_string()
        };

        if self.format == InputFormat::Zip {
            let file = File::open(&self.path)?;
            let mut archive =
                ZipArchive::new(file).map_err(|e| IngestionError::Zip(e.to_string()))?;
            let entry = archive
                .by_name(&target)
                .map_err(|e| IngestionError::Zip(e.to_string()))?;
            let reader = BufReader::with_capacity(STREAM_BUF_SIZE, entry);
            return collect_window(reader, target_line, radius);
        }

        // Recovered ZIP fallback
        let norm = normalize_fs_path(&target);
        if let Some(cached) = self.recovered_fs_cache.get(&norm) {
            let reader = BufReader::new(cached.as_bytes());
            return collect_window(reader, target_line, radius);
        }
        let file = File::open(&self.path)?;
        let mut reader = BufReader::with_capacity(STREAM_BUF_SIZE, file);
        loop {
            match zip::read::read_zipfile_from_stream(&mut reader) {
                Ok(Some(mut entry)) => {
                    if entry.name() == target {
                        let buf_reader = BufReader::with_capacity(STREAM_BUF_SIZE, entry);
                        return collect_window(buf_reader, target_line, radius);
                    } else {
                        let _ = std::io::copy(&mut entry, &mut std::io::sink());
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
        Ok(Vec::new())
    }
}

// ============================================================================
// GzipTarSource (streaming POSIX/ustar tar.gz reader)
// ============================================================================

pub struct GzipTarSource {
    path: PathBuf,
    file_size: u64,
    main_entry_name: Option<String>,
    fs_entries: Vec<String>,
    fs_cache: HashMap<String, String>,
    warnings: Vec<String>,
}

impl GzipTarSource {
    pub fn open(path: &Path) -> Result<Self, IngestionError> {
        let meta = std::fs::metadata(path)?;
        let file = File::open(path)?;
        let mut gz = GzDecoder::new(BufReader::with_capacity(STREAM_BUF_SIZE, file));

        let mut main_entry_name: Option<String> = None;
        let mut fs_entries = Vec::new();
        let mut fs_cache = HashMap::new();
        let mut warnings = Vec::new();

        let mut header = [0u8; 512];
        loop {
            match read_exact_or_eof(&mut gz, &mut header) {
                Ok(false) => break,
                Ok(true) => {}
                Err(e) => {
                    warnings.push(format!("TAR.GZ truncated during scan: {e}"));
                    break;
                }
            }
            if header.iter().all(|&b| b == 0) {
                break;
            }
            let name = parse_tar_name(&header);
            let size = parse_tar_octal(&header[124..136]);
            let typeflag = header[156];
            let padded_skip = ((size + 511) / 512) * 512 - size;

            if typeflag == b'0' || typeflag == 0 {
                if name.contains("FS/") {
                    let norm = normalize_fs_path(&name);
                    fs_entries.push(name.clone());
                    if is_interesting_fs_file(&norm) && size <= MAX_FS_FILE_CACHE_BYTES as u64 {
                        let mut buf = vec![0u8; size as usize];
                        if gz.read_exact(&mut buf).is_ok() {
                            fs_cache.insert(norm, String::from_utf8_lossy(&buf).into_owned());
                        }
                    } else {
                        let _ = std::io::copy(&mut (&mut gz).take(size), &mut std::io::sink());
                    }
                } else {
                    if is_main_bugreport_entry(&name)
                        || (main_entry_name.is_none() && is_scannable_text_entry(&name))
                    {
                        main_entry_name = Some(name);
                    }
                    let _ = std::io::copy(&mut (&mut gz).take(size), &mut std::io::sink());
                }
            } else {
                let _ = std::io::copy(&mut (&mut gz).take(size), &mut std::io::sink());
            }

            if padded_skip > 0 {
                let _ = std::io::copy(&mut (&mut gz).take(padded_skip), &mut std::io::sink());
            }
        }

        Ok(Self {
            path: path.to_path_buf(),
            file_size: meta.len(),
            main_entry_name,
            fs_entries,
            fs_cache,
            warnings,
        })
    }
}

impl BugreportSource for GzipTarSource {
    fn format(&self) -> InputFormat {
        InputFormat::GzipTar
    }
    fn file_size_bytes(&self) -> u64 {
        self.file_size
    }
    fn has_fs_snapshot(&self) -> bool {
        !self.fs_entries.is_empty()
    }
    fn main_entry_name(&self) -> String {
        self.main_entry_name
            .clone()
            .unwrap_or_else(|| "archive.tar.gz".into())
    }
    fn ingestion_warnings(&self) -> &[String] {
        &self.warnings
    }
    fn fs_entry_paths(&self) -> &[String] {
        &self.fs_entries
    }

    fn stream_main_text(
        &mut self,
        on_line: &mut dyn FnMut(&str, u64, u64),
    ) -> Result<u64, IngestionError> {
        let Some(ref target) = self.main_entry_name.clone() else {
            return Ok(0);
        };
        let file = File::open(&self.path)?;
        let mut gz = GzDecoder::new(BufReader::with_capacity(STREAM_BUF_SIZE, file));
        let mut header = [0u8; 512];
        loop {
            if !read_exact_or_eof(&mut gz, &mut header)? || header.iter().all(|&b| b == 0) {
                break;
            }
            let name = parse_tar_name(&header);
            let size = parse_tar_octal(&header[124..136]);
            let padded_skip = ((size + 511) / 512) * 512 - size;
            if &name == target {
                let limited = (&mut gz).take(size);
                let reader = BufReader::with_capacity(STREAM_BUF_SIZE, limited);
                return stream_lines_reusing_buf(reader, on_line);
            }
            let _ = std::io::copy(&mut (&mut gz).take(size + padded_skip), &mut std::io::sink());
        }
        Ok(0)
    }

    fn read_fs_file(
        &mut self,
        rel_path: &str,
        _max_bytes: usize,
    ) -> Result<Option<String>, IngestionError> {
        let norm = normalize_fs_path(rel_path);
        Ok(self.fs_cache.get(&norm).cloned())
    }

    fn read_lines_window(
        &mut self,
        entry_name: &str,
        target_line: u64,
        radius: u64,
    ) -> Result<Vec<(u64, String)>, IngestionError> {
        let target = if entry_name.is_empty() {
            self.main_entry_name()
        } else {
            entry_name.to_string()
        };
        let file = File::open(&self.path)?;
        let mut gz = GzDecoder::new(BufReader::with_capacity(STREAM_BUF_SIZE, file));
        let mut header = [0u8; 512];
        loop {
            if !read_exact_or_eof(&mut gz, &mut header)? || header.iter().all(|&b| b == 0) {
                break;
            }
            let name = parse_tar_name(&header);
            let size = parse_tar_octal(&header[124..136]);
            let padded_skip = ((size + 511) / 512) * 512 - size;
            if name == target {
                let limited = (&mut gz).take(size);
                let reader = BufReader::with_capacity(STREAM_BUF_SIZE, limited);
                return collect_window(reader, target_line, radius);
            }
            let _ = std::io::copy(&mut (&mut gz).take(size + padded_skip), &mut std::io::sink());
        }
        Ok(Vec::new())
    }
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => return Ok(false),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn parse_tar_name(header: &[u8; 512]) -> String {
    let name_bytes = &header[0..100];
    let name_end = name_bytes.iter().position(|&b| b == 0).unwrap_or(100);
    let name = String::from_utf8_lossy(&name_bytes[..name_end]);

    let prefix_bytes = &header[345..500];
    let prefix_end = prefix_bytes.iter().position(|&b| b == 0).unwrap_or(155);
    let prefix = String::from_utf8_lossy(&prefix_bytes[..prefix_end]);

    if prefix.is_empty() {
        name.into_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

fn parse_tar_octal(field: &[u8]) -> u64 {
    let s = String::from_utf8_lossy(field);
    let trimmed = s.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    u64::from_str_radix(trimmed, 8).unwrap_or(0)
}
