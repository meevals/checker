#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MountSource {
    #[default]
    None,
    FsSnapshot,
    TextSection,
}

#[derive(Debug, Clone)]
pub struct MountEntry {
    pub source: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: String,
    pub source_file: String,
    pub line_number: u64,
}

pub fn parse_mount_line(line: &str, source_file: &str, line_number: u64) -> Option<MountEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    if let Some((left, right)) = trimmed.split_once(" - ") {
        let left_parts: Vec<&str> = left.split_whitespace().collect();
        let right_parts: Vec<&str> = right.split_whitespace().collect();
        if left_parts.len() >= 6 && right_parts.len() >= 2 {
            let mount_point = left_parts[4].to_string();
            let fs_type = right_parts[0].to_string();
            let source = right_parts[1].to_string();
            let super_opts = right_parts.get(2).copied().unwrap_or("");
            let options = format!("{} {}", left_parts[5], super_opts).trim().to_string();
            return Some(MountEntry {
                source,
                mount_point,
                fs_type,
                options,
                source_file: source_file.to_string(),
                line_number,
            });
        }
    }

    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() >= 4 && parts[1].starts_with('/') {
        return Some(MountEntry {
            source: parts[0].to_string(),
            mount_point: parts[1].to_string(),
            fs_type: parts[2].to_string(),
            options: parts[3].to_string(),
            source_file: source_file.to_string(),
            line_number,
        });
    }

    None
}

pub fn parse_mounts_text(text: &str, source_file: &str) -> Vec<MountEntry> {
    text.lines()
        .enumerate()
        .filter_map(|(idx, line)| parse_mount_line(line, source_file, (idx + 1) as u64))
        .take(4096)
        .collect()
}
