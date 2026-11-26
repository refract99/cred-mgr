//! `scan`: lenient `.env` reader and the walk that finds unmanaged `.env` copies.
use std::path::{Path, PathBuf};

const MAX_DEPTH: usize = 6;

fn unquote_double(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '$' => out.push('$'),
                'n' => out.push('\n'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            },
            other => out.push(other),
        }
    }
    None
}

fn parse_value(raw: &str) -> String {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('\'')
        && let Some(end) = rest.find('\'')
    {
        return rest[..end].to_string();
    }
    if let Some(rest) = raw.strip_prefix('"')
        && let Some(value) = unquote_double(rest)
    {
        return value;
    }
    let cut = raw.find(" #").map_or(raw, |i| &raw[..i]);
    cut.trim().to_string()
}

pub fn parse_dotenv(text: &str) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        let value = parse_value(value);
        match pairs.iter_mut().find(|(k, _)| k == key) {
            Some(existing) => existing.1 = value,
            None => pairs.push((key.to_string(), value)),
        }
    }
    pairs
}

fn walk(dir: &Path, depth: usize, hits: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name();
        if file_type.is_file() {
            if name == ".env" {
                hits.push(entry.path());
            }
        } else if file_type.is_dir() && depth < MAX_DEPTH && name != ".git" {
            walk(&entry.path(), depth + 1, hits);
        }
    }
}

fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub fn scan_unmanaged(roots: &[PathBuf], managed: &[PathBuf]) -> Vec<PathBuf> {
    let managed: Vec<PathBuf> = managed.iter().map(|p| canonical(p)).collect();
    let mut hits = Vec::new();
    for root in roots {
        walk(root, 0, &mut hits);
    }
    hits.retain(|hit| !managed.contains(&canonical(hit)));
    hits.sort();
    hits.dedup();
    hits
}
