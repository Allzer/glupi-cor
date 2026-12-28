//! Проверка логических путей и безопасная работа с локальными объектами.
//!
//! Правила действуют одинаково на Fedora и Windows, потому что снимок общий:
//! запрещены абсолютные и UNC-пути, буквы дисков, потоки с `:`, сегменты `.`
//! и `..`, зарезервированные имена Windows, завершающие пробел/точка,
//! коллизии регистра и Unicode-нормализации, символические и жёсткие ссылки,
//! junction и другие reparse points.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use unicode_normalization::UnicodeNormalization;

use crate::error::{AppError, Result};

/// Максимальный размер одного файла (1 МиБ).
pub const LIMIT_FILE_BYTES: u64 = 1024 * 1024;
/// Максимальный суммарный размер до упаковки (8 МиБ).
pub const LIMIT_TOTAL_BYTES: u64 = 8 * 1024 * 1024;
/// Максимум файлов в снимке.
pub const LIMIT_FILES: usize = 1000;
/// Максимальный размер зашифрованного объекта в Git.
pub const LIMIT_ENCRYPTED_BYTES: u64 = 16 * 1024 * 1024;

pub const ALLOWED_MEMORY_USER: &str = "memory/USER.md";
pub const ALLOWED_MEMORY_AGENT: &str = "memory/MEMORY.md";
pub const ALLOWED_IDENTITY_SOUL: &str = "identity/SOUL.md";

fn bad(msg: impl Into<String>) -> AppError {
    AppError::data("unsafe_path", msg)
}

/// Проверка одного сегмента пути по правилам Windows (и POSIX).
pub fn validate_segment(seg: &str) -> Result<()> {
    if seg.is_empty() {
        return Err(bad("пустой сегмент пути"));
    }
    if seg == "." || seg == ".." {
        return Err(bad("сегмент . или .. запрещён"));
    }
    if seg.chars().count() > 255 {
        return Err(bad("сегмент длиннее 255 символов"));
    }
    for ch in seg.chars() {
        if (ch as u32) < 0x20 || ch == '\x7f' {
            return Err(bad("управляющий символ в имени"));
        }
        if matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\' | '/') {
            return Err(bad("недопустимый символ в имени"));
        }
    }
    if seg.ends_with(' ') || seg.ends_with('.') {
        return Err(bad("имя не может заканчиваться пробелом или точкой"));
    }
    // Зарезервированные имена Windows действуют и с расширением: CON.txt.
    let base = seg.split('.').next().unwrap_or(seg);
    let upper = base.trim_end_matches(' ').to_ascii_uppercase();
    let reserved = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$")
        || ((upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.len() == 4
            && matches!(
                upper.as_bytes()[3],
                b'1'..=b'9' | b'\xb9' | b'\xb2' | b'\xb3'
            ));
    if reserved {
        return Err(bad("зарезервированное имя Windows"));
    }
    // Отдельные расширения с секретами и служебные файлы.
    let lower = seg.to_lowercase();
    if lower.starts_with(".env") {
        return Err(bad("файлы .env остаются локальными"));
    }
    if lower == "auth.json" || lower.starts_with("config.yaml") || lower.starts_with("state.db") {
        return Err(bad("служебный файл профиля остаётся локальным"));
    }
    if lower == ".git" || lower == ".hermes_history" || lower == ".hermes" {
        return Err(bad("служебный каталог/файл остаётся локальным"));
    }
    if matches!(
        lower.as_str(),
        "credentials"
            | "logs"
            | "cache"
            | "backups"
            | "sessions"
            | "cron"
            | "pending"
            | "hooks"
            | "node_modules"
            | "__pycache__"
            | ".venv"
            | "venv"
    ) {
        return Err(bad("исключённый служебный каталог"));
    }
    if lower.starts_with("id_rsa")
        || lower.starts_with("id_ed25519")
        || lower.starts_with("cookies")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".cookie")
        || lower == "credentials.json"
    {
        return Err(bad("файл с ключами или cookie остаётся локальным"));
    }
    Ok(())
}

/// Проверка относительного пути (например, внутри навыка).
pub fn validate_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.contains(':') {
        return Err(bad("недопустимый относительный путь"));
    }
    for seg in rel.split('/') {
        validate_segment(seg)?;
    }
    Ok(())
}

/// Проверка логического пути снимка: разрешены только пространства skills/,
/// identity/SOUL.md, memory/USER.md, memory/MEMORY.md.
pub fn validate_logical_path(path: &str) -> Result<()> {
    if path.is_empty() || path.starts_with('/') || path.contains('\\') || path.contains(':') {
        return Err(bad("недопустимый логический путь"));
    }
    let segs: Vec<&str> = path.split('/').collect();
    for s in &segs {
        validate_segment(s)?;
    }
    match segs.as_slice() {
        ["identity", "SOUL.md"] => Ok(()),
        ["memory", "USER.md"] | ["memory", "MEMORY.md"] => Ok(()),
        ["skills", ..] if segs.len() >= 3 => {
            if segs[1..segs.len() - 1]
                .iter()
                .any(|s| s.eq_ignore_ascii_case("syncbrain"))
            {
                return Err(bad("навык syncbrain всегда остаётся локальным"));
            }
            Ok(())
        }
        _ => Err(bad("путь вне разрешённого пространства имён")),
    }
}

pub fn logical_skill_id(path: &str) -> Option<String> {
    let rest = path.strip_prefix("skills/")?;
    let (id, _file) = rest.rsplit_once('/')?;
    Some(id.to_string())
}

pub fn logical_skill_rel(path: &str) -> Option<String> {
    let rest = path.strip_prefix("skills/")?;
    let (_id, file) = rest.rsplit_once('/')?;
    Some(file.to_string())
}

pub fn skill_logical_path(id: &str, rel: &str) -> String {
    format!("skills/{id}/{rel}")
}

fn normalize_key(path: &str) -> String {
    path.split('/')
        .map(|s| s.nfc().collect::<String>().to_lowercase())
        .collect::<Vec<_>>()
        .join("/")
}

/// Проверка коллизий регистра и Unicode-нормализации среди всех путей.
pub fn check_collisions<'a, I>(paths: I) -> Result<()>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut seen: HashMap<String, String> = HashMap::new();
    for p in paths {
        let key = normalize_key(p);
        if let Some(prev) = seen.get(&key) {
            if prev != p {
                return Err(bad(format!(
                    "коллизия регистра/Unicode между путями: {prev} и {p}"
                )));
            }
        } else {
            seen.insert(key, p.to_string());
        }
    }
    Ok(())
}

fn is_reparse_or_symlink(md: &fs::Metadata, path: &Path) -> Result<bool> {
    let ft = md.file_type();
    if ft.is_symlink() {
        return Ok(true);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Ok(true);
        }
    }
    let _ = (md, path);
    Ok(false)
}

#[cfg(unix)]
fn hard_link_count(md: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    md.nlink()
}

#[cfg(not(unix))]
fn hard_link_count(_md: &fs::Metadata) -> u64 {
    1
}

/// Проверяет, что ни один существующий компонент пути ниже `root` не является
/// ссылкой/reparse point, а конечный файл не является жёсткой ссылкой.
pub fn ensure_safe_local_path(
    root: &Path,
    rel: &str,
    check_final_hardlink: bool,
) -> Result<PathBuf> {
    validate_rel_path(rel)?;
    match fs::symlink_metadata(root) {
        Ok(md) => {
            if is_reparse_or_symlink(&md, root)? {
                return Err(bad(format!(
                    "корень каталога является ссылкой: {}",
                    root.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Отсутствующий корень дальше обрабатывается вызывающим кодом.
            return Ok(root.join(rel));
        }
        Err(e) => return Err(e.into()),
    }
    let mut cur = root.to_path_buf();
    let comps: Vec<&str> = rel.split('/').collect();
    for (i, c) in comps.iter().enumerate() {
        cur.push(c);
        match fs::symlink_metadata(&cur) {
            Ok(md) => {
                if is_reparse_or_symlink(&md, &cur)? {
                    return Err(bad(format!("ссылка или reparse point: {}", cur.display())));
                }
                let last = i + 1 == comps.len();
                if last {
                    if !md.file_type().is_file() {
                        return Err(bad(format!("не обычный файл: {}", cur.display())));
                    }
                    if check_final_hardlink && hard_link_count(&md) > 1 {
                        return Err(bad(format!("жёсткая ссылка: {}", cur.display())));
                    }
                } else if !md.file_type().is_dir() {
                    return Err(bad(format!("не каталог на пути: {}", cur.display())));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Дальше компонентов нет — путь свободен.
                for rest in &comps[i + 1..] {
                    cur.push(rest);
                }
                return Ok(cur);
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(cur)
}

fn open_read_nofollow(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0o400000;
        opts.custom_flags(O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

/// Безопасное чтение локального файла с проверкой фактического объекта при
/// открытии и ограничением размера. Возвращает ошибку, если файл отсутствует
/// отдельным вариантом (см. `ReadOutcome`).
#[derive(Debug, Clone)]
pub enum ReadOutcome {
    Present {
        bytes: Vec<u8>,
        sha256: String,
        size: u64,
    },
    Absent,
    Failed(String),
}

pub fn read_local_file_limited(root: &Path, rel: &str, limit: u64) -> ReadOutcome {
    let path = match ensure_safe_local_path(root, rel, true) {
        Ok(p) => p,
        Err(e) => return ReadOutcome::Failed(format!("запрещённый путь: {}", e.reason)),
    };
    let md_before = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ReadOutcome::Absent,
        Err(e) => return ReadOutcome::Failed(format!("ошибка доступа: {}", e.kind())),
    };
    if let Err(e) = check_metadata_safe(&md_before, &path, true) {
        return ReadOutcome::Failed(e.message);
    }
    let mut f = match open_read_nofollow(&path) {
        Ok(f) => f,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::NotFound {
                return ReadOutcome::Absent;
            }
            return ReadOutcome::Failed(format!("ошибка открытия: {}", e.kind()));
        }
    };
    let md = match f.metadata() {
        Ok(m) => m,
        Err(e) => return ReadOutcome::Failed(format!("ошибка метаданных: {}", e.kind())),
    };
    if let Err(e) = check_metadata_safe(&md, &path, true) {
        return ReadOutcome::Failed(e.message);
    }
    // Защита от подмены между symlink_metadata и open: сравниваем inode/dev на Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if md.ino() != md_before.ino() || md.dev() != md_before.dev() {
            return ReadOutcome::Failed("объект подменён во время открытия".to_string());
        }
    }
    let mut bytes = Vec::new();
    match (&mut f).take(limit + 1).read_to_end(&mut bytes) {
        Ok(_) => {}
        Err(e) => return ReadOutcome::Failed(format!("ошибка чтения: {}", e.kind())),
    }
    if bytes.len() as u64 > limit {
        return ReadOutcome::Failed(format!("превышен лимит {limit} байт"));
    }
    let sha = crate::util::sha256_hex(&bytes);
    ReadOutcome::Present {
        size: bytes.len() as u64,
        bytes,
        sha256: sha,
    }
}

fn check_metadata_safe(md: &fs::Metadata, path: &Path, check_hardlink: bool) -> Result<()> {
    if is_reparse_or_symlink(md, path)? {
        return Err(bad("ссылка или reparse point"));
    }
    if !md.file_type().is_file() {
        return Err(bad("не обычный файл"));
    }
    if check_hardlink && hard_link_count(md) > 1 {
        return Err(bad("жёсткая ссылка"));
    }
    Ok(())
}

/// Проверка, что путь назначения безопасен для записи/замены: существующие
/// родительские каталоги не ссылки, существующий файл — обычный без жёстких
/// ссылок.
pub fn prepare_destination(root: &Path, rel: &str) -> Result<PathBuf> {
    validate_rel_path(rel)?;
    let path = ensure_safe_local_path(root, rel, true)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        // Повторно проверяем все компоненты после создания каталогов.
        ensure_safe_local_path(root, rel, true)?;
    }
    Ok(path)
}
