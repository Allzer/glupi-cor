//! Вспомогательные функции: SHA-256, идентификаторы, время UTC, атомарная запись.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use sha2::{Digest, Sha256};

use crate::error::{AppError, Result};

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_encode(&h.finalize())
}

pub fn sha256_file_limited(path: &Path, limit: u64) -> Result<(String, u64)> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > limit {
            return Err(AppError::data(
                "limit_exceeded",
                format!("файл превышает лимит {limit} байт: {}", path.display()),
            ));
        }
        h.update(&buf[..n]);
    }
    Ok((hex_encode(&h.finalize()), total))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn b64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s.as_bytes())
        .map_err(|e| AppError::data("bad_base64", format!("некорректный Base64 в снимке: {e}")))
}

pub fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf)
        .map_err(|e| AppError::data("random_error", format!("нет источника случайности: {e}")))?;
    Ok(buf)
}

pub fn random_id(prefix: &str, bytes: usize) -> Result<String> {
    Ok(format!("{prefix}-{}", hex_encode(&random_bytes(bytes)?)))
}

/// Гражданская дата UTC согласно алгоритму Howard Hinnant.
pub fn format_unix_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_utc_rfc3339() -> String {
    format_unix_utc(now_unix())
}

/// Локальное время с часовым поясом в формате RFC3339 (для сообщения «МСК»).
/// Без внешних зависимостей используем UTC со смещением из `TZ`-независимого
/// источника не можем; поэтому печатаем UTC с явным суффиксом.
pub fn now_utc_for_chat() -> String {
    let s = now_utc_rfc3339();
    // 2026-12-28T08:22:08Z -> 2026-12-28 08:22 UTC
    format!("{} UTC", s.trim_end_matches('Z').replace('T', " "))
}

/// Атомарная запись файла: временный файл в том же каталоге + переименование.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| AppError::data("bad_path", "у пути нет родительского каталога"))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("glupi"),
        hex_encode(&random_bytes(6)?)
    ));
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    restrict_mode(&tmp, mode)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn restrict_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

pub fn secure_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    restrict_mode(path, 0o700)?;
    Ok(())
}

pub fn home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(p) = std::env::var("USERPROFILE") {
            if !p.is_empty() {
                return PathBuf::from(p);
            }
        }
    }
    if let Ok(p) = std::env::var("HOME") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from(".")
}

/// Корень локального хранилища приложения (вне каталогов Hermes и Git-проектов).
pub fn state_root() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        if let Ok(x) = std::env::var("XDG_DATA_HOME") {
            if !x.is_empty() {
                return PathBuf::from(x).join("glupi-core");
            }
        }
        home_dir().join(".local/share/glupi-core")
    }
    #[cfg(windows)]
    {
        if let Ok(x) = std::env::var("LOCALAPPDATA") {
            if !x.is_empty() {
                return PathBuf::from(x).join("glupi-core");
            }
        }
        home_dir().join("AppData/Local/glupi-core")
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        home_dir().join(".local/share/glupi-core")
    }
}
