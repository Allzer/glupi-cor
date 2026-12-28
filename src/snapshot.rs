//! Модель снимка, его валидация и шифрование библиотекой age (парольная фраза).

use std::collections::BTreeSet;
use std::io::{Read, Write};

use age::secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::error::{AppError, Result};
use crate::pathsafe::{
    check_collisions, validate_logical_path, LIMIT_ENCRYPTED_BYTES, LIMIT_FILES, LIMIT_FILE_BYTES,
    LIMIT_TOTAL_BYTES,
};
use crate::util::{b64_decode, b64_encode, sha256_hex};

pub const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SnapshotFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub format_version: u32,
    pub group_id: String,
    pub parent_commit: Option<String>,
    pub revision_id: String,
    pub device_id: String,
    pub created_at_utc: String,
    pub files: Vec<SnapshotFile>,
    pub detached: Vec<String>,
}

impl Snapshot {
    pub fn file_map(&self) -> std::collections::BTreeMap<String, &SnapshotFile> {
        self.files.iter().map(|f| (f.path.clone(), f)).collect()
    }

    /// Проверка структуры и лимитов без расшифровки/декодирования содержимого.
    pub fn validate_structure(&self) -> Result<()> {
        if self.format_version != FORMAT_VERSION {
            return Err(AppError::data(
                "unsupported_format",
                format!(
                    "неизвестная версия формата снимка: {} (поддерживается {})",
                    self.format_version, FORMAT_VERSION
                ),
            ));
        }
        if self.group_id.trim().is_empty() || self.revision_id.trim().is_empty() {
            return Err(AppError::data(
                "bad_snapshot",
                "пустой group_id или revision_id",
            ));
        }
        if self.files.len() > LIMIT_FILES {
            return Err(AppError::data(
                "limit_exceeded",
                format!("в снимке больше {LIMIT_FILES} файлов"),
            ));
        }
        let mut prev: Option<&str> = None;
        let mut total: u64 = 0;
        let mut all_paths: Vec<&str> = Vec::new();
        for f in &self.files {
            validate_logical_path(&f.path)
                .map_err(|e| AppError::data(e.reason, format!("снимок: {}", e.message)))?;
            if let Some(p) = prev {
                if f.path.as_str() <= p {
                    return Err(AppError::data(
                        "bad_snapshot",
                        "файлы снимка должны быть строго отсортированы по пути",
                    ));
                }
            }
            prev = Some(f.path.as_str());
            if f.size > LIMIT_FILE_BYTES {
                return Err(AppError::data(
                    "limit_exceeded",
                    format!("файл {} превышает лимит {LIMIT_FILE_BYTES} байт", f.path),
                ));
            }
            total = total.saturating_add(f.size);
            if total > LIMIT_TOTAL_BYTES {
                return Err(AppError::data(
                    "limit_exceeded",
                    format!("суммарный объём снимка превышает {LIMIT_TOTAL_BYTES} байт"),
                ));
            }
            if f.sha256.len() != 64
                || !f
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(AppError::data(
                    "bad_snapshot",
                    format!("некорректный SHA-256 для {}", f.path),
                ));
            }
            all_paths.push(f.path.as_str());
        }
        let mut det_prev: Option<&str> = None;
        for d in &self.detached {
            validate_logical_path(d)?;
            if let Some(p) = det_prev {
                if d.as_str() <= p {
                    return Err(AppError::data(
                        "bad_snapshot",
                        "список detached должен быть строго отсортирован",
                    ));
                }
            }
            if self.files.iter().any(|f| f.path == *d) {
                return Err(AppError::data(
                    "bad_snapshot",
                    "путь не может одновременно входить в files и detached",
                ));
            }
            det_prev = Some(d.as_str());
            all_paths.push(d.as_str());
        }
        check_collisions(all_paths)?;
        Ok(())
    }

    /// Декодирует и сверяет все файлы снимка (размер и SHA-256).
    pub fn decoded_files(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let mut out = Vec::with_capacity(self.files.len());
        for f in &self.files {
            let bytes = b64_decode(&f.content)?;
            if bytes.len() as u64 != f.size {
                return Err(AppError::data(
                    "bad_snapshot",
                    format!("размер {} не совпадает с размером содержимого", f.path),
                ));
            }
            let sha = sha256_hex(&bytes);
            if sha != f.sha256 {
                return Err(AppError::data(
                    "bad_snapshot",
                    format!("SHA-256 {} не совпадает с содержимым", f.path),
                ));
            }
            out.push((f.path.clone(), bytes));
        }
        Ok(out)
    }

    pub fn from_parts(
        group_id: String,
        parent_commit: Option<String>,
        revision_id: String,
        device_id: String,
        created_at_utc: String,
        mut files: Vec<(String, Vec<u8>)>,
        mut detached: Vec<String>,
    ) -> Result<Snapshot> {
        // files уже должны быть отфильтрованы по scope; detached — без пересечений.
        files.sort_by(|a, b| a.0.cmp(&b.0));
        detached.sort();
        detached.dedup();
        let detached_set: BTreeSet<&str> = detached.iter().map(|s| s.as_str()).collect();
        let mut sf = Vec::with_capacity(files.len());
        let mut total = 0u64;
        for (path, bytes) in files {
            if detached_set.contains(path.as_str()) {
                return Err(AppError::data(
                    "bad_snapshot",
                    format!("путь {path} одновременно в files и detached"),
                ));
            }
            if bytes.len() as u64 > LIMIT_FILE_BYTES {
                return Err(AppError::data(
                    "limit_exceeded",
                    format!("файл {path} превышает лимит {LIMIT_FILE_BYTES} байт"),
                ));
            }
            total += bytes.len() as u64;
            if total > LIMIT_TOTAL_BYTES {
                return Err(AppError::data(
                    "limit_exceeded",
                    format!("суммарный объём снимка превышает {LIMIT_TOTAL_BYTES} байт"),
                ));
            }
            let sha = sha256_hex(&bytes);
            sf.push(SnapshotFile {
                path,
                size: bytes.len() as u64,
                sha256: sha,
                content: b64_encode(&bytes),
            });
        }
        if sf.len() > LIMIT_FILES {
            return Err(AppError::data(
                "limit_exceeded",
                format!("в снимке больше {LIMIT_FILES} файлов"),
            ));
        }
        let snap = Snapshot {
            format_version: FORMAT_VERSION,
            group_id,
            parent_commit,
            revision_id,
            device_id,
            created_at_utc,
            files: sf,
            detached,
        };
        snap.validate_structure()?;
        Ok(snap)
    }
}

fn age_err(msg: impl Into<String>) -> AppError {
    AppError::data("crypto_error", msg.into())
}

/// Шифрование JSON снимка парольной фразой age.
pub fn encrypt_snapshot(snapshot: &Snapshot, passphrase: &str) -> Result<Vec<u8>> {
    snapshot.validate_structure()?;
    let plain = serde_json::to_vec(snapshot)?;
    encrypt_bytes(&plain, passphrase)
}

/// Шифрование произвольных байтов (резервные копии, ручные версии, кэш).
pub fn encrypt_bytes(plain: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    if plain.len() as u64 > LIMIT_ENCRYPTED_BYTES {
        return Err(AppError::data(
            "limit_exceeded",
            "объект превышает допустимый размер",
        ));
    }
    let encryptor = age::Encryptor::with_user_passphrase(SecretString::from(passphrase.to_owned()));
    let mut out = Vec::new();
    {
        let mut writer = encryptor
            .wrap_output(&mut out)
            .map_err(|e| age_err(format!("ошибка шифрования age: {e}")))?;
        writer
            .write_all(plain)
            .map_err(|e| age_err(format!("ошибка записи age: {e}")))?;
        writer
            .finish()
            .map_err(|e| age_err(format!("ошибка завершения age: {e}")))?;
    }
    if out.len() as u64 > LIMIT_ENCRYPTED_BYTES {
        return Err(AppError::data(
            "limit_exceeded",
            "зашифрованный объект превышает допустимый размер",
        ));
    }
    Ok(out)
}

/// Расшифровка произвольных байтов, зашифрованных парольной фразой.
pub fn decrypt_bytes(ciphertext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    decrypt_age(ciphertext, passphrase)
}

fn decrypt_age(ciphertext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    if ciphertext.len() as u64 > LIMIT_ENCRYPTED_BYTES {
        return Err(AppError::data(
            "limit_exceeded",
            "зашифрованный объект превышает допустимый размер",
        ));
    }
    let decryptor = age::Decryptor::new_buffered(ciphertext).map_err(|_| {
        AppError::data(
            "bad_snapshot",
            "не удалось прочитать зашифрованный снимок: повреждение или неверный формат",
        )
    })?;
    if !decryptor.is_scrypt() {
        return Err(AppError::data(
            "bad_snapshot",
            "снимок зашифрован не парольной фразой",
        ));
    }
    let identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| {
            AppError::data(
                "bad_passphrase",
                "не удалось расшифровать снимок: неверная фраза или повреждение",
            )
        })?;
    let mut plain = Vec::new();
    let mut limited = (&mut reader).take(LIMIT_ENCRYPTED_BYTES + 1);
    limited
        .read_to_end(&mut plain)
        .map_err(|_| AppError::data("bad_snapshot", "повреждённый зашифрованный снимок"))?;
    if plain.len() as u64 > LIMIT_ENCRYPTED_BYTES {
        return Err(AppError::data(
            "limit_exceeded",
            "расшифрованный снимок превышает лимит",
        ));
    }
    Ok(plain)
}

/// Расшифровка и полная проверка снимка: формат, группа, уникальность путей,
/// размеры и контрольные суммы.
pub fn decrypt_snapshot(
    ciphertext: &[u8],
    passphrase: &str,
    expected_group_id: Option<&str>,
) -> Result<Snapshot> {
    let plain = decrypt_age(ciphertext, passphrase)?;
    let snap: Snapshot = serde_json::from_slice(&plain)
        .map_err(|_| AppError::data("bad_snapshot", "снимок не соответствует формату JSON"))?;
    snap.validate_structure()?;
    if let Some(gid) = expected_group_id {
        if snap.group_id != gid {
            return Err(AppError::data(
                "foreign_group",
                "снимок принадлежит другой группе",
            ));
        }
    }
    let _ = snap.decoded_files()?;
    Ok(snap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encrypt_decrypt() {
        let snap = Snapshot::from_parts(
            "g-1".into(),
            None,
            "r-1".into(),
            "d-1".into(),
            "2026-01-01T00:00:00Z".into(),
            vec![("skills/duo/SKILL.md".into(), b"hello".to_vec())],
            vec![],
        )
        .unwrap();
        let ct = encrypt_snapshot(&snap, "long-passphrase-for-test").unwrap();
        let back = decrypt_snapshot(&ct, "long-passphrase-for-test", Some("g-1")).unwrap();
        assert_eq!(back.files.len(), 1);
        assert!(decrypt_snapshot(&ct, "wrong-passphrase-xxxxx", Some("g-1")).is_err());
        assert!(decrypt_snapshot(&ct, "long-passphrase-for-test", Some("g-2")).is_err());
    }

    #[test]
    fn rejects_oversize_and_bad_hash() {
        let big = vec![0u8; (LIMIT_FILE_BYTES + 1) as usize];
        let r = Snapshot::from_parts(
            "g".into(),
            None,
            "r".into(),
            "d".into(),
            "t".into(),
            vec![("skills/a/SKILL.md".into(), big)],
            vec![],
        );
        assert!(r.is_err());
        let mut snap = Snapshot::from_parts(
            "g".into(),
            None,
            "r".into(),
            "d".into(),
            "t".into(),
            vec![("skills/a/SKILL.md".into(), b"abc".to_vec())],
            vec![],
        )
        .unwrap();
        snap.files[0].sha256 = "0".repeat(64);
        assert!(snap.decoded_files().is_err());
    }
}
