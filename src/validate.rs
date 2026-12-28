//! Сбор локальных данных по разрешительному списку и проверки содержимого:
//! лимиты памяти, структура навыков, секреты, зависимости.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::config::{looks_like_script, Config, SkillScope};
use crate::error::{AppError, Result};
use crate::hermes::{has_pending_skill_approval, parse_frontmatter};
use crate::pathsafe::{
    read_local_file_limited, validate_logical_path, validate_rel_path, ReadOutcome,
    ALLOWED_MEMORY_AGENT, ALLOWED_MEMORY_USER, LIMIT_FILE_BYTES,
};
use crate::secretscan::{scan_file, SecretFinding};
use crate::snapshot::Snapshot;
use crate::util::sha256_hex;

pub const USER_MEMORY_MAX_CHARS: usize = 1375;
pub const AGENT_MEMORY_MAX_CHARS: usize = 2200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalObs {
    Present { sha256: String, size: u64 },
    Absent,
    Failed { code: String },
}

impl LocalObs {
    pub fn sha(&self) -> Option<&str> {
        match self {
            LocalObs::Present { sha256, .. } => Some(sha256),
            _ => None,
        }
    }
    pub fn is_failed(&self) -> bool {
        matches!(self, LocalObs::Failed { .. })
    }
}

#[derive(Debug, Default)]
pub struct LocalSnapshot {
    pub obs: BTreeMap<String, LocalObs>,
    /// Содержимое только присутствующих разрешённых файлов (не для логов).
    pub contents: BTreeMap<String, Vec<u8>>,
    pub targets_script: BTreeMap<String, bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    pub path: String,
    pub code: &'static str,
    pub detail: String,
}

/// Сбор всех разрешённых логических путей. Запреты проверяются до чтения.
/// Отсутствие корня/каталога навыка считается ошибкой чтения, а не удалением.
pub fn collect_local(cfg: &Config) -> LocalSnapshot {
    let mut snap = LocalSnapshot::default();
    let mut root_missing: BTreeMap<String, Option<String>> = BTreeMap::new();
    for logical in cfg.scope.logical_paths() {
        // Повторная проверка запретов до чтения содержимого.
        if let Err(e) = validate_logical_path(&logical) {
            snap.obs.insert(
                logical.clone(),
                LocalObs::Failed {
                    code: e.reason.clone(),
                },
            );
            continue;
        }
        let Some(target) = cfg.scope.target_for(cfg, &logical) else {
            snap.obs.insert(
                logical.clone(),
                LocalObs::Failed {
                    code: "scope_mapping".into(),
                },
            );
            continue;
        };
        snap.targets_script
            .insert(logical.clone(), target.is_script);
        let root_str = target.root.to_string_lossy().to_string();
        let root_ok = root_missing
            .entry(root_str.clone())
            .or_insert_with(|| match fs::symlink_metadata(&target.root) {
                Ok(md) if md.file_type().is_dir() => None,
                Ok(_) => Some("root_not_directory".to_string()),
                Err(_) => Some("root_missing".to_string()),
            })
            .clone();
        if let Some(code) = root_ok {
            snap.obs.insert(logical, LocalObs::Failed { code });
            continue;
        }
        match read_local_file_limited(&target.root, &target.rel, LIMIT_FILE_BYTES) {
            ReadOutcome::Present {
                bytes,
                sha256,
                size,
            } => {
                snap.obs
                    .insert(logical.clone(), LocalObs::Present { sha256, size });
                snap.contents.insert(logical, bytes);
            }
            ReadOutcome::Absent => {
                snap.obs.insert(logical, LocalObs::Absent);
            }
            ReadOutcome::Failed(reason) => {
                let code = if reason.contains("лимит") {
                    "limit_exceeded".to_string()
                } else {
                    reason
                };
                snap.obs.insert(logical, LocalObs::Failed { code });
            }
        }
    }
    snap
}

/// Проверка локальных текстов на секреты перед публикацией.
pub fn scan_local_secrets(local: &LocalSnapshot, passphrase: Option<&str>) -> Vec<SecretFinding> {
    let mut out = Vec::new();
    for (path, bytes) in &local.contents {
        out.extend(scan_file(path, bytes, passphrase));
    }
    out
}

/// Проверка расшифрованного состава снимка на секреты и лимиты памяти.
pub fn validate_snapshot_contents(
    snap: &Snapshot,
    passphrase: Option<&str>,
) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();
    let mut by_path: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    match snap.decoded_files() {
        Ok(files) => {
            for (p, b) in files {
                if let Some(limit) = memory_limit(&p) {
                    match std::str::from_utf8(&b) {
                        Ok(text) => {
                            let n = text.chars().count();
                            if n > limit {
                                issues.push(ValidationIssue {
                                    path: p.clone(),
                                    code: "memory_limit",
                                    detail: format!("{n} символов при лимите {limit}"),
                                });
                            }
                        }
                        Err(_) => issues.push(ValidationIssue {
                            path: p.clone(),
                            code: "memory_format",
                            detail: "файл памяти не является текстом UTF-8".into(),
                        }),
                    }
                }
                for f in scan_file(&p, &b, passphrase) {
                    issues.push(ValidationIssue {
                        path: f.path,
                        code: "secret_detected",
                        detail: format!("тип совпадения: {}", f.kind),
                    });
                }
                // Навык с скриптом, интерпретатор которого отсутствует локально,
                // считается неполным и не подключается (скрипт не исполняется).
                if p.starts_with("skills/") {
                    let last = p.rsplit('/').next().unwrap_or("");
                    let is_script = p.contains("/scripts/") || looks_like_script(last);
                    if is_script {
                        if let Some(code) = missing_interpreter_dep(&b) {
                            issues.push(ValidationIssue {
                                path: p.clone(),
                                code,
                                detail: "не найдена локальная зависимость скрипта (без установки)"
                                    .into(),
                            });
                        }
                    }
                }
                by_path.insert(p, b);
            }
        }
        Err(e) => issues.push(ValidationIssue {
            path: String::new(),
            code: "bad_snapshot",
            detail: e.message,
        }),
    }
    // Проверка структуры навыков в снимке. Корень навыка определяется по
    // наличию SKILL.md (ID может включать категорию, а файлы — подпапки).
    let mut skill_ids: BTreeSet<String> = BTreeSet::new();
    for p in by_path.keys() {
        if let Some(id) = p
            .strip_prefix("skills/")
            .and_then(|r| r.strip_suffix("/SKILL.md"))
        {
            if !id.is_empty() {
                skill_ids.insert(id.to_string());
            }
        }
    }
    let mut skill_files: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    for (p, b) in &by_path {
        let Some(rest) = p.strip_prefix("skills/") else {
            continue;
        };
        let mut best: Option<&String> = None;
        for id in &skill_ids {
            if rest.strip_prefix(&format!("{id}/")).is_some()
                && best.map(|x| id.len() > x.len()).unwrap_or(true)
            {
                best = Some(id);
            }
        }
        match best {
            Some(id) => {
                let rel = rest.strip_prefix(&format!("{id}/")).unwrap_or(rest);
                skill_files
                    .entry(id.clone())
                    .or_default()
                    .insert(rel.to_string(), b.clone());
            }
            None => {
                let candidate = rest.split('/').next().unwrap_or(rest);
                issues.push(ValidationIssue {
                    path: format!("skills/{candidate}"),
                    code: "incomplete_skill",
                    detail: "в снимке нет SKILL.md для файлов навыка".into(),
                });
            }
        }
    }
    for (id, files) in &skill_files {
        let Some(skill_md) = files.get("SKILL.md") else {
            issues.push(ValidationIssue {
                path: format!("skills/{id}"),
                code: "incomplete_skill",
                detail: "в снимке нет SKILL.md".into(),
            });
            continue;
        };
        match std::str::from_utf8(skill_md) {
            Ok(text) => {
                if let Some((name, _desc)) = parse_frontmatter(text) {
                    let expected = id.rsplit('/').next().unwrap_or(id);
                    if name != expected {
                        issues.push(ValidationIssue {
                            path: format!("skills/{id}/SKILL.md"),
                            code: "skill_name_mismatch",
                            detail: format!("имя {name} не совпадает с папкой {expected}"),
                        });
                    }
                } else {
                    issues.push(ValidationIssue {
                        path: format!("skills/{id}/SKILL.md"),
                        code: "invalid_skill_header",
                        detail: "нет корректного frontmatter с name и description".into(),
                    });
                }
                for r in referenced_paths(text) {
                    if !files.contains_key(&r) {
                        issues.push(ValidationIssue {
                            path: format!("skills/{id}/{r}"),
                            code: "missing_reference",
                            detail: "файл упомянут в SKILL.md, но отсутствует в снимке".into(),
                        });
                    }
                }
            }
            Err(_) => issues.push(ValidationIssue {
                path: format!("skills/{id}/SKILL.md"),
                code: "invalid_skill_header",
                detail: "SKILL.md не является текстом UTF-8".into(),
            }),
        }
    }
    issues
}

pub fn memory_limit(logical: &str) -> Option<usize> {
    match logical {
        ALLOWED_MEMORY_USER => Some(USER_MEMORY_MAX_CHARS),
        ALLOWED_MEMORY_AGENT => Some(AGENT_MEMORY_MAX_CHARS),
        _ => None,
    }
}

/// Ссылки на файлы навыка в тексте SKILL.md (references/, templates/, scripts/, assets/).
pub fn referenced_paths(skill_md: &str) -> Vec<String> {
    let prefixes = ["references/", "templates/", "scripts/", "assets/"];
    let mut out = BTreeSet::new();
    for line in skill_md.lines() {
        let bytes = line.as_bytes();
        for prefix in prefixes {
            let mut search = 0usize;
            while let Some(pos) = line[search..].find(prefix) {
                let abs = search + pos;
                search = abs + prefix.len();
                // Не учитываем вхождения внутри слов и URL.
                if abs > 0 {
                    let prev = bytes[abs - 1];
                    if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'/' {
                        continue;
                    }
                }
                let delim = if abs > 0 {
                    match bytes[abs - 1] {
                        b'`' => Some(b'`'),
                        b'"' => Some(b'"'),
                        b'\'' => Some(b'\''),
                        b'(' => Some(b')'),
                        b'<' => Some(b'>'),
                        _ => None,
                    }
                } else {
                    None
                };
                let tail = &line[abs..];
                let end = if let Some(d) = delim {
                    tail.find(d as char).unwrap_or(tail.len())
                } else {
                    tail.find(|c: char| {
                        c.is_whitespace()
                            || matches!(c, '`' | '"' | '\'' | ')' | ']' | '>' | ',' | ';' | ':')
                    })
                    .unwrap_or(tail.len())
                };
                let p = tail[..end].trim_end_matches(['.', '/']).to_string();
                // Шаблоны с переменными и звёздочками не считаем обязательными файлами.
                if p.contains('<') || p.contains('>') || p.contains('{') || p.contains('*') {
                    continue;
                }
                if p == prefix.trim_end_matches('/') {
                    continue;
                }
                if validate_rel_path(&p).is_ok() && p.len() <= 240 {
                    out.insert(p);
                }
            }
        }
    }
    out.into_iter().collect()
}

/// Проверка выбранного навыка перед включением в scope: полнота, заголовок,
/// зависимости и конфликты с локальными навыками.
pub fn validate_skill_selection(
    cfg: &Config,
    sc: &SkillScope,
    all_candidates: &[crate::hermes::SkillCandidate],
) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();
    let root = match cfg.skills_roots.get(sc.root_index) {
        Some(r) => r,
        None => {
            issues.push(ValidationIssue {
                path: sc.id.clone(),
                code: "bad_scope",
                detail: "некорректный корень навыков".into(),
            });
            return issues;
        }
    };
    let skill_dir = root.join(&sc.rel_dir);
    // Конфликт с уже установленным навыком с тем же именем, но другой папкой.
    let base_name = sc.id.rsplit('/').next().unwrap_or(&sc.id);
    for c in all_candidates {
        let c_name = c.id.rsplit('/').next().unwrap_or(&c.id);
        if c_name == base_name
            && !(c.root_index == sc.root_index && c.rel_dir == sc.rel_dir)
            && !cfg
                .scope
                .skills
                .iter()
                .any(|x| x.id == c.id && x.root_index == c.root_index && x.rel_dir == c.rel_dir)
        {
            issues.push(ValidationIssue {
                path: sc.id.clone(),
                code: "skill_command_conflict",
                detail: format!("имя {base_name} уже занято навыком {}", c.id),
            });
        }
    }
    let skill_md_path = skill_dir.join("SKILL.md");
    let Ok(md_bytes) = fs::read(&skill_md_path) else {
        issues.push(ValidationIssue {
            path: sc.logical_path("SKILL.md"),
            code: "incomplete_skill",
            detail: "нет SKILL.md".into(),
        });
        return issues;
    };
    let Ok(md_text) = std::str::from_utf8(&md_bytes) else {
        issues.push(ValidationIssue {
            path: sc.logical_path("SKILL.md"),
            code: "invalid_skill_header",
            detail: "SKILL.md не является текстом UTF-8".into(),
        });
        return issues;
    };
    match parse_frontmatter(md_text) {
        Some((name, _)) => {
            if name != base_name {
                issues.push(ValidationIssue {
                    path: sc.logical_path("SKILL.md"),
                    code: "skill_name_mismatch",
                    detail: format!("имя {name} не совпадает с папкой {base_name}"),
                });
            }
        }
        None => issues.push(ValidationIssue {
            path: sc.logical_path("SKILL.md"),
            code: "invalid_skill_header",
            detail: "нет корректного frontmatter с name и description".into(),
        }),
    }
    for r in referenced_paths(md_text) {
        if !sc.contains_rel(&r) {
            issues.push(ValidationIssue {
                path: sc.logical_path(&r),
                code: "missing_reference",
                detail: "файл упомянут в SKILL.md, но не разрешён в scope".into(),
            });
        } else if validate_rel_path(&r).is_ok() && !root.join(&sc.rel_dir).join(&r).is_file() {
            issues.push(ValidationIssue {
                path: sc.logical_path(&r),
                code: "missing_reference",
                detail: "файл упомянут в SKILL.md, но отсутствует на диске".into(),
            });
        }
    }
    for f in sc.all_files() {
        if looks_like_script(f) && !sc.scripts.contains(f) {
            issues.push(ValidationIssue {
                path: sc.logical_path(f),
                code: "script_requires_approval",
                detail: "скрипт не разрешён отдельно".into(),
            });
        }
        let p = skill_dir.join(f);
        if !p.is_file() {
            issues.push(ValidationIssue {
                path: sc.logical_path(f),
                code: "incomplete_skill",
                detail: "файл отсутствует на диске".into(),
            });
        }
        if sc.scripts.contains(f) {
            if let Ok(bytes) = fs::read(&p) {
                if bytes.len() <= LIMIT_FILE_BYTES as usize {
                    if let Some(code) = missing_interpreter_dep(&bytes) {
                        issues.push(ValidationIssue {
                            path: sc.logical_path(f),
                            code,
                            detail: "не найдена локальная зависимость скрипта (без установки)"
                                .into(),
                        });
                    }
                }
            }
        }
    }
    for path in sc.all_files() {
        let logical = sc.logical_path(path);
        if has_pending_skill_approval(&cfg.profile_dir, &sc.id, &logical) {
            issues.push(ValidationIssue {
                path: logical,
                code: "pending_hermes_approval",
                detail: "в Hermes есть ожидающее согласование изменение этого навыка".into(),
            });
        }
    }
    issues
}

/// Проверка наличия интерпретатора из shebang без запуска скрипта.
fn missing_interpreter_dep(bytes: &[u8]) -> Option<&'static str> {
    let text = std::str::from_utf8(bytes).ok()?;
    let first = text.lines().next()?;
    let rest = first.strip_prefix("#!")?.trim();
    let mut parts = rest.split_whitespace();
    let prog = parts.next()?;
    let prog = Path::new(prog).file_name()?.to_string_lossy().to_string();
    if prog == "env" {
        let interp = parts.next()?;
        if !which_in_path(interp) {
            return Some("missing_dependency");
        }
    } else if !which_in_path(&prog) && !Path::new(&prog).exists() {
        return Some("missing_dependency");
    }
    None
}

fn which_in_path(name: &str) -> bool {
    if name.contains('/') || name.contains('\\') {
        return Path::new(name).exists();
    }
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path) {
        let p = dir.join(name);
        if p.is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let pe = dir.join(format!("{name}.{ext}"));
                if pe.is_file() {
                    return true;
                }
            }
        }
    }
    false
}

/// Быстрый расчёт хеша подготовленного вручную файла (внешний путь).
pub fn read_external_manual_file(path: &Path) -> Result<Vec<u8>> {
    let md = fs::symlink_metadata(path)
        .map_err(|e| AppError::data("manual_file", format!("не удалось прочитать файл: {e}")))?;
    if md.file_type().is_symlink() || !md.file_type().is_file() {
        return Err(AppError::data(
            "manual_file",
            "подготовленный файл должен быть обычным файлом",
        ));
    }
    if md.len() > LIMIT_FILE_BYTES {
        return Err(AppError::data(
            "limit_exceeded",
            format!("файл превышает лимит {LIMIT_FILE_BYTES} байт"),
        ));
    }
    let bytes = fs::read(path)?;
    Ok(bytes)
}

pub fn computed_sha(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}
