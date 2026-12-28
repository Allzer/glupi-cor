//! Адаптер установленного Hermes: профиль, каталоги навыков, дубли, ожидающие
//! согласования. Только чтение через CLI Hermes; исходный код Hermes не меняется.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;
use serde_json::Value;

use crate::error::{AppError, Result};
use crate::util::home_dir;

#[derive(Debug, Clone)]
pub struct ProfileInfo {
    pub profile: String,
    pub profile_dir: PathBuf,
    pub create_dir: PathBuf,
    pub external_dirs: Vec<PathBuf>,
    /// Уникальные корни в порядке приоритета: create_dir, затем external_dirs.
    pub skills_roots: Vec<PathBuf>,
    pub hermes_version: String,
    pub platform: String,
}

#[derive(Debug, Clone, Deserialize)]
struct SkillsConfig {
    #[serde(default)]
    create_dir: Option<String>,
    #[serde(default)]
    external_dirs: Vec<String>,
}

fn hermes_bin() -> String {
    if let Ok(b) = std::env::var("GLUPI_CORE_HERMES_BIN") {
        if !b.trim().is_empty() {
            return b;
        }
    }
    "hermes".to_string()
}

pub fn run_hermes(args: &[&str]) -> Result<String> {
    let out = Command::new(hermes_bin())
        .args(args)
        .output()
        .map_err(|e| {
            AppError::data(
                "hermes_not_found",
                format!("не удалось запустить Hermes: {e}"),
            )
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let line = stderr
            .lines()
            .next()
            .unwrap_or("команда завершилась с ошибкой");
        return Err(AppError::data("hermes_error", format!("Hermes: {line}")));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn expand_tilde(p: &str) -> PathBuf {
    let p = p.trim();
    if let Some(rest) = p.strip_prefix("~/") {
        home_dir().join(rest)
    } else if p == "~" {
        home_dir()
    } else {
        PathBuf::from(p)
    }
}

fn norm_root(p: PathBuf) -> PathBuf {
    // Убираем завершающий слэш и канонизируем существующий путь, чтобы
    // сравнение корней не зависело от формы записи.
    let trimmed = if p.as_os_str().len() > 1 {
        p.clone()
    } else {
        p
    };
    if let Ok(c) = fs::canonicalize(&trimmed) {
        c
    } else {
        trimmed
    }
}

pub fn hermes_version() -> Result<String> {
    let out = run_hermes(&["--version"])?;
    let line = out.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    if line.is_empty() {
        return Err(AppError::data(
            "hermes_error",
            "не удалось определить версию Hermes",
        ));
    }
    Ok(line.trim().to_string())
}

fn parse_profile_output(out: &str) -> Option<(String, PathBuf)> {
    let mut active = None;
    let mut path = None;
    for line in out.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("Active profile:") {
            active = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Path:") {
            path = Some(expand_tilde(v.trim()));
        }
    }
    match (active, path) {
        (Some(a), Some(p)) => Some((a, p)),
        _ => None,
    }
}

pub fn query_profile(profile: &str) -> Result<ProfileInfo> {
    if profile.trim().is_empty() || profile.contains('/') || profile.contains('\\') {
        return Err(AppError::data("bad_profile", "некорректное имя профиля"));
    }
    let version = hermes_version()?;
    let out = run_hermes(&["-p", profile, "profile"])?;
    let (active, mut profile_dir) = parse_profile_output(&out).ok_or_else(|| {
        AppError::data(
            "hermes_profile_parse",
            "не удалось разобрать вывод `hermes -p <профиль> profile`",
        )
    })?;
    if active != profile {
        return Err(AppError::data(
            "profile_mismatch",
            format!(
                "Hermes выбрал профиль {active} вместо запрошенного {profile}; переключение на default запрещено"
            ),
        ));
    }
    if !profile_dir.is_absolute() {
        return Err(AppError::data(
            "bad_profile_path",
            "путь профиля не является абсолютным",
        ));
    }
    if let Ok(c) = fs::canonicalize(&profile_dir) {
        profile_dir = c;
    }
    if !profile_dir.is_dir() {
        return Err(AppError::data(
            "bad_profile_path",
            format!("каталог профиля не найден: {}", profile_dir.display()),
        ));
    }

    // Один запрос за всем разделом skills; при неудаче — резервные запросы.
    let skills_json = run_hermes(&["-p", profile, "config", "get", "skills", "--json"])
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(s.trim()).ok());
    let mut create_dir_from_json = Vec::new();
    let mut external_dirs: Vec<PathBuf> = Vec::new();
    if let Some(v) = skills_json {
        if let Ok(cfg) = serde_json::from_value::<SkillsConfig>(v) {
            if let Some(c) = cfg.create_dir {
                create_dir_from_json.push(expand_tilde(&c));
            }
            for d in cfg.external_dirs {
                external_dirs.push(expand_tilde(&d));
            }
        }
    }
    let create_vals = if !create_dir_from_json.is_empty() {
        create_dir_from_json
    } else {
        let s = run_hermes(&[
            "-p",
            profile,
            "config",
            "get",
            "skills.create_dir",
            "--json",
        ])
        .unwrap_or_default();
        let s = s.trim().trim_matches('"').to_string();
        if s.is_empty() || s == "null" {
            Vec::new()
        } else {
            vec![expand_tilde(&s)]
        }
    };
    if external_dirs.is_empty() {
        if let Ok(s) = run_hermes(&[
            "-p",
            profile,
            "config",
            "get",
            "skills.external_dirs",
            "--json",
        ]) {
            if let Ok(list) = serde_json::from_str::<Vec<String>>(s.trim()) {
                external_dirs = list.iter().map(|x| expand_tilde(x)).collect();
            }
        }
    }
    let create_dir = create_vals
        .first()
        .cloned()
        .ok_or_else(|| AppError::data("bad_profile", "не задан skills.create_dir"))?;
    if !create_dir.is_dir() {
        return Err(AppError::data(
            "bad_profile",
            format!(
                "каталог навыков create_dir не найден: {}",
                create_dir.display()
            ),
        ));
    }
    let create_dir = norm_root(create_dir);
    let mut roots = vec![create_dir.clone()];
    let mut ext_norm = Vec::new();
    for d in external_dirs {
        let n = norm_root(d);
        ext_norm.push(n.clone());
        if !roots.contains(&n) {
            roots.push(n);
        }
    }
    let platform = if cfg!(windows) { "windows" } else { "linux" }.to_string();
    Ok(ProfileInfo {
        profile: profile.to_string(),
        profile_dir,
        create_dir,
        external_dirs: ext_norm,
        skills_roots: roots,
        hermes_version: version,
        platform,
    })
}

#[derive(Debug, Clone)]
pub struct SkillCandidate {
    pub id: String,
    pub root_index: usize,
    pub rel_dir: String,
    pub path: PathBuf,
    pub name: Option<String>,
    pub description: Option<String>,
}

/// Рекурсивный поиск навыков в корнях (до 4 уровней). Каталог с SKILL.md
/// считается навыком, внутрь него поиск не продолжается.
pub fn discover_skills(roots: &[PathBuf]) -> Vec<SkillCandidate> {
    let mut out = Vec::new();
    for (idx, root) in roots.iter().enumerate() {
        scan_skills_dir(root, root, idx, 0, &mut out);
    }
    out.sort_by(|a, b| a.id.cmp(&b.id).then(a.root_index.cmp(&b.root_index)));
    out
}

fn scan_skills_dir(
    root: &Path,
    dir: &Path,
    root_index: usize,
    depth: usize,
    out: &mut Vec<SkillCandidate>,
) {
    if depth > 4 {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for d in dirs {
        let name = match d.file_name().and_then(|s| s.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if name.starts_with('.')
            || matches!(name, "node_modules" | "__pycache__" | "target" | "venv")
        {
            continue;
        }
        let md = fs::symlink_metadata(&d);
        if let Ok(m) = md {
            if m.file_type().is_symlink() {
                continue;
            }
        }
        let skill_md = d.join("SKILL.md");
        if skill_md.is_file() {
            let rel = d
                .strip_prefix(root)
                .unwrap_or(&d)
                .to_string_lossy()
                .replace('\\', "/");
            let (fm_name, fm_desc) = read_frontmatter(&skill_md);
            out.push(SkillCandidate {
                id: rel.clone(),
                root_index,
                rel_dir: rel,
                path: d.clone(),
                name: fm_name,
                description: fm_desc,
            });
        } else {
            scan_skills_dir(root, &d, root_index, depth + 1, out);
        }
    }
}

/// Разбор заголовка SKILL.md: frontmatter между строками `---`.
pub fn parse_frontmatter(content: &str) -> Option<(String, String)> {
    let mut lines = content.lines();
    if lines.next()?.trim() != "---" {
        return None;
    }
    let mut name = None;
    let mut desc = None;
    for line in lines {
        let t = line.trim();
        if t == "---" {
            break;
        }
        if let Some(v) = t.strip_prefix("name:") {
            name = Some(unquote(v.trim()));
        } else if let Some(v) = t.strip_prefix("description:") {
            desc = Some(unquote(v.trim()));
        }
    }
    match (name, desc) {
        (Some(n), Some(d)) if !n.is_empty() && !d.is_empty() => Some((n, d)),
        _ => None,
    }
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn read_frontmatter(path: &Path) -> (Option<String>, Option<String>) {
    let Ok(bytes) = fs::read(path) else {
        return (None, None);
    };
    let limit = bytes.len().min(16 * 1024);
    let text = String::from_utf8_lossy(&bytes[..limit]);
    match parse_frontmatter(&text) {
        Some((n, d)) => (Some(n), Some(Some(d)).flatten()),
        None => (None, None),
    }
}

/// Дубли навыков по имени: одна и та же копия в разных каталогах/категориях.
pub fn duplicate_skills(cands: &[SkillCandidate]) -> BTreeMap<String, Vec<SkillCandidate>> {
    let mut by_id: BTreeMap<String, Vec<SkillCandidate>> = BTreeMap::new();
    for c in cands {
        let name = c
            .name
            .clone()
            .unwrap_or_else(|| c.id.rsplit('/').next().unwrap_or(&c.id).to_string());
        by_id.entry(name).or_default().push(c.clone());
    }
    by_id.retain(|_, v| v.len() > 1);
    by_id
}

pub fn pending_dir(profile_dir: &Path) -> PathBuf {
    profile_dir.join("pending")
}

/// Есть ли в очереди согласований Hermes правки, затрагивающие навык/путь.
pub fn has_pending_skill_approval(profile_dir: &Path, skill_id: &str, logical_path: &str) -> bool {
    let dir = pending_dir(profile_dir).join("skills");
    if !dir.is_dir() {
        return false;
    }
    let needle_id = skill_id.to_lowercase();
    let needle_path = logical_path.to_lowercase();
    let mut stack = vec![dir];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let fname = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_lowercase();
            if fname.contains(&needle_id) || fname.contains(&needle_path) {
                return true;
            }
            if let Ok(md) = fs::metadata(&p) {
                if md.len() <= 256 * 1024 {
                    if let Ok(bytes) = fs::read(&p) {
                        let text = String::from_utf8_lossy(&bytes).to_lowercase();
                        if text.contains(&needle_id) || text.contains(&needle_path) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// Заблокированные / отключённые навыки по данным конфигурации Hermes.
pub fn blocked_skills(profile: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(s) = run_hermes(&["-p", profile, "config", "get", "skills", "--json"]) else {
        return out;
    };
    let Ok(v) = serde_json::from_str::<Value>(s.trim()) else {
        return out;
    };
    if let Some(obj) = v.as_object() {
        for key in ["blocked", "blocked_skills", "disabled", "disabled_skills"] {
            if let Some(arr) = obj.get(key).and_then(|x| x.as_array()) {
                for item in arr {
                    if let Some(name) = item.as_str() {
                        out.insert(name.to_string());
                    }
                }
            }
        }
    }
    out
}
