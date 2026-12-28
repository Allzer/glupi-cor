//! Настройки устройства и разрешительный список общих данных.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{AppError, Result};
use crate::pathsafe::{
    validate_logical_path, validate_rel_path, ALLOWED_IDENTITY_SOUL, ALLOWED_MEMORY_AGENT,
    ALLOWED_MEMORY_USER,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillScope {
    /// Логический ID навыка, совпадает с относительным путём папки навыка
    /// внутри корня (может включать категорию, например `productivity/x`).
    pub id: String,
    /// Индекс корня в `skills_roots` (0 — create_dir, далее external_dirs).
    pub root_index: usize,
    /// Локальная папка навыка относительно корня.
    pub rel_dir: String,
    /// Явно разрешённые файлы (SKILL.md, справочные материалы, шаблоны).
    pub files: Vec<String>,
    /// Явно разрешённые скрипты (отдельно от прочих файлов).
    pub scripts: Vec<String>,
}

impl SkillScope {
    pub fn all_files(&self) -> impl Iterator<Item = &String> {
        self.files.iter().chain(self.scripts.iter())
    }

    pub fn contains_rel(&self, rel: &str) -> bool {
        self.files.iter().any(|f| f == rel) || self.scripts.iter().any(|s| s == rel)
    }

    pub fn logical_path(&self, rel: &str) -> String {
        format!("skills/{}/{}", self.id, rel)
    }

    pub fn validate(&self) -> Result<()> {
        validate_rel_path(&self.id)?;
        validate_rel_path(&self.rel_dir)?;
        if self.id.eq_ignore_ascii_case("syncbrain")
            || self
                .id
                .split('/')
                .any(|s| s.eq_ignore_ascii_case("syncbrain"))
        {
            return Err(AppError::data(
                "forbidden_skill",
                "навык syncbrain синхронизатор всегда остаётся локальным",
            ));
        }
        if !self.files.iter().any(|f| f == "SKILL.md") {
            return Err(AppError::data(
                "incomplete_skill",
                format!("навык {} должен включать SKILL.md", self.id),
            ));
        }
        for f in self.all_files() {
            validate_rel_path(f)?;
            if self.files.contains(f) && looks_like_script(f) {
                return Err(AppError::data(
                    "script_requires_approval",
                    format!(
                        "скрипт {f} навыка {} должен быть разрешён отдельно",
                        self.id
                    ),
                ));
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for f in self.all_files() {
            if !seen.insert(f.clone()) {
                return Err(AppError::data(
                    "bad_scope",
                    format!("файл {f} указан дважды в навыке {}", self.id),
                ));
            }
        }
        Ok(())
    }
}

pub fn looks_like_script(name: &str) -> bool {
    let lower = name.to_lowercase();
    let exts = [
        ".sh", ".bash", ".zsh", ".fish", ".py", ".rb", ".pl", ".js", ".mjs", ".cjs", ".ts", ".ps1",
        ".bat", ".cmd", ".exe", ".dll", ".so", ".bin", ".php", ".lua", ".awk", ".sed",
    ];
    exts.iter().any(|e| lower.ends_with(e))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Scope {
    #[serde(default)]
    pub skills: Vec<SkillScope>,
    #[serde(default)]
    pub soul: bool,
    #[serde(default)]
    pub user_memory: bool,
    #[serde(default)]
    pub agent_memory: bool,
}

/// Куда локально отображается логический путь.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalTarget {
    /// Корень, ниже которого проверяется отсутствие ссылок.
    pub root: PathBuf,
    /// Путь относительно корня (с учётом категории/имени папки).
    pub rel: String,
    /// Является ли файл скриптом (для пометок в плане).
    pub is_script: bool,
}

impl Scope {
    pub fn validate(&self) -> Result<()> {
        let mut ids = std::collections::BTreeSet::new();
        for s in &self.skills {
            s.validate()?;
            if !ids.insert(s.id.clone()) {
                return Err(AppError::data(
                    "bad_scope",
                    format!("навык {} указан в scope дважды", s.id),
                ));
            }
        }
        Ok(())
    }

    /// Все логические пути, разрешённые текущим scope (включая отсутствующие
    /// на диске файлы — их состояние читается отдельно).
    pub fn logical_paths(&self) -> Vec<String> {
        let mut out = Vec::new();
        for s in &self.skills {
            for f in s.all_files() {
                out.push(s.logical_path(f));
            }
        }
        if self.soul {
            out.push(ALLOWED_IDENTITY_SOUL.to_string());
        }
        if self.user_memory {
            out.push(ALLOWED_MEMORY_USER.to_string());
        }
        if self.agent_memory {
            out.push(ALLOWED_MEMORY_AGENT.to_string());
        }
        out.sort();
        out.dedup();
        out
    }

    pub fn skill(&self, id: &str) -> Option<&SkillScope> {
        self.skills.iter().find(|s| s.id == id)
    }

    pub fn skill_mut(&mut self, id: &str) -> Option<&mut SkillScope> {
        self.skills.iter_mut().find(|s| s.id == id)
    }

    /// Разрешает логический путь в локальный. Абсолютные пути извне не
    /// принимаются: отображение строится только из настроек этого устройства.
    pub fn target_for(&self, cfg: &Config, logical: &str) -> Option<LocalTarget> {
        match logical {
            ALLOWED_IDENTITY_SOUL if self.soul => Some(LocalTarget {
                root: cfg.profile_dir.clone(),
                rel: "SOUL.md".into(),
                is_script: false,
            }),
            ALLOWED_MEMORY_USER if self.user_memory => Some(LocalTarget {
                root: cfg.profile_dir.clone(),
                rel: "memories/USER.md".into(),
                is_script: false,
            }),
            ALLOWED_MEMORY_AGENT if self.agent_memory => Some(LocalTarget {
                root: cfg.profile_dir.clone(),
                rel: "memories/MEMORY.md".into(),
                is_script: false,
            }),
            p if p.starts_with("skills/") => {
                let rest = &p["skills/".len()..];
                let mut matched: Vec<&SkillScope> = self
                    .skills
                    .iter()
                    .filter(|sc| {
                        rest.strip_prefix(&format!("{}/", sc.id))
                            .map(|rel| sc.contains_rel(rel))
                            .unwrap_or(false)
                    })
                    .collect();
                matched.sort_by_key(|a| std::cmp::Reverse(a.id.len()));
                let sc = *matched.first()?;
                let rel = rest.strip_prefix(&format!("{}/", sc.id))?;
                let root = cfg.skills_roots.get(sc.root_index)?.clone();
                let full_rel = format!("{}/{}", sc.rel_dir.trim_end_matches('/'), rel);
                Some(LocalTarget {
                    root,
                    rel: full_rel,
                    is_script: sc.scripts.iter().any(|s| s == rel),
                })
            }
            _ => None,
        }
    }

    /// Разделяет логический путь `skills/<id>/<файл>` на ID навыка из scope и
    /// относительный путь файла (учитывая категории и вложенные папки).
    pub fn split_skill_logical(&self, logical: &str) -> Option<(String, String)> {
        let rest = logical.strip_prefix("skills/")?;
        let mut skills: Vec<&SkillScope> = self.skills.iter().collect();
        skills.sort_by_key(|a| std::cmp::Reverse(a.id.len()));
        for sc in skills {
            if let Some(rel) = rest.strip_prefix(&format!("{}/", sc.id)) {
                if !rel.is_empty() && validate_rel_path(rel).is_ok() {
                    return Some((sc.id.clone(), rel.to_string()));
                }
            }
        }
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub format_version: u32,
    pub group_id: String,
    pub device_id: String,
    pub device_name: String,
    pub profile: String,
    pub profile_dir: PathBuf,
    pub skills_roots: Vec<PathBuf>,
    pub create_dir: PathBuf,
    pub external_dirs: Vec<PathBuf>,
    pub remote_url: String,
    pub scope: Scope,
    /// Пути, исключённые владельцем локально и ещё не отражённые в снимке.
    #[serde(default)]
    pub pending_detach: Vec<String>,
    /// Согласие владельца на хранение фразы в системном хранилище ОС.
    #[serde(default)]
    pub keychain_consent: bool,
    pub created_at_utc: String,
    pub hermes_version: String,
    pub platform: String,
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.format_version != 1 {
            return Err(AppError::data(
                "unsupported_config",
                "неизвестная версия конфигурации",
            ));
        }
        if self.group_id.trim().is_empty() || self.device_id.trim().is_empty() {
            return Err(AppError::data(
                "bad_config",
                "пустой group_id или device_id",
            ));
        }
        if self.skills_roots.is_empty() || !self.skills_roots.contains(&self.create_dir) {
            return Err(AppError::data("bad_config", "каталог навыков не настроен"));
        }
        for s in &self.scope.skills {
            if s.root_index >= self.skills_roots.len() {
                return Err(AppError::data(
                    "bad_config",
                    format!("некорректный root_index у навыка {}", s.id),
                ));
            }
        }
        self.scope.validate()?;
        let mut pending = self.pending_detach.clone();
        for p in &pending {
            validate_logical_path(p)?;
        }
        pending.sort();
        pending.dedup();
        Ok(())
    }

    pub fn scope_sorted(&self) -> Scope {
        let mut s = self.scope.clone();
        s.skills.sort_by(|a, b| a.id.cmp(&b.id));
        for k in &mut s.skills {
            k.files.sort();
            k.scripts.sort();
        }
        s
    }
}
