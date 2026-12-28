//! Локальное хранилище приложения (отдельно для пары «устройство + группа»).

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::error::{AppError, Result};
use crate::util::{secure_dir, state_root, write_atomic};

pub const HISTORY_LIMIT: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileMeta {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaseState {
    pub format_version: u32,
    pub group_id: String,
    pub revision_id: String,
    pub commit: String,
    pub accepted_at_utc: String,
    pub files: Vec<FileMeta>,
    #[serde(default)]
    pub detached: Vec<String>,
}

impl BaseState {
    pub fn file_map(&self) -> std::collections::BTreeMap<String, FileMeta> {
        self.files
            .iter()
            .map(|f| (f.path.clone(), f.clone()))
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RemoteMeta {
    pub commit: String,
    pub revision_id: String,
    pub fetched_at_utc: String,
    pub ciphertext_sha256: String,
    #[serde(default)]
    pub parent_commit: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub op_id: String,
    pub plan_id: String,
    pub finished_at_utc: String,
    pub revision_id: String,
    pub commit: Option<String>,
    pub backup_id: Option<String>,
    pub snapshot_id: String,
    pub incoming: usize,
    pub outgoing: usize,
    pub deletions: usize,
    pub conflicts: usize,
    pub blocked: usize,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HistoryFile {
    pub format_version: u32,
    pub entries: Vec<HistoryEntry>,
}

#[derive(Debug, Clone)]
pub struct Store {
    pub root: PathBuf,
    pub group_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivePointer {
    pub group_id: String,
}

impl Store {
    pub fn new_with_root(root: PathBuf) -> Self {
        Self {
            group_dir: root.clone(),
            root,
        }
    }

    pub fn open_active() -> Result<Self> {
        let root = state_root();
        secure_dir(&root)?;
        let active_path = root.join("active.json");
        if !active_path.exists() {
            return Err(AppError::data(
                "not_initialized",
                "синхронизация не настроена: выполните glupi-core sync init",
            ));
        }
        let data = fs::read_to_string(&active_path)?;
        let ptr: ActivePointer = serde_json::from_str(&data)?;
        let group_dir = root.join("groups").join(&ptr.group_id);
        if !group_dir.is_dir() {
            return Err(AppError::data(
                "not_initialized",
                "каталог группы не найден: выполните sync init",
            ));
        }
        Ok(Self { root, group_dir })
    }

    pub fn init_group(state_root_path: &Path, group_id: &str) -> Result<Self> {
        secure_dir(state_root_path)?;
        let groups = state_root_path.join("groups");
        secure_dir(&groups)?;
        let group_dir = groups.join(group_id);
        secure_dir(&group_dir)?;
        for sub in ["plans", "snapshots", "cache", "backups", "conflicts"] {
            secure_dir(&group_dir.join(sub))?;
        }
        let active = ActivePointer {
            group_id: group_id.to_string(),
        };
        write_atomic(
            &state_root_path.join("active.json"),
            &serde_json::to_vec_pretty(&active)?,
            0o600,
        )?;
        Ok(Self {
            root: state_root_path.to_path_buf(),
            group_dir,
        })
    }

    pub fn config_path(&self) -> PathBuf {
        self.group_dir.join("config.json")
    }
    pub fn base_path(&self) -> PathBuf {
        self.group_dir.join("base.json")
    }
    pub fn journal_path(&self) -> PathBuf {
        self.group_dir.join("journal.json")
    }
    pub fn history_path(&self) -> PathBuf {
        self.group_dir.join("history.json")
    }
    pub fn status_path(&self) -> PathBuf {
        self.group_dir.join("status.json")
    }
    pub fn lock_path(&self) -> PathBuf {
        self.group_dir.join("lock")
    }
    pub fn git_dir(&self) -> PathBuf {
        self.group_dir.join("git")
    }
    pub fn plans_dir(&self) -> PathBuf {
        self.group_dir.join("plans")
    }
    pub fn plan_path(&self, plan_id: &str) -> PathBuf {
        self.plans_dir().join(format!("{plan_id}.json"))
    }
    pub fn snapshots_dir(&self) -> PathBuf {
        self.group_dir.join("snapshots")
    }
    pub fn snapshot_path(&self, revision_id: &str) -> PathBuf {
        self.snapshots_dir().join(format!("{revision_id}.age"))
    }
    pub fn cache_dir(&self) -> PathBuf {
        self.group_dir.join("cache")
    }
    pub fn remote_blob_path(&self) -> PathBuf {
        self.cache_dir().join("remote.snapshot.age")
    }
    pub fn remote_meta_path(&self) -> PathBuf {
        self.cache_dir().join("remote.meta.json")
    }
    pub fn backups_dir(&self) -> PathBuf {
        self.group_dir.join("backups")
    }
    pub fn conflicts_dir(&self) -> PathBuf {
        self.group_dir.join("conflicts")
    }
    pub fn bg_state_path(&self) -> PathBuf {
        self.group_dir.join("bg_state.json")
    }

    pub fn load_config(&self) -> Result<Config> {
        let data = fs::read_to_string(self.config_path()).map_err(|e| {
            AppError::data(
                "not_initialized",
                format!("не удалось прочитать настройки: {e}"),
            )
        })?;
        let cfg: Config = serde_json::from_str(&data)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn save_config(&self, cfg: &Config) -> Result<()> {
        cfg.validate()?;
        let data = serde_json::to_vec_pretty(cfg)?;
        write_atomic(&self.config_path(), &data, 0o600)
    }

    pub fn load_base(&self) -> Result<Option<BaseState>> {
        let p = self.base_path();
        if !p.exists() {
            return Ok(None);
        }
        let b: BaseState = serde_json::from_str(&fs::read_to_string(&p)?)?;
        Ok(Some(b))
    }

    pub fn save_base(&self, base: &BaseState) -> Result<()> {
        write_atomic(&self.base_path(), &serde_json::to_vec_pretty(base)?, 0o600)
    }

    pub fn save_remote_meta(&self, meta: &RemoteMeta) -> Result<()> {
        write_atomic(
            &self.remote_meta_path(),
            &serde_json::to_vec_pretty(meta)?,
            0o600,
        )
    }

    pub fn load_remote_meta(&self) -> Result<Option<RemoteMeta>> {
        let p = self.remote_meta_path();
        if !p.exists() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_str(&fs::read_to_string(p)?)?))
    }

    pub fn save_remote_blob(&self, blob: &[u8]) -> Result<()> {
        write_atomic(&self.remote_blob_path(), blob, 0o600)
    }

    pub fn load_remote_blob(&self) -> Result<Vec<u8>> {
        fs::read(self.remote_blob_path())
            .map_err(|_| AppError::data("no_cached_snapshot", "нет кэша удалённого снимка"))
    }

    pub fn save_snapshot_blob(&self, revision_id: &str, blob: &[u8]) -> Result<()> {
        secure_dir(&self.snapshots_dir())?;
        write_atomic(&self.snapshot_path(revision_id), blob, 0o600)
    }

    pub fn load_snapshot_blob(&self, revision_id: &str) -> Result<Vec<u8>> {
        let p = self.snapshot_path(revision_id);
        fs::read(&p).map_err(|_| {
            AppError::data(
                "unknown_snapshot",
                format!("снимок {revision_id} отсутствует в локальной истории"),
            )
        })
    }

    pub fn save_plan_json(&self, plan_id: &str, json: &[u8]) -> Result<()> {
        secure_dir(&self.plans_dir())?;
        write_atomic(&self.plan_path(plan_id), json, 0o600)
    }

    pub fn load_plan_json(&self, plan_id: &str) -> Result<Vec<u8>> {
        // Защита от path traversal в ID плана: только [a-f0-9].
        if plan_id.len() < 8 || !plan_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AppError::data("bad_plan_id", "некорректный ID плана"));
        }
        fs::read(self.plan_path(plan_id))
            .map_err(|_| AppError::data("unknown_plan", format!("план {plan_id} не найден")))
    }

    pub fn load_history(&self) -> Result<HistoryFile> {
        let p = self.history_path();
        if !p.exists() {
            return Ok(HistoryFile {
                format_version: 1,
                entries: Vec::new(),
            });
        }
        let mut h: HistoryFile = serde_json::from_str(&fs::read_to_string(p)?)?;
        h.format_version = 1;
        Ok(h)
    }

    pub fn save_history(&self, h: &HistoryFile) -> Result<()> {
        write_atomic(&self.history_path(), &serde_json::to_vec_pretty(h)?, 0o600)
    }

    pub fn append_history(&self, entry: HistoryEntry) -> Result<()> {
        let mut h = self.load_history()?;
        h.entries.push(entry);
        if h.entries.len() > HISTORY_LIMIT {
            let drop = h.entries.len() - HISTORY_LIMIT;
            h.entries.drain(0..drop);
        }
        self.save_history(&h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_id_rejects_traversal() {
        let t = tempfile::tempdir().unwrap();
        let s = Store::new_with_root(t.path().to_path_buf());
        assert!(s.load_plan_json("../../etc/passwd").is_err());
        assert!(s.load_plan_json("short").is_err());
    }
}
