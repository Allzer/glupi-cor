//! Применение плана, журнал операций, подготовка файлов на том же томе,
//! публикация через fast-forward push и восстановление после сбоев.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use fs2::FileExt;
use serde::{Deserialize, Serialize};

use crate::compare::{ItemKind, PlanItem};
use crate::config::Config;
use crate::error::{AppError, Result};
use crate::fault::crash_point;
use crate::git::{local_remote_allowed, validate_remote_url, Git, PushOutcome};
use crate::pathsafe::{
    ensure_safe_local_path, prepare_destination, read_local_file_limited, ReadOutcome,
    LIMIT_FILE_BYTES,
};
use crate::plan::{
    load_manual_bytes, load_plan, verify_plan_still_valid, Counts, Plan, Resolution,
};
use crate::secrets::LineReader;
use crate::snapshot::{decrypt_snapshot, encrypt_bytes, encrypt_snapshot, Snapshot};
use crate::store::{BaseState, FileMeta, HistoryEntry, RemoteMeta, Store};
use crate::sync::{fetch_remote, RemoteState};
use crate::util::{b64_encode, now_utc_rfc3339, random_id, restrict_mode, write_atomic};
use crate::validate::{collect_local, validate_snapshot_contents};

pub const JOURNAL_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedEntry {
    pub logical: String,
    pub old: Option<FileMeta>,
    pub new: Option<FileMeta>,
    pub temp_path: Option<String>,
    pub done: bool,
    #[serde(default)]
    pub skipped_foreign: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Journal {
    pub format_version: u32,
    pub op_id: String,
    pub plan_id: String,
    pub group_id: String,
    pub device_id: String,
    pub created_at_utc: String,
    /// prepared | published
    pub phase: String,
    pub backup_id: String,
    pub base_before_revision: Option<String>,
    pub base_before_commit: Option<String>,
    pub remote_commit_before: String,
    pub remote_revision_before: String,
    pub target_revision: String,
    pub target_commit: Option<String>,
    pub publish_commit: Option<String>,
    pub restore_of: Option<String>,
    pub description: String,
    pub counts: Counts,
    pub staged: Vec<StagedEntry>,
}

#[derive(Debug, Clone)]
pub struct ApplyOptions {
    pub interactive: bool,
    pub yes: bool,
    pub confirm_deletions: bool,
}

pub struct LockGuard {
    _file: File,
}

pub fn acquire_lock(store: &Store) -> Result<LockGuard> {
    let lock_path = store.lock_path();
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
        restrict_mode(parent, 0o700)?;
    }
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    match f.try_lock_exclusive() {
        Ok(()) => Ok(LockGuard { _file: f }),
        Err(_) => Err(AppError::busy(
            "profile_busy",
            "локальный профиль занят или идёт другая синхронизация",
        )),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct BackupFile {
    format_version: u32,
    group_id: String,
    revision_before: Option<String>,
    created_at_utc: String,
    files: Vec<BackupEntry>,
    absent: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupEntry {
    path: String,
    size: u64,
    sha256: String,
    content_b64: String,
}

fn make_backup(
    store: &Store,
    cfg: &Config,
    base: Option<&BaseState>,
    passphrase: &str,
    op_id: &str,
) -> Result<()> {
    let local = collect_local(cfg);
    let mut files = Vec::new();
    let mut absent = Vec::new();
    for logical in cfg.scope.logical_paths() {
        match local.obs.get(&logical) {
            Some(crate::validate::LocalObs::Present { sha256, size }) => {
                let bytes = local.contents.get(&logical).cloned().unwrap_or_default();
                files.push(BackupEntry {
                    path: logical,
                    size: *size,
                    sha256: sha256.clone(),
                    content_b64: b64_encode(&bytes),
                });
            }
            Some(crate::validate::LocalObs::Absent) => absent.push(logical),
            Some(crate::validate::LocalObs::Failed { code }) => {
                return Err(AppError::data(
                    code.clone(),
                    "резервная копия невозможна: файл не прочитан",
                ));
            }
            None => {}
        }
    }
    let b = BackupFile {
        format_version: 1,
        group_id: cfg.group_id.clone(),
        revision_before: base.map(|b| b.revision_id.clone()),
        created_at_utc: now_utc_rfc3339(),
        files,
        absent,
    };
    let plain = serde_json::to_vec(&b)?;
    let enc = encrypt_bytes(&plain, passphrase)?;
    crate::util::secure_dir(&store.backups_dir())?;
    write_atomic(
        &store.backups_dir().join(format!("{op_id}.age")),
        &enc,
        0o600,
    )?;
    Ok(())
}

fn cleanup_temp(entry: &StagedEntry) {
    if let Some(p) = &entry.temp_path {
        let _ = fs::remove_file(p);
    }
}

/// Сохранение локальных прав существующего файла при замене; для нового
/// файла выставляются обычные права 0644 (Unix).
fn prepare_temp_perms(dest: &Path, tmp: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(dest)
            .map(|m| m.permissions().mode() & 0o7777)
            .unwrap_or(0o644);
        fs::set_permissions(tmp, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        if let Ok(md) = fs::symlink_metadata(dest) {
            fs::set_permissions(tmp, md.permissions())?;
        }
    }
    let _ = dest;
    Ok(())
}

fn cleanup_journal_temps(journal: &Journal) {
    for e in &journal.staged {
        cleanup_temp(e);
    }
}

#[derive(Debug, Clone)]
pub enum LocalOpKind {
    Write(Vec<u8>),
    Delete,
}

#[derive(Debug, Clone)]
pub struct LocalOp {
    pub logical: String,
    pub old: Option<FileMeta>,
    pub new: Option<FileMeta>,
    pub kind: LocalOpKind,
}

pub struct ApplyOutcome {
    pub applied: bool,
    pub message: String,
    pub skipped_foreign: Vec<String>,
    pub exit_code: i32,
}

struct Prepared {
    local_ops: Vec<LocalOp>,
    publish_needed: bool,
    new_snapshot: Option<Snapshot>,
    new_blob: Option<Vec<u8>>,
    has_deletion: bool,
    /// Локальные файлы, содержимое которых уходит в публикуемый снимок.
    local_origin: BTreeMap<String, FileMeta>,
}

fn local_meta_to_bytes(
    store: &Store,
    res: Option<&Resolution>,
    item: &PlanItem,
    passphrase: &str,
) -> Result<Option<Vec<u8>>> {
    match res {
        Some(r @ Resolution::Manual { .. }) => Ok(Some(load_manual_bytes(store, r, passphrase)?)),
        _ => {
            let _ = item;
            Err(AppError::data("bad_resolution", "ожидалась ручная версия"))
        }
    }
}

fn prepare_operations(
    store: &Store,
    cfg: &Config,
    plan: &Plan,
    remote: &RemoteState,
    base: Option<&BaseState>,
    passphrase: &str,
) -> Result<Prepared> {
    let remote_contents: BTreeMap<String, Vec<u8>> =
        remote.snapshot.decoded_files()?.into_iter().collect();
    let mut desired_files = remote_contents.clone();
    let mut desired_detached: BTreeSet<String> = remote.snapshot.detached.iter().cloned().collect();
    let restore_source: Option<Snapshot> = if let Some(ri) = &plan.restore {
        let blob = store.load_snapshot_blob(&ri.source_revision)?;
        let snap = decrypt_snapshot(&blob, passphrase, Some(&cfg.group_id))?;
        let contents: BTreeMap<String, Vec<u8>> = snap.decoded_files()?.into_iter().collect();
        desired_files = contents;
        desired_detached = snap.detached.iter().cloned().collect();
        Some(snap)
    } else {
        None
    };
    let source_contents: BTreeMap<String, Vec<u8>> = if restore_source.is_some() {
        desired_files.clone()
    } else {
        remote_contents.clone()
    };

    let local_now = collect_local(cfg);
    let mut local_ops: Vec<LocalOp> = Vec::new();
    let mut local_write_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut local_origin: BTreeMap<String, FileMeta> = BTreeMap::new();

    let push_local_op = |op: LocalOp, ops: &mut Vec<LocalOp>, idx: &mut BTreeMap<String, usize>| {
        if let Some(&i) = idx.get(&op.logical) {
            ops[i] = op;
        } else {
            idx.insert(op.logical.clone(), ops.len());
            ops.push(op);
        }
    };

    for item in &plan.items {
        let res = plan.resolutions.get(&item.item_id);
        match item.kind {
            ItemKind::Incoming | ItemKind::RestoreLocal | ItemKind::RestoreBoth => {
                let src = source_contents.get(&item.path).ok_or_else(|| {
                    AppError::data(
                        "bad_plan",
                        format!("нет содержимого для получения {}", item.path),
                    )
                })?;
                if let Some(r) = &item.remote {
                    if crate::util::sha256_hex(src) != r.sha256 {
                        return Err(AppError::data(
                            "bad_plan",
                            format!("хеш источника не совпадает для {}", item.path),
                        ));
                    }
                }
                let new_meta = FileMeta {
                    path: item.path.clone(),
                    sha256: crate::util::sha256_hex(src),
                    size: src.len() as u64,
                };
                // Если локально уже то же содержимое — записи не будет.
                let already_same = matches!(
                    local_now.obs.get(&item.path),
                    Some(crate::validate::LocalObs::Present { sha256, .. }) if *sha256 == new_meta.sha256
                );
                if !already_same {
                    push_local_op(
                        LocalOp {
                            logical: item.path.clone(),
                            old: item.local.clone(),
                            new: Some(new_meta),
                            kind: LocalOpKind::Write(src.clone()),
                        },
                        &mut local_ops,
                        &mut local_write_index,
                    );
                }
            }
            ItemKind::Outgoing => {
                let bytes = local_now.contents.get(&item.path).ok_or_else(|| {
                    AppError::data(
                        "bad_plan",
                        format!("локальный файл отсутствует для отправки {}", item.path),
                    )
                })?;
                if let Some(l) = &item.local {
                    if crate::util::sha256_hex(bytes) != l.sha256 {
                        return Err(AppError::stale(
                            "local_changed",
                            format!("локальный файл изменился: {}", item.path),
                        ));
                    }
                }
                desired_files.insert(item.path.clone(), bytes.clone());
                local_origin.insert(
                    item.path.clone(),
                    FileMeta {
                        path: item.path.clone(),
                        sha256: crate::util::sha256_hex(bytes),
                        size: bytes.len() as u64,
                    },
                );
            }
            ItemKind::DeleteLocal | ItemKind::RestoreDeleteLocal => {
                if matches!(
                    local_now.obs.get(&item.path),
                    Some(crate::validate::LocalObs::Present { .. })
                ) {
                    push_local_op(
                        LocalOp {
                            logical: item.path.clone(),
                            old: item.local.clone(),
                            new: None,
                            kind: LocalOpKind::Delete,
                        },
                        &mut local_ops,
                        &mut local_write_index,
                    );
                }
            }
            ItemKind::DeleteRemote => {
                desired_files.remove(&item.path);
            }
            ItemKind::RestorePublish => {
                // желаемое состояние S уже в desired_files
            }
            ItemKind::Conflict | ItemKind::RestoreConflict => {
                let Some(r) = res else {
                    return Err(AppError::owner(
                        "conflict_unresolved",
                        format!("конфликт не разрешён: {}", item.path),
                    ));
                };
                match r {
                    Resolution::Local => {
                        if matches!(
                            local_now.obs.get(&item.path),
                            Some(crate::validate::LocalObs::Present { .. })
                        ) {
                            let bytes = local_now.contents.get(&item.path).ok_or_else(|| {
                                AppError::data("bad_plan", "локальный файл не прочитан")
                            })?;
                            if let Some(l) = &item.local {
                                if crate::util::sha256_hex(bytes) != l.sha256 {
                                    return Err(AppError::stale(
                                        "local_changed",
                                        format!("локальный файл изменился: {}", item.path),
                                    ));
                                }
                            }
                            desired_files.insert(item.path.clone(), bytes.clone());
                            local_origin.insert(
                                item.path.clone(),
                                FileMeta {
                                    path: item.path.clone(),
                                    sha256: crate::util::sha256_hex(bytes),
                                    size: bytes.len() as u64,
                                },
                            );
                        } else {
                            desired_files.remove(&item.path);
                        }
                    }
                    Resolution::Remote => {
                        let src = source_contents.get(&item.path).cloned();
                        match src {
                            Some(bytes) => {
                                let new_meta = FileMeta {
                                    path: item.path.clone(),
                                    sha256: crate::util::sha256_hex(&bytes),
                                    size: bytes.len() as u64,
                                };
                                let already_same = matches!(
                                    local_now.obs.get(&item.path),
                                    Some(crate::validate::LocalObs::Present { sha256, .. }) if *sha256 == new_meta.sha256
                                );
                                if !already_same {
                                    push_local_op(
                                        LocalOp {
                                            logical: item.path.clone(),
                                            old: item.local.clone(),
                                            new: Some(new_meta),
                                            kind: LocalOpKind::Write(bytes),
                                        },
                                        &mut local_ops,
                                        &mut local_write_index,
                                    );
                                }
                            }
                            None => {
                                if matches!(
                                    local_now.obs.get(&item.path),
                                    Some(crate::validate::LocalObs::Present { .. })
                                ) {
                                    push_local_op(
                                        LocalOp {
                                            logical: item.path.clone(),
                                            old: item.local.clone(),
                                            new: None,
                                            kind: LocalOpKind::Delete,
                                        },
                                        &mut local_ops,
                                        &mut local_write_index,
                                    );
                                }
                            }
                        }
                    }
                    Resolution::Manual { sha256, size, .. } => {
                        let bytes = local_meta_to_bytes(store, Some(r), item, passphrase)?
                            .ok_or_else(|| AppError::data("bad_plan", "нет ручной версии"))?;
                        if bytes.len() as u64 != *size || crate::util::sha256_hex(&bytes) != *sha256
                        {
                            return Err(AppError::data(
                                "manual_blob_changed",
                                "ручная версия повреждена",
                            ));
                        }
                        let new_meta = FileMeta {
                            path: item.path.clone(),
                            sha256: sha256.clone(),
                            size: *size,
                        };
                        desired_files.insert(item.path.clone(), bytes.clone());
                        push_local_op(
                            LocalOp {
                                logical: item.path.clone(),
                                old: item.local.clone(),
                                new: Some(new_meta),
                                kind: LocalOpKind::Write(bytes),
                            },
                            &mut local_ops,
                            &mut local_write_index,
                        );
                    }
                }
            }
            ItemKind::Detached => {
                if item.detach_direction.as_deref() == Some("publish") {
                    desired_files.remove(&item.path);
                    desired_detached.insert(item.path.clone());
                }
            }
            ItemKind::Adopt => {}
            ItemKind::Blocked | ItemKind::ScopeRequired => {
                return Err(AppError::data(
                    "plan_blocked",
                    format!("план содержит блокировку: {}", item.path),
                ));
            }
        }
    }

    // Ожидающие снятия с обмена пути, исключённые из scope.
    if plan.restore.is_none() {
        let scope_paths: BTreeSet<String> = cfg.scope.logical_paths().into_iter().collect();
        for p in &cfg.pending_detach {
            if !scope_paths.contains(p) {
                desired_files.remove(p);
                desired_detached.insert(p.clone());
            }
        }
    }
    desired_detached.retain(|p| !desired_files.contains_key(p));

    let mut has_deletion = local_ops
        .iter()
        .any(|o| matches!(o.kind, LocalOpKind::Delete));
    for p in remote_contents.keys() {
        if !desired_files.contains_key(p) {
            has_deletion = true;
        }
    }

    // Сравнение желаемого состояния с текущим удалённым снимком.
    let remote_detached: BTreeSet<String> = remote.snapshot.detached.iter().cloned().collect();
    let same_files = desired_files.len() == remote_contents.len()
        && desired_files
            .iter()
            .all(|(k, v)| remote_contents.get(k).map(|r| r == v).unwrap_or(false));
    let publish_needed = !same_files || desired_detached != remote_detached;

    let (new_snapshot, new_blob) = if publish_needed {
        let rev = random_id("r", 10)?;
        let now = now_utc_rfc3339();
        let files: Vec<(String, Vec<u8>)> = desired_files
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let detached: Vec<String> = desired_detached.iter().cloned().collect();
        let snap = Snapshot::from_parts(
            cfg.group_id.clone(),
            Some(remote.meta.commit.clone()),
            rev,
            cfg.device_id.clone(),
            now,
            files,
            detached,
        )?;
        let issues = validate_snapshot_contents(&snap, Some(passphrase));
        if !issues.is_empty() {
            let list: Vec<String> = issues
                .iter()
                .map(|i| format!("{} {}: {}", i.code, i.path, i.detail))
                .collect();
            return Err(AppError::data(issues[0].code, list.join("; ")));
        }
        let blob = encrypt_snapshot(&snap, passphrase)?;
        (Some(snap), Some(blob))
    } else {
        (None, None)
    };
    let _ = base;
    Ok(Prepared {
        local_ops,
        publish_needed,
        new_snapshot,
        new_blob,
        has_deletion,
        local_origin,
    })
}

/// Повторная проверка стабильности локальных источников публикации.
fn verify_local_sources(cfg: &Config, origin: &BTreeMap<String, FileMeta>) -> Result<()> {
    for (logical, meta) in origin {
        let target = cfg.scope.target_for(cfg, logical).ok_or_else(|| {
            AppError::stale("scope_changed", "scope изменился во время публикации")
        })?;
        match read_local_file_limited(&target.root, &target.rel, LIMIT_FILE_BYTES) {
            ReadOutcome::Present { sha256, size, .. }
                if sha256 == meta.sha256 && size == meta.size => {}
            _ => {
                return Err(AppError::stale(
                    "local_changed",
                    format!("локальный файл изменился во время публикации: {logical}"),
                ))
            }
        }
    }
    Ok(())
}

/// Применение плана владельцем. Никаких фоновых применений.
pub fn apply_plan(
    store: &Store,
    cfg: &Config,
    plan_id: &str,
    passphrase: &str,
    opts: &ApplyOptions,
    reader: &mut LineReader,
) -> Result<ApplyOutcome> {
    crate::sync::ensure_no_journal(store)?;
    let _lock = acquire_lock(store)?;
    let plan = load_plan(store, plan_id)?;
    let base = store.load_base()?;
    // Свежая проверка удалённой ветки и локального состояния.
    let remote = fetch_remote(store, cfg, passphrase, true)?;
    let checked_at = now_utc_rfc3339();
    if plan.restore.is_some() {
        crate::restore::verify_restore_plan_fresh(
            store,
            cfg,
            base.as_ref(),
            &remote,
            passphrase,
            &checked_at,
            &plan,
        )?;
    } else {
        verify_plan_still_valid(
            store,
            cfg,
            base.as_ref(),
            &remote.snapshot,
            &remote.meta,
            &checked_at,
            passphrase,
            &plan,
        )?;
    }
    if plan.hard_blocked() {
        return Err(AppError::data(
            "plan_blocked",
            "план содержит блокировки; применение невозможно",
        ));
    }
    if plan.needs_owner() {
        return Err(AppError::owner(
            "plan_needs_decision",
            "в плане есть неразрешённые конфликты или новые разрешения",
        ));
    }
    if plan.is_empty() {
        return Ok(ApplyOutcome {
            applied: false,
            message: "план пуст: изменений нет".into(),
            skipped_foreign: Vec::new(),
            exit_code: 0,
        });
    }

    let prepared = prepare_operations(store, cfg, &plan, &remote, base.as_ref(), passphrase)?;

    // Подтверждение владельца.
    if !opts.yes {
        if opts.interactive {
            let ans = reader.next_line("Применить план целиком? [y/N]: ")?;
            if !(ans.trim().eq_ignore_ascii_case("y") || ans.trim().eq_ignore_ascii_case("да")) {
                return Err(AppError::owner(
                    "apply_declined",
                    "применение отменено владельцем",
                ));
            }
            if prepared.has_deletion && !opts.confirm_deletions {
                println!("В плане есть удаления. Введите DELETE для подтверждения удалений:");
                let s = reader.next_line("Подтверждение удалений (DELETE): ")?;
                if s.trim() != "DELETE" {
                    return Err(AppError::owner(
                        "deletion_not_confirmed",
                        "удаления не подтверждены; план не применён",
                    ));
                }
            }
            if !prepared.local_ops.is_empty() {
                println!(
                    "Перед продолжением закройте сессии Hermes, которые могут писать в профиль."
                );
            }
        } else {
            return Err(AppError::owner(
                "apply_requires_confirmation",
                "применение подтверждается только владельцем: используйте --yes в локальном терминале",
            ));
        }
    }
    if prepared.has_deletion && !opts.confirm_deletions && !opts.interactive {
        return Err(AppError::owner(
            "deletions_need_confirmation",
            "в плане есть удаления: требуется --confirm-deletions",
        ));
    }

    // Резервная копия и подготовка временных файлов на том же томе.
    let op_id = random_id("op", 10)?;
    make_backup(store, cfg, base.as_ref(), passphrase, &op_id)?;
    let mut staged: Vec<StagedEntry> = Vec::new();
    let mut idx = 0usize;
    for op in &prepared.local_ops {
        let target = cfg.scope.target_for(cfg, &op.logical).ok_or_else(|| {
            AppError::data(
                "scope_mapping",
                format!("нет локального отображения для {}", op.logical),
            )
        })?;
        let root = &target.root;
        match &op.kind {
            LocalOpKind::Write(bytes) => {
                let dest = prepare_destination(root, &target.rel)?;
                let parent = dest.parent().unwrap_or(Path::new("."));
                // Проверка свободного места.
                let avail = fs2::available_space(parent).map_err(|e| {
                    AppError::data("disk_check", format!("не удалось проверить место: {e}"))
                })?;
                if avail < bytes.len() as u64 + 1024 * 1024 {
                    return Err(AppError::data(
                        "insufficient_space",
                        "недостаточно свободного места на томе назначения",
                    ));
                }
                let tmp = parent.join(format!(".glupi-core.{op_id}.{idx}.tmp"));
                let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
                restrict_mode(&tmp, 0o600)?;
                f.write_all(bytes)?;
                f.sync_all()?;
                drop(f);
                prepare_temp_perms(&dest, &tmp)?;
                let new_meta = op
                    .new
                    .clone()
                    .ok_or_else(|| AppError::data("bad_plan", "не указана новая версия файла"))?;
                staged.push(StagedEntry {
                    logical: op.logical.clone(),
                    old: op.old.clone(),
                    new: Some(new_meta),
                    temp_path: Some(tmp.to_string_lossy().to_string()),
                    done: false,
                    skipped_foreign: false,
                });
                idx += 1;
            }
            LocalOpKind::Delete => {
                // Проверяем фактический объект до удаления.
                let _ = ensure_safe_local_path(root, &target.rel, true)?;
                staged.push(StagedEntry {
                    logical: op.logical.clone(),
                    old: op.old.clone(),
                    new: None,
                    temp_path: None,
                    done: false,
                    skipped_foreign: false,
                });
                idx += 1;
            }
        }
    }

    let mut journal = Journal {
        format_version: JOURNAL_FORMAT_VERSION,
        op_id: op_id.clone(),
        plan_id: plan.plan_id.clone(),
        group_id: cfg.group_id.clone(),
        device_id: cfg.device_id.clone(),
        created_at_utc: now_utc_rfc3339(),
        phase: "prepared".into(),
        backup_id: op_id.clone(),
        base_before_revision: base.as_ref().map(|b| b.revision_id.clone()),
        base_before_commit: base.as_ref().map(|b| b.commit.clone()),
        remote_commit_before: remote.meta.commit.clone(),
        remote_revision_before: remote.meta.revision_id.clone(),
        target_revision: remote.meta.revision_id.clone(),
        target_commit: None,
        publish_commit: None,
        restore_of: plan.restore.as_ref().map(|r| r.source_revision.clone()),
        description: if plan.restore.is_some() {
            format!(
                "restore {}",
                plan.restore
                    .as_ref()
                    .map(|r| r.source_revision.as_str())
                    .unwrap_or("")
            )
        } else {
            "sync".into()
        },
        counts: plan.counts.clone(),
        staged,
    };
    save_journal(store, &journal)?;
    crash_point("after_prepare");
    if let Err(e) = verify_local_sources(cfg, &prepared.local_origin) {
        cleanup_journal_temps(&journal);
        let _ = fs::remove_file(store.journal_path());
        return Err(e);
    }

    // Публикация исходящих изменений до локальных записей.
    let target_snapshot: Snapshot;
    let target_blob: Vec<u8>;
    if prepared.publish_needed {
        let snap = prepared
            .new_snapshot
            .clone()
            .ok_or_else(|| AppError::data("internal", "нет нового снимка"))?;
        let blob = prepared
            .new_blob
            .clone()
            .ok_or_else(|| AppError::data("internal", "нет зашифрованного снимка"))?;
        validate_remote_url(&cfg.remote_url, local_remote_allowed())?;
        let git = Git::open(store.git_dir(), cfg.remote_url.clone())?;
        let head_now = git.remote_head(true)?;
        if head_now.as_deref() != Some(remote.meta.commit.as_str()) {
            cleanup_journal_temps(&journal);
            let _ = fs::remove_file(store.journal_path());
            return Err(AppError::stale(
                "remote_changed",
                "удалённая ветка изменилась перед публикацией; выполните check заново",
            ));
        }
        store.save_snapshot_blob(&snap.revision_id, &blob)?;
        let commit = git.create_snapshot_commit(&blob, Some(&remote.meta.commit))?;
        journal.publish_commit = Some(commit.clone());
        journal.target_revision = snap.revision_id.clone();
        save_journal(store, &journal)?;
        crash_point("after_commit_journal");
        if let Err(e) = verify_local_sources(cfg, &prepared.local_origin) {
            cleanup_journal_temps(&journal);
            let _ = fs::remove_file(store.journal_path());
            let _ = fs::remove_file(store.snapshot_path(&snap.revision_id));
            return Err(e);
        }
        match git.push(&commit, true)? {
            PushOutcome::Pushed => {
                crash_point("after_push_before_journal");
                journal.phase = "published".into();
                journal.target_commit = Some(commit.clone());
                save_journal(store, &journal)?;
                crash_point("after_push");
            }
            PushOutcome::Rejected(detail) => {
                cleanup_journal_temps(&journal);
                let _ = fs::remove_file(store.journal_path());
                let _ = fs::remove_file(store.snapshot_path(&snap.revision_id));
                return Err(AppError::stale(
                    "push_rejected",
                    format!(
                        "отправка отклонена (ветка изменилась): {}; локальные файлы и база не изменены, выполните check заново",
                        detail.lines().next().unwrap_or("non-fast-forward")
                    ),
                ));
            }
            PushOutcome::Unknown(detail) => {
                // Журнал остаётся для recover; результат отправки неизвестен.
                return Err(AppError::network(
                    "push_result_unknown",
                    format!(
                        "результат отправки неизвестен ({}); повторите glupi-core sync recover при наличии связи",
                        detail.lines().next().unwrap_or("сеть")
                    ),
                ));
            }
        }
        target_snapshot = snap;
        target_blob = blob;
    } else {
        store.save_snapshot_blob(&remote.snapshot.revision_id, &remote.blob)?;
        journal.phase = "published".into();
        journal.target_commit = Some(remote.meta.commit.clone());
        journal.target_revision = remote.snapshot.revision_id.clone();
        save_journal(store, &journal)?;
        crash_point("after_published_journal");
        target_snapshot = remote.snapshot.clone();
        target_blob = remote.blob.clone();
    }

    // Локальная запись файлов.
    crash_point("before_first_write");
    let mut skipped_foreign = Vec::new();
    let n_staged = journal.staged.len();
    for i in 0..n_staged {
        if journal.staged[i].done {
            continue;
        }
        apply_one_staged(
            store,
            cfg,
            &mut journal,
            i,
            &target_snapshot,
            passphrase,
            &mut skipped_foreign,
        )?;
        crash_point(&format!("after_write_{}", i + 1));
    }
    crash_point("after_local_writes");

    finish_operation(
        store,
        cfg,
        &mut journal,
        &target_snapshot,
        &target_blob,
        passphrase,
    )?;
    Ok(ApplyOutcome {
        applied: true,
        message: format!(
            "Применено: {}; новая база {} (коммит {})",
            plan.compact_summary(),
            target_snapshot.revision_id,
            journal.target_commit.clone().unwrap_or_default()
        ),
        skipped_foreign,
        exit_code: 0,
    })
}

fn save_journal(store: &Store, j: &Journal) -> Result<()> {
    write_atomic(&store.journal_path(), &serde_json::to_vec_pretty(j)?, 0o600)
}

pub fn load_journal(store: &Store) -> Result<Option<Journal>> {
    let p = store.journal_path();
    if !p.exists() {
        return Ok(None);
    }
    let j: Journal = serde_json::from_str(&fs::read_to_string(&p)?)?;
    if j.format_version != JOURNAL_FORMAT_VERSION {
        return Err(AppError::data(
            "unsupported_journal",
            "неизвестная версия журнала операций",
        ));
    }
    Ok(Some(j))
}

fn apply_one_staged(
    store: &Store,
    cfg: &Config,
    journal: &mut Journal,
    i: usize,
    target_snapshot: &Snapshot,
    passphrase: &str,
    skipped_foreign: &mut Vec<String>,
) -> Result<()> {
    let entry = journal.staged[i].clone();
    let target = cfg.scope.target_for(cfg, &entry.logical).ok_or_else(|| {
        AppError::data(
            "scope_mapping",
            format!("нет локального отображения для {}", entry.logical),
        )
    })?;
    let root = &target.root;
    let current = read_local_file_limited(root, &target.rel, LIMIT_FILE_BYTES * 2);
    let current_sha = match &current {
        ReadOutcome::Present { sha256, .. } => Some(sha256.clone()),
        ReadOutcome::Absent => None,
        ReadOutcome::Failed(reason) => {
            return Err(AppError::recover(
                "write_check_failed",
                format!(
                    "не удалось проверить {} перед заменой: {reason}",
                    entry.logical
                ),
            ))
        }
    };
    let old_sha = entry.old.as_ref().map(|m| m.sha256.clone());
    let new_sha = entry.new.as_ref().map(|m| m.sha256.clone());

    // Классификация текущего состояния: new (уже записано), old (можно менять),
    // foreign (новая правка — не трогаем).
    if new_sha.is_some() && current_sha == new_sha {
        journal.staged[i].done = true;
        save_journal(store, journal)?;
        return Ok(());
    }
    if new_sha.is_none() && current_sha.is_none() {
        journal.staged[i].done = true;
        save_journal(store, journal)?;
        return Ok(());
    }
    if current_sha != old_sha {
        // Посторонние байты: сохраняем файл на месте, отмечаем и идём дальше.
        journal.staged[i].done = true;
        journal.staged[i].skipped_foreign = true;
        skipped_foreign.push(entry.logical.clone());
        save_journal(store, journal)?;
        return Ok(());
    }

    // Удаление.
    if entry.new.is_none() {
        let dest = ensure_safe_local_path(root, &target.rel, true)?;
        match remove_with_retry(&dest) {
            Ok(()) => {}
            Err(e) => {
                return Err(AppError::new(
                    crate::error::EXIT_BUSY,
                    "file_busy",
                    format!(
                        "не удалось удалить {}: {e}; журнал сохранён, выполните recover",
                        entry.logical
                    ),
                ))
            }
        }
        // Проверка отсутствия.
        match read_local_file_limited(root, &target.rel, LIMIT_FILE_BYTES) {
            ReadOutcome::Absent => {}
            _ => {
                return Err(AppError::recover(
                    "delete_check_failed",
                    format!("файл не удалился: {}", entry.logical),
                ))
            }
        }
        journal.staged[i].done = true;
        save_journal(store, journal)?;
        return Ok(());
    }

    // Запись: при необходимости восстановить временный файл из снимка.
    let dest = prepare_destination(root, &target.rel)?;
    let tmp = match &entry.temp_path {
        Some(t) => PathBuf::from(t),
        None => {
            return Err(AppError::recover(
                "staging_missing",
                "в журнале отсутствует временный файл",
            ))
        }
    };
    if !tmp.is_file() {
        // Восстановить содержимое из целевого снимка.
        let snap = decrypt_snapshot(
            &store.load_snapshot_blob(&target_snapshot.revision_id)?,
            passphrase,
            Some(&cfg.group_id),
        )?;
        let files: BTreeMap<String, Vec<u8>> = snap.decoded_files()?.into_iter().collect();
        let bytes = files.get(&entry.logical).ok_or_else(|| {
            AppError::recover("staging_missing", "нет содержимого для временного файла")
        })?;
        let parent = dest.parent().unwrap_or(Path::new("."));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| AppError::recover("staging_missing", format!("временный файл: {e}")))?;
        let _ = parent;
        restrict_mode(&tmp, 0o600)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        prepare_temp_perms(&dest, &tmp)?;
    }
    // Проверка хеша временного файла.
    if let Some(n) = &entry.new {
        let md = fs::metadata(&tmp)?;
        if md.len() != n.size {
            return Err(AppError::recover(
                "staging_corrupt",
                "размер временного файла не совпадает",
            ));
        }
        let bytes = fs::read(&tmp)?;
        if crate::util::sha256_hex(&bytes) != n.sha256 {
            return Err(AppError::recover(
                "staging_corrupt",
                "временный файл повреждён",
            ));
        }
    }
    replace_with_retry(&tmp, &dest).map_err(|e| {
        AppError::new(
            crate::error::EXIT_BUSY,
            "file_busy",
            format!(
                "не удалось заменить {}: {e}; журнал сохранён, выполните recover",
                entry.logical
            ),
        )
    })?;
    // Сохранение локальных прав уже выполнено переименованием; проверяем хеш.
    match read_local_file_limited(root, &target.rel, LIMIT_FILE_BYTES * 2) {
        ReadOutcome::Present { sha256, .. } if Some(sha256.as_str()) == new_sha.as_deref() => {}
        _ => {
            return Err(AppError::recover(
                "write_verify_failed",
                format!("хеш записанного файла не совпал: {}", entry.logical),
            ))
        }
    }
    journal.staged[i].done = true;
    save_journal(store, journal)?;
    Ok(())
}

fn remove_with_retry(path: &Path) -> std::io::Result<()> {
    let mut last = None;
    for attempt in 0..5 {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                let busy = e.kind() == std::io::ErrorKind::PermissionDenied
                    || e.raw_os_error() == Some(32)
                    || e.raw_os_error() == Some(5);
                if busy && attempt < 4 {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                    last = Some(e);
                    continue;
                }
                return Err(e);
            }
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("remove failed")))
}

fn replace_with_retry(src: &Path, dest: &Path) -> std::io::Result<()> {
    let mut last = None;
    for attempt in 0..5 {
        match fs::rename(src, dest) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let busy = e.kind() == std::io::ErrorKind::PermissionDenied
                    || e.raw_os_error() == Some(32)
                    || e.raw_os_error() == Some(5)
                    || e.raw_os_error() == Some(33);
                if busy && attempt < 4 {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                    last = Some(e);
                    continue;
                }
                return Err(e);
            }
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("rename failed")))
}

/// Финализация операции: обновление базы, истории, очистка журнала и старых снимков.
fn finish_operation(
    store: &Store,
    cfg: &Config,
    journal: &mut Journal,
    target_snapshot: &Snapshot,
    target_blob: &[u8],
    passphrase: &str,
) -> Result<()> {
    let _ = passphrase;
    store.save_snapshot_blob(&target_snapshot.revision_id, target_blob)?;
    let commit = journal
        .target_commit
        .clone()
        .ok_or_else(|| AppError::recover("no_target_commit", "не зафиксирован коммит базы"))?;
    let now = now_utc_rfc3339();
    let base = BaseState {
        format_version: 1,
        group_id: cfg.group_id.clone(),
        revision_id: target_snapshot.revision_id.clone(),
        commit: commit.clone(),
        accepted_at_utc: now.clone(),
        files: target_snapshot
            .files
            .iter()
            .map(|f| FileMeta {
                path: f.path.clone(),
                sha256: f.sha256.clone(),
                size: f.size,
            })
            .collect(),
        detached: target_snapshot.detached.clone(),
    };
    store.save_base(&base)?;
    crash_point("after_base_update");
    // Обновить ожидающие снятия с обмена.
    let mut cfg2 = cfg.clone();
    let scope_paths: BTreeSet<String> = cfg2.scope.logical_paths().into_iter().collect();
    let base_files: BTreeSet<String> = base.files.iter().map(|f| f.path.clone()).collect();
    let base_detached: BTreeSet<String> = base.detached.iter().cloned().collect();
    cfg2.pending_detach.retain(|p| {
        !(!scope_paths.contains(p) && (base_detached.contains(p) || !base_files.contains(p)))
    });
    cfg2.pending_detach.sort();
    cfg2.pending_detach.dedup();
    store.save_config(&cfg2)?;
    if let Some(meta) = store.load_remote_meta()? {
        let _ = meta;
    }
    let entry = HistoryEntry {
        op_id: journal.op_id.clone(),
        plan_id: journal.plan_id.clone(),
        finished_at_utc: now,
        revision_id: target_snapshot.revision_id.clone(),
        commit: Some(commit),
        backup_id: Some(journal.backup_id.clone()),
        snapshot_id: target_snapshot.revision_id.clone(),
        incoming: journal.counts.incoming,
        outgoing: journal.counts.outgoing,
        deletions: journal.counts.deletions,
        conflicts: journal.counts.conflicts,
        blocked: journal.counts.blocked,
        description: journal.description.clone(),
    };
    store.append_history(entry)?;
    prune_snapshots(store, &base)?;
    journal.phase = "done".into();
    let _ = fs::remove_file(store.journal_path());
    for e in &journal.staged {
        cleanup_temp(e);
    }
    Ok(())
}

fn prune_snapshots(store: &Store, base: &BaseState) -> Result<()> {
    let history = store.load_history()?;
    let mut keep: BTreeSet<String> = BTreeSet::new();
    keep.insert(base.revision_id.clone());
    for e in &history.entries {
        keep.insert(e.snapshot_id.clone());
    }
    let Ok(rd) = fs::read_dir(store.snapshots_dir()) else {
        return Ok(());
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if let Some(rev) = name.strip_suffix(".age") {
            if !keep.contains(rev) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
    Ok(())
}
pub fn publish_initial(
    store: &Store,
    cfg: &Config,
    snapshot: &Snapshot,
    blob: &[u8],
    passphrase: &str,
) -> Result<()> {
    let _lock = acquire_lock(store)?;
    validate_remote_url(&cfg.remote_url, local_remote_allowed())?;
    let git = Git::open(store.git_dir(), cfg.remote_url.clone())?;
    if git.remote_head(true)?.is_some() {
        return Err(AppError::stale(
            "remote_branch_not_empty",
            "ветка glupi-sync-v1 уже создана другим устройством",
        ));
    }
    store.save_snapshot_blob(&snapshot.revision_id, blob)?;
    let commit = git.create_snapshot_commit(blob, None)?;
    let op_id = random_id("op", 10)?;
    let mut journal = Journal {
        format_version: JOURNAL_FORMAT_VERSION,
        op_id: op_id.clone(),
        plan_id: "init".into(),
        group_id: cfg.group_id.clone(),
        device_id: cfg.device_id.clone(),
        created_at_utc: now_utc_rfc3339(),
        phase: "prepared".into(),
        backup_id: op_id.clone(),
        base_before_revision: None,
        base_before_commit: None,
        remote_commit_before: String::new(),
        remote_revision_before: String::new(),
        target_revision: snapshot.revision_id.clone(),
        target_commit: None,
        publish_commit: Some(commit.clone()),
        restore_of: None,
        description: "первая публикация".into(),
        counts: Counts {
            outgoing: snapshot.files.len(),
            total: snapshot.files.len(),
            ..Default::default()
        },
        staged: Vec::new(),
    };
    save_journal(store, &journal)?;
    crash_point("after_commit_journal");
    match git.push(&commit, true)? {
        PushOutcome::Pushed => {
            crash_point("after_push_before_journal");
            journal.phase = "published".into();
            journal.target_commit = Some(commit.clone());
            save_journal(store, &journal)?;
            crash_point("after_push");
        }
        PushOutcome::Rejected(detail) => {
            let _ = fs::remove_file(store.journal_path());
            let _ = fs::remove_file(store.snapshot_path(&snapshot.revision_id));
            return Err(AppError::stale(
                "push_rejected",
                format!(
                    "первая публикация отклонена: {}",
                    detail.lines().next().unwrap_or("ветка уже существует")
                ),
            ));
        }
        PushOutcome::Unknown(detail) => {
            return Err(AppError::network(
                "push_result_unknown",
                format!(
                    "результат первой отправки неизвестен ({}); выполните recover при наличии связи",
                    detail.lines().next().unwrap_or("сеть")
                ),
            ));
        }
    }
    let now = now_utc_rfc3339();
    let base = BaseState {
        format_version: 1,
        group_id: cfg.group_id.clone(),
        revision_id: snapshot.revision_id.clone(),
        commit: commit.clone(),
        accepted_at_utc: now.clone(),
        files: snapshot
            .files
            .iter()
            .map(|f| FileMeta {
                path: f.path.clone(),
                sha256: f.sha256.clone(),
                size: f.size,
            })
            .collect(),
        detached: snapshot.detached.clone(),
    };
    store.save_base(&base)?;
    store.save_remote_blob(blob)?;
    store.save_remote_meta(&RemoteMeta {
        commit: commit.clone(),
        revision_id: snapshot.revision_id.clone(),
        fetched_at_utc: now.clone(),
        ciphertext_sha256: crate::util::sha256_hex(blob),
        parent_commit: None,
    })?;
    store.append_history(HistoryEntry {
        op_id,
        plan_id: "init".into(),
        finished_at_utc: now,
        revision_id: snapshot.revision_id.clone(),
        commit: Some(commit),
        backup_id: None,
        snapshot_id: snapshot.revision_id.clone(),
        incoming: 0,
        outgoing: snapshot.files.len(),
        deletions: 0,
        conflicts: 0,
        blocked: 0,
        description: "первая публикация".into(),
    })?;
    let _ = passphrase;
    let _ = fs::remove_file(store.journal_path());
    Ok(())
}

/// Разбор незавершённой операции по журналу.
pub fn recover(
    store: &Store,
    cfg: &Config,
    passphrase: &str,
    interactive: bool,
) -> Result<ApplyOutcome> {
    let Some(mut journal) = load_journal(store)? else {
        return Ok(ApplyOutcome {
            applied: false,
            message: "незавершённых операций нет".into(),
            skipped_foreign: Vec::new(),
            exit_code: 0,
        });
    };
    let _lock = acquire_lock(store)?;
    if journal.group_id != cfg.group_id || journal.device_id != cfg.device_id {
        return Err(AppError::data(
            "journal_mismatch",
            "журнал относится к другой группе или устройству",
        ));
    }
    if journal.phase == "prepared" {
        if let Some(commit) = journal.publish_commit.clone() {
            // Судьба отправки неизвестна: проверяем историю удалённой ветки.
            validate_remote_url(&cfg.remote_url, local_remote_allowed())?;
            let git = Git::open(store.git_dir(), cfg.remote_url.clone())?;
            match git.commit_in_remote(&commit, interactive) {
                Ok(Some(true)) => {
                    journal.phase = "published".into();
                    journal.target_commit = Some(commit);
                    save_journal(store, &journal)?;
                }
                Ok(Some(false)) => {
                    cleanup_journal_temps(&journal);
                    let _ = fs::remove_file(store.journal_path());
                    return Ok(ApplyOutcome {
                        applied: false,
                        message: "подтверждено: коммит не попал в удалённую ветку; локальные файлы и база не изменены, выполните check заново".into(),
                        skipped_foreign: Vec::new(),
                        exit_code: 0,
                    });
                }
                Ok(None) => {
                    return Err(AppError::data(
                        "remote_branch_missing",
                        "удалённая ветка исчезла; восстановление остановлено",
                    ))
                }
                Err(e) if e.exit == crate::error::EXIT_NETWORK => {
                    return Err(AppError::network(
                        "push_result_unknown",
                        "результат отправки неизвестен: нет связи; повторите recover позже",
                    ))
                }
                Err(e) => return Err(e),
            }
        } else {
            cleanup_journal_temps(&journal);
            let _ = fs::remove_file(store.journal_path());
            return Ok(ApplyOutcome {
                applied: false,
                message: "операция прервана до публикации; временные файлы очищены, профиль и база не изменены".into(),
                skipped_foreign: Vec::new(),
                exit_code: 0,
            });
        }
    }
    // Фаза published: целевой снимок должен быть доступен локально.
    let snap_blob = store.load_snapshot_blob(&journal.target_revision)?;
    let target_snapshot = decrypt_snapshot(&snap_blob, passphrase, Some(&cfg.group_id))?;
    if journal.target_commit.is_none() {
        return Err(AppError::recover(
            "no_target_commit",
            "в журнале не зафиксирован подтверждённый коммит",
        ));
    }
    let mut skipped_foreign = Vec::new();
    let n = journal.staged.len();
    for i in 0..n {
        if journal.staged[i].done {
            continue;
        }
        apply_one_staged(
            store,
            cfg,
            &mut journal,
            i,
            &target_snapshot,
            passphrase,
            &mut skipped_foreign,
        )?;
        crash_point(&format!("after_recover_write_{}", i + 1));
    }
    crash_point("after_recover_writes");
    finish_operation(
        store,
        cfg,
        &mut journal,
        &target_snapshot,
        &snap_blob,
        passphrase,
    )?;
    Ok(ApplyOutcome {
        applied: true,
        message: format!(
            "Восстановление завершено: база {} (коммит {})",
            target_snapshot.revision_id,
            journal.target_commit.clone().unwrap_or_default()
        ),
        skipped_foreign,
        exit_code: 0,
    })
}

/// Применение ручной версии в resolve не выполняется; этот помощник
/// используется только модулем restore для проверки снимка.
pub fn load_snapshot_from_store(
    store: &Store,
    revision: &str,
    passphrase: &str,
    group: &str,
) -> Result<Snapshot> {
    let blob = store.load_snapshot_blob(revision)?;
    decrypt_snapshot(&blob, passphrase, Some(group))
}
