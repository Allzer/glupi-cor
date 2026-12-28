//! Восстановление из локальной истории снимков: план как новый коммит поверх
//! текущей ветки, без переписывания истории Git.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use crate::compare::{item_id_for, ItemKind, PlanItem};
use crate::config::Config;
use crate::error::{AppError, Result};
use crate::plan::{
    compute_counts, compute_plan_id, manual_blob_path, save_plan, scope_fingerprint, Plan,
    Resolution, RestorePlanInfo, PLAN_FORMAT_VERSION,
};
use crate::snapshot::decrypt_snapshot;
use crate::store::{BaseState, FileMeta, Store};
use crate::sync::{fetch_remote, RemoteState};
use crate::util::{now_utc_rfc3339, sha256_hex};
use crate::validate::{collect_local, validate_snapshot_contents, LocalObs};

fn meta_for_bytes(path: &str, bytes: &[u8]) -> FileMeta {
    FileMeta {
        path: path.to_string(),
        sha256: sha256_hex(bytes),
        size: bytes.len() as u64,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_item(
    path: &str,
    kind: ItemKind,
    base: Option<FileMeta>,
    local: Option<FileMeta>,
    local_state: &str,
    remote: Option<FileMeta>,
    requires_confirm: bool,
    blocked_code: Option<&str>,
    blocked_detail: Option<&str>,
    is_script: bool,
) -> PlanItem {
    PlanItem {
        item_id: item_id_for(path),
        path: path.to_string(),
        kind,
        base,
        local,
        local_state: local_state.to_string(),
        local_error: None,
        remote,
        requires_confirm,
        blocked_code: blocked_code.map(|s| s.to_string()),
        blocked_detail: blocked_detail.map(|s| s.to_string()),
        detach_direction: None,
        is_script,
    }
}

pub fn build_restore_plan(
    store: &Store,
    cfg: &Config,
    base: Option<&BaseState>,
    remote: &RemoteState,
    passphrase: &str,
    source_revision: &str,
) -> Result<Plan> {
    // Принимать только ID из локальной истории.
    let history = store.load_history()?;
    let in_history = history
        .entries
        .iter()
        .any(|e| e.snapshot_id == source_revision)
        || base
            .map(|b| b.revision_id == source_revision)
            .unwrap_or(false);
    if !in_history {
        return Err(AppError::data(
            "unknown_snapshot",
            "снимок не найден в локальной истории",
        ));
    }
    let blob = store.load_snapshot_blob(source_revision)?;
    let source = decrypt_snapshot(&blob, passphrase, Some(&cfg.group_id))?;
    let issues = validate_snapshot_contents(&source, Some(passphrase));
    if !issues.is_empty() {
        return Err(AppError::data(
            issues[0].code,
            format!(
                "снимок восстановления не прошёл проверку: {}",
                issues[0].detail
            ),
        ));
    }
    let source_files: BTreeMap<String, Vec<u8>> = source.decoded_files()?.into_iter().collect();
    let source_metas: BTreeMap<String, FileMeta> = source_files
        .iter()
        .map(|(p, b)| (p.clone(), meta_for_bytes(p, b)))
        .collect();
    let remote_files: BTreeMap<String, Vec<u8>> =
        remote.snapshot.decoded_files()?.into_iter().collect();
    let remote_metas: BTreeMap<String, FileMeta> = remote_files
        .iter()
        .map(|(p, b)| (p.clone(), meta_for_bytes(p, b)))
        .collect();
    let base_files: BTreeMap<String, FileMeta> = base.map(|b| b.file_map()).unwrap_or_default();
    let local = collect_local(cfg);
    let scope_paths: BTreeSet<String> = cfg.scope.logical_paths().into_iter().collect();
    let source_detached: BTreeSet<String> = source.detached.iter().cloned().collect();

    let mut paths: BTreeSet<String> = BTreeSet::new();
    paths.extend(source_metas.keys().cloned());
    paths.extend(source_detached.iter().cloned());
    paths.extend(remote_metas.keys().cloned());
    paths.extend(base_files.keys().cloned());
    paths.extend(scope_paths.iter().cloned());
    paths.extend(local.obs.keys().cloned());

    let mut items: Vec<PlanItem> = Vec::new();
    for path in paths {
        let is_script = cfg
            .scope
            .target_for(cfg, &path)
            .map(|t| t.is_script)
            .unwrap_or(false);
        let base_meta = base_files.get(&path).cloned();
        let local_obs = local.obs.get(&path).cloned().unwrap_or(LocalObs::Absent);
        let local_meta = match &local_obs {
            LocalObs::Present { sha256, size } => Some(FileMeta {
                path: path.clone(),
                sha256: sha256.clone(),
                size: *size,
            }),
            _ => None,
        };
        let local_state = match &local_obs {
            LocalObs::Present { .. } => "present",
            LocalObs::Absent => "absent",
            LocalObs::Failed { .. } => "error",
        };
        let s_meta = source_metas.get(&path).cloned();
        let r_meta = remote_metas.get(&path).cloned();
        let in_scope = scope_paths.contains(&path);

        if source_detached.contains(&path) {
            if in_scope {
                items.push(make_item(
                    &path,
                    ItemKind::ScopeRequired,
                    base_meta,
                    local_meta,
                    local_state,
                    None,
                    false,
                    Some("detached_in_snapshot"),
                    Some("в восстанавливаемом снимке путь снят с обмена; исключите его из scope"),
                    is_script,
                ));
            } else if remote_metas.contains_key(&path) || base_files.contains_key(&path) {
                let mut it = make_item(
                    &path,
                    ItemKind::Detached,
                    base_meta,
                    local_meta,
                    local_state,
                    None,
                    false,
                    None,
                    None,
                    is_script,
                );
                it.detach_direction = Some("publish".into());
                items.push(it);
            }
            continue;
        }

        if let Some(s) = s_meta {
            if !in_scope {
                let mut it = make_item(
                    &path,
                    ItemKind::ScopeRequired,
                    base_meta,
                    local_meta,
                    local_state,
                    Some(s),
                    false,
                    Some("new_consent_required"),
                    Some("путь из снимка не входит в текущий scope; добавьте его перед восстановлением"),
                    is_script,
                );
                if local_obs.is_failed() {
                    it.kind = ItemKind::Blocked;
                    it.blocked_code = local_obs_error_code(&local_obs).map(|s| s.to_string());
                    it.blocked_detail = Some("локальный файл не прочитан".into());
                }
                items.push(it);
                continue;
            }
            if let LocalObs::Failed { code } = &local_obs {
                items.push(make_item(
                    &path,
                    ItemKind::Blocked,
                    base_meta,
                    None,
                    "error",
                    Some(s),
                    false,
                    Some(code),
                    Some("локальный файл не прочитан; восстановление остановлено"),
                    is_script,
                ));
                continue;
            }
            let l_sha = local_meta.as_ref().map(|m| m.sha256.clone());
            let s_sha = s.sha256.clone();
            let local_same = l_sha.as_deref() == Some(s_sha.as_str());
            let remote_same = r_meta
                .as_ref()
                .map(|r| r.sha256 == s_sha && r.size == s.size)
                .unwrap_or(false);
            if local_same && remote_same {
                continue;
            }
            // Есть ли несохранённая локальная правка относительно базы?
            let local_matches_base = match (&local_meta, &base_meta) {
                (Some(l), Some(b)) => l.sha256 == b.sha256,
                (None, None) => true,
                _ => false,
            };
            let unsaved = !local_same && !local_matches_base;
            match (local_same, remote_same) {
                (true, false) => {
                    items.push(make_item(
                        &path,
                        ItemKind::RestorePublish,
                        base_meta,
                        local_meta,
                        local_state,
                        Some(s),
                        false,
                        None,
                        None,
                        is_script,
                    ));
                }
                (false, true) => {
                    if unsaved {
                        items.push(make_item(
                            &path,
                            ItemKind::RestoreConflict,
                            base_meta,
                            local_meta,
                            local_state,
                            Some(s),
                            false,
                            None,
                            None,
                            is_script,
                        ));
                    } else {
                        items.push(make_item(
                            &path,
                            ItemKind::RestoreLocal,
                            base_meta,
                            local_meta,
                            local_state,
                            Some(s),
                            false,
                            None,
                            None,
                            is_script,
                        ));
                    }
                }
                (false, false) => {
                    if unsaved {
                        items.push(make_item(
                            &path,
                            ItemKind::RestoreConflict,
                            base_meta,
                            local_meta,
                            local_state,
                            Some(s),
                            false,
                            None,
                            None,
                            is_script,
                        ));
                    } else {
                        items.push(make_item(
                            &path,
                            ItemKind::RestoreBoth,
                            base_meta,
                            local_meta,
                            local_state,
                            Some(s),
                            false,
                            None,
                            None,
                            is_script,
                        ));
                    }
                }
                (true, true) => {}
            }
            continue;
        }

        // Пути, которых нет в восстанавливаемом снимке.
        if in_scope {
            match &local_obs {
                LocalObs::Failed { code } => {
                    items.push(make_item(
                        &path,
                        ItemKind::Blocked,
                        base_meta,
                        None,
                        "error",
                        None,
                        false,
                        Some(code),
                        Some("локальный файл не прочитан; восстановление остановлено"),
                        is_script,
                    ));
                }
                LocalObs::Absent => {
                    // Локально уже нет: если в удалённой ветке есть — публикация S удалит.
                    if remote_metas.contains_key(&path) {
                        items.push(make_item(
                            &path,
                            ItemKind::RestorePublish,
                            base_meta,
                            None,
                            "absent",
                            None,
                            false,
                            None,
                            None,
                            is_script,
                        ));
                    }
                }
                LocalObs::Present { .. } => {
                    let l_meta = local_meta.clone().unwrap();
                    if local_obs_matches_base(&local_obs, &base_meta) && base_meta.is_some() {
                        items.push(make_item(
                            &path,
                            ItemKind::RestoreDeleteLocal,
                            base_meta,
                            Some(l_meta),
                            "present",
                            None,
                            true,
                            None,
                            None,
                            is_script,
                        ));
                    } else {
                        // Несохранённый локальный файл, отсутствующий в S.
                        items.push(make_item(
                            &path,
                            ItemKind::RestoreConflict,
                            base_meta,
                            Some(l_meta),
                            "present",
                            None,
                            false,
                            None,
                            None,
                            is_script,
                        ));
                    }
                }
            }
        } else if remote_metas.contains_key(&path) || base_files.contains_key(&path) {
            items.push(make_item(
                &path,
                ItemKind::RestorePublish,
                base_meta,
                None,
                "absent",
                None,
                false,
                None,
                None,
                is_script,
            ));
        }
    }
    items.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.kind.as_str().cmp(b.kind.as_str()))
    });

    let resolutions: BTreeMap<String, Resolution> = BTreeMap::new();
    let counts = compute_counts(&items, &resolutions);
    let mut plan = Plan {
        format_version: PLAN_FORMAT_VERSION,
        plan_id: String::new(),
        group_id: cfg.group_id.clone(),
        device_id: cfg.device_id.clone(),
        base_revision: base.map(|b| b.revision_id.clone()),
        base_commit: base.map(|b| b.commit.clone()),
        remote_revision: remote.meta.revision_id.clone(),
        remote_commit: remote.meta.commit.clone(),
        remote_ciphertext_sha256: remote.meta.ciphertext_sha256.clone(),
        remote_checked_at_utc: now_utc_rfc3339(),
        scope_fingerprint: scope_fingerprint(cfg),
        pending_detach: cfg.pending_detach.clone(),
        items,
        counts,
        resolutions,
        restore: Some(RestorePlanInfo {
            source_revision: source_revision.to_string(),
            source_commit: history
                .entries
                .iter()
                .find(|e| e.snapshot_id == source_revision)
                .and_then(|e| e.commit.clone()),
        }),
        created_at_utc: String::new(),
    };
    plan.plan_id = compute_plan_id(&plan);
    plan.created_at_utc = now_utc_rfc3339();
    Ok(plan)
}

fn local_obs_error_code(obs: &LocalObs) -> Option<&str> {
    match obs {
        LocalObs::Failed { code } => Some(code.as_str()),
        _ => None,
    }
}

fn local_obs_matches_base(obs: &LocalObs, base: &Option<FileMeta>) -> bool {
    match (obs, base) {
        (LocalObs::Present { sha256, .. }, Some(b)) => *sha256 == b.sha256,
        _ => false,
    }
}

pub fn run_restore(
    store: &Store,
    cfg: &Config,
    source_revision: &str,
    passphrase: &str,
) -> Result<Plan> {
    crate::sync::ensure_no_journal(store)?;
    let base = store.load_base()?;
    let remote = fetch_remote(store, cfg, passphrase, true)?;
    let plan = build_restore_plan(
        store,
        cfg,
        base.as_ref(),
        &remote,
        passphrase,
        source_revision,
    )?;
    crate::sync::save_conflict_copies(store, cfg, &plan, &remote.snapshot, passphrase)?;
    save_plan(store, &plan)?;
    Ok(plan)
}

/// Пересборка плана восстановления для проверки актуальности (включая решения).
pub fn verify_restore_plan_fresh(
    store: &Store,
    cfg: &Config,
    base: Option<&BaseState>,
    remote: &RemoteState,
    passphrase: &str,
    checked_at_utc: &str,
    plan: &Plan,
) -> Result<()> {
    let _ = checked_at_utc;
    let Some(ri) = &plan.restore else {
        return Err(AppError::data(
            "bad_plan",
            "план не является планом восстановления",
        ));
    };
    if plan.scope_fingerprint != scope_fingerprint(cfg) {
        return Err(AppError::stale(
            "scope_changed",
            "разрешения или scope изменились после создания плана",
        ));
    }
    if plan.remote_commit != remote.meta.commit {
        return Err(AppError::stale(
            "remote_changed",
            "удалённая ветка изменилась после создания плана",
        ));
    }
    if plan.base_revision != base.map(|b| b.revision_id.clone())
        || plan.base_commit != base.map(|b| b.commit.clone())
    {
        return Err(AppError::stale(
            "base_changed",
            "локальная база изменилась после создания плана",
        ));
    }
    let mut fresh = build_restore_plan(store, cfg, base, remote, passphrase, &ri.source_revision)?;
    for (item_id, res) in &plan.resolutions {
        let Some(it) = fresh.items.iter().find(|i| &i.item_id == item_id) else {
            return Err(AppError::stale("item_changed", "элемент плана изменился"));
        };
        if !matches!(it.kind, ItemKind::RestoreConflict | ItemKind::Conflict) {
            return Err(AppError::stale(
                "item_changed",
                "элемент больше не конфликт",
            ));
        }
        if let Resolution::Manual {
            sha256,
            size,
            blob_id,
        } = res
        {
            let path = manual_blob_path(store, blob_id)?;
            let enc = fs::read(&path)
                .map_err(|_| AppError::stale("manual_blob_missing", "ручная версия не найдена"))?;
            let bytes = crate::snapshot::decrypt_bytes(&enc, passphrase)?;
            if bytes.len() as u64 != *size || sha256_hex(&bytes) != *sha256 {
                return Err(AppError::stale(
                    "manual_blob_changed",
                    "ручная версия изменена",
                ));
            }
        }
        fresh.resolutions.insert(item_id.clone(), res.clone());
    }
    fresh.counts = compute_counts(&fresh.items, &fresh.resolutions);
    fresh.plan_id = compute_plan_id(&fresh);
    if fresh.plan_id != plan.plan_id {
        return Err(AppError::stale(
            "plan_outdated",
            "исходные данные изменились: план восстановления устарел",
        ));
    }
    Ok(())
}
