//! План синхронизации: построение из чистого сравнения, детерминированный ID,
//! решения владельца, проверка актуальности.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::compare::{compare, item_id_for, CompareInput, ItemKind, PlanItem};
use crate::config::Config;
use crate::error::{AppError, Result};
use crate::hermes::{blocked_skills, has_pending_skill_approval, parse_frontmatter};
use crate::pathsafe::{
    logical_skill_id, validate_logical_path, ALLOWED_MEMORY_AGENT, ALLOWED_MEMORY_USER,
};
use crate::secretscan::scan_file;
use crate::snapshot::{encrypt_bytes, Snapshot};
use crate::store::{BaseState, FileMeta, RemoteMeta, Store};
use crate::util::{now_utc_rfc3339, sha256_hex};
use crate::validate::{
    collect_local, scan_local_secrets, validate_snapshot_contents, LocalObs, LocalSnapshot,
    ValidationIssue, AGENT_MEMORY_MAX_CHARS, USER_MEMORY_MAX_CHARS,
};

pub const PLAN_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    Local,
    Remote,
    Manual {
        sha256: String,
        size: u64,
        /// Относительный идентификатор зашифрованного блоба ручной версии.
        blob_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Counts {
    pub incoming: usize,
    pub outgoing: usize,
    pub deletions: usize,
    pub conflicts: usize,
    pub unresolved_conflicts: usize,
    pub blocked: usize,
    pub needs_permission: usize,
    pub adopted: usize,
    pub detached: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePlanInfo {
    pub source_revision: String,
    pub source_commit: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plan {
    pub format_version: u32,
    pub plan_id: String,
    pub group_id: String,
    pub device_id: String,
    pub base_revision: Option<String>,
    pub base_commit: Option<String>,
    pub remote_revision: String,
    pub remote_commit: String,
    pub remote_ciphertext_sha256: String,
    pub remote_checked_at_utc: String,
    pub scope_fingerprint: String,
    pub pending_detach: Vec<String>,
    pub items: Vec<PlanItem>,
    pub counts: Counts,
    pub resolutions: BTreeMap<String, Resolution>,
    pub restore: Option<RestorePlanInfo>,
    pub created_at_utc: String,
}

#[derive(Serialize)]
struct PlanHashBody<'a> {
    format_version: u32,
    group_id: &'a str,
    device_id: &'a str,
    base_revision: &'a Option<String>,
    base_commit: &'a Option<String>,
    remote_revision: &'a str,
    remote_commit: &'a str,
    remote_ciphertext_sha256: &'a str,
    scope_fingerprint: &'a str,
    pending_detach: &'a Vec<String>,
    items: &'a Vec<PlanItem>,
    resolutions: &'a BTreeMap<String, Resolution>,
    restore: &'a Option<RestorePlanInfo>,
}

pub fn scope_fingerprint(cfg: &Config) -> String {
    #[derive(Serialize)]
    struct Body<'a> {
        group_id: &'a str,
        device_id: &'a str,
        scope: crate::config::Scope,
        pending_detach: Vec<String>,
    }
    let body = Body {
        group_id: &cfg.group_id,
        device_id: &cfg.device_id,
        scope: cfg.scope_sorted(),
        pending_detach: cfg.pending_detach.clone(),
    };
    sha256_hex(&serde_json::to_vec(&body).unwrap_or_default())
}

pub fn compute_plan_id(plan: &Plan) -> String {
    let body = PlanHashBody {
        format_version: plan.format_version,
        group_id: &plan.group_id,
        device_id: &plan.device_id,
        base_revision: &plan.base_revision,
        base_commit: &plan.base_commit,
        remote_revision: &plan.remote_revision,
        remote_commit: &plan.remote_commit,
        remote_ciphertext_sha256: &plan.remote_ciphertext_sha256,
        scope_fingerprint: &plan.scope_fingerprint,
        pending_detach: &plan.pending_detach,
        items: &plan.items,
        resolutions: &plan.resolutions,
        restore: &plan.restore,
    };
    let bytes = serde_json::to_vec(&body).unwrap_or_default();
    sha256_hex(&bytes)[..32].to_string()
}

pub fn compute_counts(items: &[PlanItem], resolutions: &BTreeMap<String, Resolution>) -> Counts {
    let mut c = Counts::default();
    for it in items {
        match it.kind {
            ItemKind::Incoming => c.incoming += 1,
            ItemKind::Outgoing => c.outgoing += 1,
            ItemKind::DeleteLocal | ItemKind::DeleteRemote | ItemKind::RestoreDeleteLocal => {
                c.deletions += 1
            }
            ItemKind::Conflict | ItemKind::RestoreConflict => {
                c.conflicts += 1;
                if !resolutions.contains_key(&it.item_id) {
                    c.unresolved_conflicts += 1;
                }
            }
            ItemKind::Blocked => c.blocked += 1,
            ItemKind::ScopeRequired => c.needs_permission += 1,
            ItemKind::Adopt => c.adopted += 1,
            ItemKind::Detached => c.detached += 1,
            ItemKind::RestoreLocal => c.incoming += 1,
            ItemKind::RestorePublish => c.outgoing += 1,
            ItemKind::RestoreBoth => {
                c.incoming += 1;
                c.outgoing += 1;
            }
        }
    }
    c.total = items.len();
    c
}

impl Plan {
    pub fn hard_blocked(&self) -> bool {
        self.counts.blocked > 0
    }

    pub fn needs_owner(&self) -> bool {
        self.counts.unresolved_conflicts > 0 || self.counts.needs_permission > 0
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Код завершения check: 0 — выполнено, 2 — нужен владелец, 4 — ошибка данных.
    pub fn check_exit_code(&self) -> i32 {
        if self.hard_blocked() {
            crate::error::EXIT_DATA
        } else if self.needs_owner() {
            crate::error::EXIT_OWNER
        } else {
            crate::error::EXIT_OK
        }
    }

    pub fn reason_codes(&self) -> Vec<String> {
        let mut out = BTreeSet::new();
        if self.counts.unresolved_conflicts > 0 {
            out.insert("conflict".to_string());
        }
        if self.counts.needs_permission > 0 {
            out.insert("permission_required".to_string());
        }
        for it in &self.items {
            if let Some(c) = &it.blocked_code {
                out.insert(c.clone());
            }
        }
        out.into_iter().collect()
    }

    pub fn compact_summary(&self) -> String {
        let c = &self.counts;
        format!(
            "получить {}, отправить {}, удалений {}, конфликтов {} (нерешённых {}), блокировок {}, новых разрешений {}, принято без записи {}, снято с обмена {}",
            c.incoming, c.outgoing, c.deletions, c.conflicts, c.unresolved_conflicts, c.blocked,
            c.needs_permission, c.adopted, c.detached
        )
    }
}

fn blocked_item(
    path: &str,
    code: &str,
    detail: &str,
    base: Option<&FileMeta>,
    local: Option<&FileMeta>,
    remote: Option<&FileMeta>,
) -> PlanItem {
    PlanItem {
        item_id: item_id_for(path),
        path: path.to_string(),
        kind: ItemKind::Blocked,
        base: base.cloned(),
        local: local.cloned(),
        local_state: if local.is_some() { "present" } else { "absent" }.into(),
        local_error: None,
        remote: remote.cloned(),
        requires_confirm: false,
        blocked_code: Some(code.to_string()),
        blocked_detail: Some(detail.to_string()),
        detach_direction: None,
        is_script: false,
    }
}

fn apply_issue_blocks(
    items: &mut Vec<PlanItem>,
    issue: &ValidationIssue,
    base_files: &BTreeMap<String, FileMeta>,
    remote_files: &BTreeMap<String, FileMeta>,
    local: &LocalSnapshot,
    cfg: &Config,
) -> Result<()> {
    if issue.path.is_empty() {
        return Err(AppError::data(
            if issue.code == "bad_snapshot" {
                "bad_snapshot"
            } else {
                "validation_error"
            },
            format!("проверка снимка не пройдена: {}", issue.detail),
        ));
    }
    let prefix = format!("{}/", issue.path.trim_end_matches('/'));
    let matches = |p: &str| p == issue.path || p.starts_with(&prefix);
    let mut found = false;
    for it in items.iter_mut() {
        if matches(&it.path) {
            it.kind = ItemKind::Blocked;
            it.requires_confirm = false;
            it.blocked_code = Some(issue.code.to_string());
            it.blocked_detail = Some(issue.detail.clone());
            found = true;
        }
    }
    if !found {
        let path = if validate_logical_path(&issue.path).is_ok() {
            issue.path.clone()
        } else {
            // Например, отсутствующий SKILL.md: даём корректный логический путь.
            format!("{}/SKILL.md", issue.path.trim_end_matches('/'))
        };
        let local_meta = local.obs.get(&path).and_then(|o| match o {
            LocalObs::Present { sha256, size } => Some(FileMeta {
                path: path.clone(),
                sha256: sha256.clone(),
                size: *size,
            }),
            _ => None,
        });
        let is_script = cfg
            .scope
            .target_for(cfg, &path)
            .map(|t| t.is_script)
            .unwrap_or(false);
        let mut it = blocked_item(
            &path,
            issue.code,
            &issue.detail,
            base_files.get(&path),
            local_meta.as_ref(),
            remote_files.get(&path),
        );
        it.is_script = is_script;
        items.push(it);
    }
    Ok(())
}

/// Построение плана из текущего локального состояния, базы и удалённого снимка.
/// Чистая часть сравнения находится в `compare::compare`.
#[allow(clippy::too_many_arguments)]
pub fn build_plan(
    cfg: &Config,
    base: Option<&BaseState>,
    remote_snapshot: &Snapshot,
    remote_meta: &RemoteMeta,
    checked_at_utc: &str,
    passphrase: &str,
    restore: Option<RestorePlanInfo>,
) -> Result<Plan> {
    let local = collect_local(cfg);
    build_plan_with_local(
        cfg,
        base,
        remote_snapshot,
        remote_meta,
        checked_at_utc,
        passphrase,
        &local,
        restore,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_plan_with_local(
    cfg: &Config,
    base: Option<&BaseState>,
    remote_snapshot: &Snapshot,
    remote_meta: &RemoteMeta,
    checked_at_utc: &str,
    passphrase: &str,
    local: &LocalSnapshot,
    restore: Option<RestorePlanInfo>,
) -> Result<Plan> {
    remote_snapshot.validate_structure()?;
    let base_files: BTreeMap<String, FileMeta> = base.map(|b| b.file_map()).unwrap_or_default();
    let base_detached: BTreeSet<String> = base
        .map(|b| b.detached.iter().cloned().collect())
        .unwrap_or_default();
    let local_scope: BTreeSet<String> = cfg.scope.logical_paths().into_iter().collect();
    let remote_files: BTreeMap<String, FileMeta> = remote_snapshot
        .files
        .iter()
        .map(|f| {
            (
                f.path.clone(),
                FileMeta {
                    path: f.path.clone(),
                    sha256: f.sha256.clone(),
                    size: f.size,
                },
            )
        })
        .collect();
    let remote_detached: BTreeSet<String> = remote_snapshot.detached.iter().cloned().collect();
    let pending_detach: BTreeSet<String> = cfg.pending_detach.iter().cloned().collect();

    let input = CompareInput {
        base_files: base_files.clone(),
        base_detached: base_detached.clone(),
        local_scope: local_scope.clone(),
        local: local.obs.clone(),
        remote_files: remote_files.clone(),
        remote_detached: remote_detached.clone(),
        pending_detach: pending_detach.clone(),
    };
    let mut items = compare(&input);

    // Отметить скрипты по локальному отображению scope.
    for it in items.iter_mut() {
        if let Some(t) = cfg.scope.target_for(cfg, &it.path) {
            if t.is_script {
                it.is_script = true;
            }
        }
    }

    // Проверка расшифрованного состава снимка (секреты, формат памяти, навыки).
    let remote_issues = validate_snapshot_contents(remote_snapshot, Some(passphrase));
    for issue in &remote_issues {
        apply_issue_blocks(&mut items, issue, &base_files, &remote_files, local, cfg)?;
    }

    // Проверка локальных текстов на секреты до публикации.
    let secret_findings = scan_local_secrets(local, Some(passphrase));
    for f in &secret_findings {
        let issue = ValidationIssue {
            path: f.path.clone(),
            code: "secret_detected",
            detail: format!("тип совпадения: {}", f.kind),
        };
        apply_issue_blocks(&mut items, &issue, &base_files, &remote_files, local, cfg)?;
    }

    // Проверка лимитов памяти локальных файлов.
    for (path, bytes) in &local.contents {
        let limit = match path.as_str() {
            ALLOWED_MEMORY_USER => Some(USER_MEMORY_MAX_CHARS),
            ALLOWED_MEMORY_AGENT => Some(AGENT_MEMORY_MAX_CHARS),
            _ => None,
        };
        if let Some(limit) = limit {
            match std::str::from_utf8(bytes) {
                Ok(text) if text.chars().count() <= limit => {}
                Ok(text) => {
                    let issue = ValidationIssue {
                        path: path.clone(),
                        code: "memory_limit",
                        detail: format!("{} символов при лимите {limit}", text.chars().count()),
                    };
                    apply_issue_blocks(&mut items, &issue, &base_files, &remote_files, local, cfg)?;
                }
                Err(_) => {
                    let issue = ValidationIssue {
                        path: path.clone(),
                        code: "memory_format",
                        detail: "файл памяти не является текстом UTF-8".into(),
                    };
                    apply_issue_blocks(&mut items, &issue, &base_files, &remote_files, local, cfg)?;
                }
            }
        }
    }

    // Заголовок SKILL.md локальных навыков и ожидающие согласования Hermes.
    let blocked = blocked_skills(&cfg.profile);
    for sc in &cfg.scope.skills {
        let base_name = sc.id.rsplit('/').next().unwrap_or(&sc.id);
        let skill_blocked = blocked.contains(&sc.id)
            || blocked.contains(base_name)
            || blocked.contains(&format!("/{}", sc.id.split('/').next().unwrap_or(&sc.id)));
        let skill_md_logical = sc.logical_path("SKILL.md");
        if let Some(bytes) = local.contents.get(&skill_md_logical) {
            if let Ok(text) = std::str::from_utf8(bytes) {
                match parse_frontmatter(text) {
                    Some((name, _)) if name == base_name => {}
                    Some((name, _)) => {
                        let issue = ValidationIssue {
                            path: skill_md_logical.clone(),
                            code: "skill_name_mismatch",
                            detail: format!("имя {name} не совпадает с папкой {base_name}"),
                        };
                        apply_issue_blocks(
                            &mut items,
                            &issue,
                            &base_files,
                            &remote_files,
                            local,
                            cfg,
                        )?;
                    }
                    None => {
                        let issue = ValidationIssue {
                            path: skill_md_logical.clone(),
                            code: "invalid_skill_header",
                            detail: "нет корректного frontmatter с name и description".into(),
                        };
                        apply_issue_blocks(
                            &mut items,
                            &issue,
                            &base_files,
                            &remote_files,
                            local,
                            cfg,
                        )?;
                    }
                }
            }
        }
        for it in items.iter_mut() {
            if it.path.starts_with(&format!("skills/{}/", sc.id)) {
                if skill_blocked && it.kind != ItemKind::Blocked {
                    it.kind = ItemKind::Blocked;
                    it.requires_confirm = false;
                    it.blocked_code = Some("skill_blocked".into());
                    it.blocked_detail = Some("навык заблокирован или отключён в Hermes".into());
                } else if has_pending_skill_approval(&cfg.profile_dir, &sc.id, &it.path)
                    && it.kind != ItemKind::Blocked
                {
                    it.kind = ItemKind::Blocked;
                    it.requires_confirm = false;
                    it.blocked_code = Some("pending_hermes_approval".into());
                    it.blocked_detail =
                        Some("в Hermes есть ожидающее согласование изменение этого файла".into());
                }
            }
        }
    }

    items.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.kind.as_str().cmp(b.kind.as_str()))
    });
    let resolutions: BTreeMap<String, Resolution> = BTreeMap::new();
    let counts = compute_counts(&items, &resolutions);
    let pending_vec: Vec<String> = cfg.pending_detach.clone();
    let mut plan = Plan {
        format_version: PLAN_FORMAT_VERSION,
        plan_id: String::new(),
        group_id: cfg.group_id.clone(),
        device_id: cfg.device_id.clone(),
        base_revision: base.map(|b| b.revision_id.clone()),
        base_commit: base.map(|b| b.commit.clone()),
        remote_revision: remote_meta.revision_id.clone(),
        remote_commit: remote_meta.commit.clone(),
        remote_ciphertext_sha256: remote_meta.ciphertext_sha256.clone(),
        remote_checked_at_utc: checked_at_utc.to_string(),
        scope_fingerprint: scope_fingerprint(cfg),
        pending_detach: pending_vec,
        items,
        counts,
        resolutions,
        restore,
        created_at_utc: String::new(),
    };
    plan.plan_id = compute_plan_id(&plan);
    plan.created_at_utc = now_utc_rfc3339();
    Ok(plan)
}

pub fn save_plan(store: &Store, plan: &Plan) -> Result<()> {
    store.save_plan_json(&plan.plan_id, &serde_json::to_vec_pretty(plan)?)
}

pub fn load_plan(store: &Store, plan_id: &str) -> Result<Plan> {
    let bytes = store.load_plan_json(plan_id)?;
    let plan: Plan = serde_json::from_slice(&bytes)?;
    if plan.plan_id != plan_id {
        return Err(AppError::data(
            "bad_plan",
            "ID плана не совпадает с содержимым",
        ));
    }
    if plan.format_version != PLAN_FORMAT_VERSION {
        return Err(AppError::data(
            "unsupported_plan",
            "неизвестная версия плана",
        ));
    }
    Ok(plan)
}

pub fn manual_blob_path(store: &Store, blob_id: &str) -> Result<PathBuf> {
    if blob_id.is_empty()
        || blob_id.contains("..")
        || blob_id.contains('/')
        || blob_id.contains('\\')
    {
        return Err(AppError::data(
            "bad_blob_id",
            "некорректный идентификатор версии",
        ));
    }
    Ok(store.conflicts_dir().join(format!("manual-{blob_id}.age")))
}

/// Применение решения владельца к конфликту. Ничего не записывает в профиль;
/// сохраняет новый план с новым ID.
pub fn resolve_item(
    store: &Store,
    plan_id: &str,
    item_id: &str,
    decision: ResolveDecision,
    passphrase: &str,
) -> Result<Plan> {
    let mut plan = load_plan(store, plan_id)?;
    let item_idx = plan
        .items
        .iter()
        .position(|i| i.item_id == item_id)
        .ok_or_else(|| AppError::data("unknown_item", "элемент плана не найден"))?;
    let item = plan.items[item_idx].clone();
    if !matches!(item.kind, ItemKind::Conflict | ItemKind::RestoreConflict) {
        return Err(AppError::data(
            "not_conflict",
            "решение применимо только к конфликту",
        ));
    }
    let resolution = match decision {
        ResolveDecision::Local => Resolution::Local,
        ResolveDecision::Remote => Resolution::Remote,
        ResolveDecision::File(path) => {
            let bytes = crate::validate::read_external_manual_file(&path)?;
            // Проверка секретов и лимитов памяти для ручной версии.
            let findings = scan_file(&item.path, &bytes, Some(passphrase));
            if !findings.is_empty() {
                let kinds: Vec<&str> = findings.iter().map(|f| f.kind).collect();
                return Err(AppError::data(
                    "secret_detected",
                    format!(
                        "подготовленный файл содержит секреты ({}): {}",
                        item.path,
                        kinds.join(",")
                    ),
                ));
            }
            if let Some(limit) = match item.path.as_str() {
                ALLOWED_MEMORY_USER => Some(USER_MEMORY_MAX_CHARS),
                ALLOWED_MEMORY_AGENT => Some(AGENT_MEMORY_MAX_CHARS),
                _ => None,
            } {
                match std::str::from_utf8(&bytes) {
                    Ok(t) if t.chars().count() <= limit => {}
                    _ => {
                        return Err(AppError::data(
                            "memory_limit",
                            format!("ручная версия памяти превышает лимит {limit} символов"),
                        ))
                    }
                }
            }
            let sha = sha256_hex(&bytes);
            // Блоб именуется по старому ID плана и item_id; повторный resolve
            // с тем же файлом даст тот же SHA, но новый blob_id — это допустимо.
            let blob_id = format!("{}-{}", plan.plan_id, item.item_id);
            let blob_path = manual_blob_path(store, &blob_id)?;
            if let Some(parent) = blob_path.parent() {
                fs::create_dir_all(parent)?;
                crate::util::restrict_mode(parent, 0o700)?;
            }
            let enc = encrypt_bytes(&bytes, passphrase)?;
            crate::util::write_atomic(&blob_path, &enc, 0o600)?;
            Resolution::Manual {
                sha256: sha,
                size: bytes.len() as u64,
                blob_id,
            }
        }
    };
    plan.resolutions.insert(item.item_id.clone(), resolution);
    plan.counts = compute_counts(&plan.items, &plan.resolutions);
    plan.plan_id = compute_plan_id(&plan);
    plan.created_at_utc = now_utc_rfc3339();
    save_plan(store, &plan)?;
    Ok(plan)
}

pub enum ResolveDecision {
    Local,
    Remote,
    File(PathBuf),
}

/// Проверка, что план всё ещё соответствует состоянию: та же база, те же
/// разрешения, тот же удалённый коммит и тот же ID (включая решения).
#[allow(clippy::too_many_arguments)]
pub fn verify_plan_still_valid(
    store: &Store,
    cfg: &Config,
    base: Option<&BaseState>,
    remote_snapshot: &Snapshot,
    remote_meta: &RemoteMeta,
    checked_at_utc: &str,
    passphrase: &str,
    plan: &Plan,
) -> Result<()> {
    if plan.scope_fingerprint != scope_fingerprint(cfg) {
        return Err(AppError::stale(
            "scope_changed",
            "разрешения или scope изменились после создания плана",
        ));
    }
    if plan.remote_commit != remote_meta.commit {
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
    let mut fresh = build_plan(
        cfg,
        base,
        remote_snapshot,
        remote_meta,
        checked_at_utc,
        passphrase,
        plan.restore.clone(),
    )?;
    // Переносим решения владельца и пересчитываем детерминированный ID.
    for (item_id, res) in &plan.resolutions {
        let Some(it) = fresh.items.iter().find(|i| &i.item_id == item_id) else {
            return Err(AppError::stale(
                "item_changed",
                "элемент плана изменился после решения владельца",
            ));
        };
        if !matches!(it.kind, ItemKind::Conflict | ItemKind::RestoreConflict) {
            return Err(AppError::stale(
                "item_changed",
                "элемент плана больше не является конфликтом",
            ));
        }
        if let Resolution::Manual {
            sha256,
            size,
            blob_id,
        } = res
        {
            let blob_path = manual_blob_path(store, blob_id)?;
            let enc = fs::read(&blob_path)
                .map_err(|_| AppError::stale("manual_blob_missing", "ручная версия не найдена"))?;
            let bytes = crate::snapshot::decrypt_bytes(&enc, passphrase)?;
            if bytes.len() as u64 != *size || sha256_hex(&bytes) != *sha256 {
                return Err(AppError::stale(
                    "manual_blob_changed",
                    "ручная версия повреждена или изменена",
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
            "исходные данные изменились: план устарел, выполните check заново",
        ));
    }
    Ok(())
}

/// Чтение зашифрованного блоба ручной версии.
pub fn load_manual_bytes(store: &Store, res: &Resolution, passphrase: &str) -> Result<Vec<u8>> {
    match res {
        Resolution::Manual {
            sha256,
            size,
            blob_id,
        } => {
            let enc = fs::read(manual_blob_path(store, blob_id)?)
                .map_err(|_| AppError::data("manual_blob_missing", "ручная версия не найдена"))?;
            let bytes = crate::snapshot::decrypt_bytes(&enc, passphrase)?;
            if bytes.len() as u64 != *size || sha256_hex(&bytes) != *sha256 {
                return Err(AppError::data(
                    "manual_blob_changed",
                    "ручная версия повреждена",
                ));
            }
            Ok(bytes)
        }
        _ => Err(AppError::data(
            "not_manual",
            "решение не является ручной версией",
        )),
    }
}

pub fn now_checked_at() -> String {
    now_utc_rfc3339()
}

pub fn is_skill_path(path: &str) -> bool {
    logical_skill_id(path).is_some()
}

pub fn local_obs_summary(local: &LocalSnapshot) -> usize {
    local.obs.len()
}

#[allow(dead_code)]
fn _keep_scan_file(_: &str, _: &[u8]) {}
