//! Команды sync: init, check, status, doctor, scope и общие вспомогательные
//! функции получения удалённого снимка.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{looks_like_script, Config, Scope, SkillScope};
use crate::error::{AppError, Result, EXIT_DATA, EXIT_NETWORK, EXIT_OK, EXIT_OWNER};
use crate::git::{local_remote_allowed, validate_remote_url, Git};
use crate::hermes::{
    discover_skills, duplicate_skills, hermes_version, query_profile, run_hermes, SkillCandidate,
};
use crate::pathsafe;
use crate::pathsafe::{
    validate_logical_path, validate_rel_path, ALLOWED_IDENTITY_SOUL, ALLOWED_MEMORY_AGENT,
    ALLOWED_MEMORY_USER, LIMIT_TOTAL_BYTES,
};
use crate::plan::{build_plan, build_plan_with_local, save_plan, Plan, RestorePlanInfo};
use crate::secrets;
use crate::secrets::{prompt_secret_reader, LineReader, OsSecretStore, SecretStore};
use crate::snapshot::{decrypt_snapshot, encrypt_snapshot, Snapshot};
use crate::store::{BaseState, RemoteMeta, Store};
use crate::util::{now_utc_rfc3339, random_id, state_root};
use crate::validate::{
    collect_local, validate_skill_selection, validate_snapshot_contents, LocalObs,
};

#[derive(Debug, Clone)]
pub struct RemoteState {
    pub meta: RemoteMeta,
    pub snapshot: Snapshot,
    pub blob: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StatusFile {
    #[serde(default)]
    pub last_network_check_at_utc: Option<String>,
    #[serde(default)]
    pub last_plan_id: Option<String>,
    #[serde(default)]
    pub last_status: Option<String>,
    #[serde(default)]
    pub last_counts: Option<crate::plan::Counts>,
    #[serde(default)]
    pub last_reason_codes: Vec<String>,
    #[serde(default)]
    pub last_remote_commit: Option<String>,
    #[serde(default)]
    pub last_remote_source: Option<String>,
}

impl crate::store::Store {
    pub fn load_status(&self) -> Result<StatusFile> {
        let p = self.status_path();
        if !p.exists() {
            return Ok(StatusFile::default());
        }
        Ok(serde_json::from_str(&fs::read_to_string(p)?).unwrap_or_default())
    }
    pub fn save_status(&self, st: &StatusFile) -> Result<()> {
        crate::util::write_atomic(&self.status_path(), &serde_json::to_vec_pretty(st)?, 0o600)
    }
}

/// Получение и проверка удалённой ветки/снимка. Удалённое дерево не
/// выписывается на диск; коммит читается через git cat-file.
pub fn fetch_remote(
    store: &Store,
    cfg: &Config,
    passphrase: &str,
    interactive: bool,
) -> Result<RemoteState> {
    validate_remote_url(&cfg.remote_url, local_remote_allowed())?;
    let git = Git::open(store.git_dir(), cfg.remote_url.clone())?;
    let base = store.load_base()?;
    let head = git.fetch_branch(interactive)?.ok_or_else(|| {
        AppError::data(
            "remote_branch_missing",
            "удалённая ветка glupi-sync-v1 отсутствует; остановлена работа без пересоздания группы",
        )
    })?;
    if let Some(b) = &base {
        if b.commit != head && !git.is_ancestor(&b.commit, &head)? {
            return Err(AppError::data(
                "branch_rewritten",
                "удалённая ветка откатилась или её история разошлась с принятой базой",
            ));
        }
    }
    if let Some(prev) = store.load_remote_meta()? {
        if prev.commit != head && !git.is_ancestor(&prev.commit, &head)? {
            return Err(AppError::data(
                "branch_rewritten",
                "удалённая ветка переписана относительно ранее проверенной ревизии",
            ));
        }
    }
    let (blob, parent) = git.read_commit_snapshot(&head)?;
    let snapshot = decrypt_snapshot(&blob, passphrase, Some(&cfg.group_id))?;
    if snapshot.parent_commit != parent {
        return Err(AppError::data(
            "bad_parent",
            "поле parent_commit в снимке не совпадает с родителем коммита",
        ));
    }
    let meta = RemoteMeta {
        commit: head.clone(),
        revision_id: snapshot.revision_id.clone(),
        fetched_at_utc: now_utc_rfc3339(),
        ciphertext_sha256: crate::util::sha256_hex(&blob),
        parent_commit: parent,
    };
    store.save_remote_blob(&blob)?;
    store.save_remote_meta(&meta)?;
    Ok(RemoteState {
        meta,
        snapshot,
        blob,
    })
}

pub fn ensure_no_journal(store: &Store) -> Result<()> {
    if store.journal_path().exists() {
        return Err(AppError::recover(
            "journal_pending",
            "есть незавершённая операция; выполните glupi-core sync recover",
        ));
    }
    Ok(())
}

/// Сохранение зашифрованных копий обеих версий конфликта вне каталогов Hermes.
pub fn save_conflict_copies(
    store: &Store,
    cfg: &Config,
    plan: &Plan,
    remote_snapshot: &Snapshot,
    passphrase: &str,
) -> Result<()> {
    use crate::compare::ItemKind;
    if !plan
        .items
        .iter()
        .any(|i| matches!(i.kind, ItemKind::Conflict | ItemKind::RestoreConflict))
    {
        return Ok(());
    }
    let local = collect_local(cfg);
    let remote_contents: BTreeMap<String, Vec<u8>> =
        remote_snapshot.decoded_files()?.into_iter().collect();
    let source_contents: BTreeMap<String, Vec<u8>> = match &plan.restore {
        Some(ri) => {
            let blob = store.load_snapshot_blob(&ri.source_revision)?;
            let snap = decrypt_snapshot(&blob, passphrase, Some(&cfg.group_id))?;
            snap.decoded_files()?.into_iter().collect()
        }
        None => remote_contents.clone(),
    };
    let dir = store.conflicts_dir().join(&plan.plan_id);
    crate::util::secure_dir(&dir)?;
    for it in &plan.items {
        if !matches!(it.kind, ItemKind::Conflict | ItemKind::RestoreConflict) {
            continue;
        }
        let local_bytes = local.contents.get(&it.path).cloned();
        save_conflict_side(
            &dir.join(format!("{}.local.age", it.item_id)),
            local_bytes.as_deref(),
            passphrase,
        )?;
        let remote_bytes = source_contents.get(&it.path).cloned();
        save_conflict_side(
            &dir.join(format!("{}.remote.age", it.item_id)),
            remote_bytes.as_deref(),
            passphrase,
        )?;
    }
    Ok(())
}

pub fn save_conflict_side(path: &Path, bytes: Option<&[u8]>, passphrase: &str) -> Result<()> {
    let payload = serde_json::json!({
        "present": bytes.is_some(),
        "content_b64": bytes.map(crate::util::b64_encode).unwrap_or_default(),
    });
    let enc = crate::snapshot::encrypt_bytes(&serde_json::to_vec(&payload)?, passphrase)?;
    crate::util::write_atomic(path, &enc, 0o600)
}

pub fn run_check(
    store: &Store,
    cfg: &Config,
    passphrase: &str,
    interactive: bool,
    restore: Option<RestorePlanInfo>,
) -> Result<(Plan, RemoteState, Option<BaseState>)> {
    ensure_no_journal(store)?;
    let base = store.load_base()?;
    let remote = fetch_remote(store, cfg, passphrase, interactive)?;
    let checked = now_utc_rfc3339();
    let plan = build_plan(
        cfg,
        base.as_ref(),
        &remote.snapshot,
        &remote.meta,
        &checked,
        passphrase,
        restore,
    )?;
    save_plan(store, &plan)?;
    save_conflict_copies(store, cfg, &plan, &remote.snapshot, passphrase)?;
    let status_text = if plan.hard_blocked() {
        "blocked"
    } else if plan.needs_owner() {
        "needs_decision"
    } else if plan.is_empty() {
        "up_to_date"
    } else {
        "changes"
    };
    let st = StatusFile {
        last_network_check_at_utc: Some(checked.clone()),
        last_plan_id: Some(plan.plan_id.clone()),
        last_status: Some(status_text.to_string()),
        last_counts: Some(plan.counts.clone()),
        last_reason_codes: plan.reason_codes(),
        last_remote_commit: Some(remote.meta.commit.clone()),
        last_remote_source: Some("git ls-remote + fetch".to_string()),
    };
    store.save_status(&st)?;
    Ok((plan, remote, base))
}

pub fn print_plan_summary(plan: &Plan, cfg: &Config) {
    println!(
        "glupi · {} · {}",
        cfg.device_name,
        crate::util::now_utc_for_chat()
    );
    for it in &plan.items {
        match it.kind {
            crate::compare::ItemKind::Incoming => println!("Получить   {}", pretty_path(&it.path)),
            crate::compare::ItemKind::Outgoing => println!("Отправить  {}", pretty_path(&it.path)),
            crate::compare::ItemKind::DeleteLocal => {
                println!(
                    "Удалить локально  {} (требует подтверждения)",
                    pretty_path(&it.path)
                )
            }
            crate::compare::ItemKind::DeleteRemote => {
                println!(
                    "Удалить в обмене  {} (требует подтверждения)",
                    pretty_path(&it.path)
                )
            }
            crate::compare::ItemKind::Conflict => {
                println!("Конфликт   {} (item {})", pretty_path(&it.path), it.item_id)
            }
            crate::compare::ItemKind::RestoreConflict => {
                println!(
                    "Конфликт восстановления {} (item {})",
                    pretty_path(&it.path),
                    it.item_id
                )
            }
            crate::compare::ItemKind::Blocked => {
                println!(
                    "Блокировка {}: {} ({})",
                    pretty_path(&it.path),
                    it.blocked_code.as_deref().unwrap_or("blocked"),
                    it.blocked_detail.as_deref().unwrap_or("")
                )
            }
            crate::compare::ItemKind::ScopeRequired => {
                println!(
                    "Нужно разрешение: {} ({})",
                    pretty_path(&it.path),
                    it.blocked_code.as_deref().unwrap_or("scope")
                )
            }
            crate::compare::ItemKind::Adopt => {
                println!("Совпадает  {} (без перезаписи)", pretty_path(&it.path))
            }
            crate::compare::ItemKind::Detached => {
                if it.detach_direction.as_deref() == Some("publish") {
                    println!(
                        "Снять с обмена {} (локальная копия остаётся)",
                        pretty_path(&it.path)
                    )
                } else {
                    println!(
                        "Снято с обмена {} (локальная копия остаётся)",
                        pretty_path(&it.path)
                    )
                }
            }
            crate::compare::ItemKind::RestoreLocal => {
                println!("Восстановить локально {}", pretty_path(&it.path))
            }
            crate::compare::ItemKind::RestorePublish => {
                println!("Восстановить в обмене {}", pretty_path(&it.path))
            }
            crate::compare::ItemKind::RestoreBoth => {
                println!("Восстановить с обеих сторон {}", pretty_path(&it.path))
            }
            crate::compare::ItemKind::RestoreDeleteLocal => {
                println!(
                    "Удалить локально при восстановлении {} (требует подтверждения)",
                    pretty_path(&it.path)
                )
            }
        }
    }
    println!("{}", plan.compact_summary());
    println!(
        "ID плана: {}. Ничего не применено. Локальный diff: glupi-core sync diff {}",
        plan.plan_id, plan.plan_id
    );
}

pub fn pretty_path(logical: &str) -> String {
    logical.to_string()
}

pub fn check_json(plan: &Plan, checked_at: &str) -> serde_json::Value {
    let status = if plan.hard_blocked() {
        "blocked"
    } else if plan.needs_owner() {
        "needs_decision"
    } else if plan.is_empty() {
        "up_to_date"
    } else {
        "changes"
    };
    let items: Vec<serde_json::Value> = plan
        .items
        .iter()
        .map(|i| {
            serde_json::json!({
                "item_id": i.item_id,
                "path": i.path,
                "kind": i.kind.as_str(),
                "requires_confirm": i.requires_confirm,
                "blocked_code": i.blocked_code,
                "detach_direction": i.detach_direction,
                "resolved": plan.resolutions.contains_key(&i.item_id),
            })
        })
        .collect();
    serde_json::json!({
        "format_version": 1,
        "command": "check",
        "status": status,
        "checked_at": checked_at,
        "network_checked_at": plan.remote_checked_at_utc,
        "plan_id": plan.plan_id,
        "changes": plan.counts,
        "reason_codes": plan.reason_codes(),
        "items": items,
    })
}

pub fn status_json(cfg: &Config, st: &StatusFile, now: &str) -> serde_json::Value {
    let counts = st.last_counts.clone().unwrap_or_default();
    let mut reasons = Vec::new();
    if st.last_network_check_at_utc.is_none() {
        reasons.push("never_checked".to_string());
    }
    reasons.push("status_is_local_only".to_string());
    serde_json::json!({
        "format_version": 1,
        "command": "status",
        "status": "local_summary",
        "checked_at": now,
        "network_checked_at": st.last_network_check_at_utc,
        "network_source": st.last_remote_source,
        "plan_id": st.last_plan_id,
        "changes": counts,
        "reason_codes": reasons,
        "details": {
            "profile": cfg.profile,
            "device_name": cfg.device_name,
            "group_id": cfg.group_id,
            "remote_url": redact_url_for_display(&cfg.remote_url),
            "last_check_status": st.last_status,
            "scope_skills": cfg.scope.skills.len(),
            "pending_detach": cfg.pending_detach.len(),
            "remote_state_fresh": false
        }
    })
}

pub fn redact_url_for_display(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("https://") {
        if let Some((_, host)) = rest.split_once('@') {
            return format!("https://{host}");
        }
    }
    url.to_string()
}

pub fn print_status(cfg: &Config, st: &StatusFile) {
    println!("Профиль: {} ({})", cfg.profile, cfg.profile_dir.display());
    println!("Устройство: {} · группа {}", cfg.device_name, cfg.group_id);
    println!("Репозиторий: {}", redact_url_for_display(&cfg.remote_url));
    match &st.last_network_check_at_utc {
        Some(t) => {
            println!("Последняя проверка сети: {t} (источник: git ls-remote + fetch)");
            println!(
                "Результат последней проверки: {} · план {}",
                st.last_status.as_deref().unwrap_or("неизвестно"),
                st.last_plan_id.as_deref().unwrap_or("-")
            );
            if let Some(c) = &st.last_counts {
                println!(
                    "На момент проверки: получить {}, отправить {}, удалений {}, конфликтов {} (нерешённых {}), блокировок {}, разрешений {}",
                    c.incoming, c.outgoing, c.deletions, c.conflicts, c.unresolved_conflicts, c.blocked, c.needs_permission
                );
            }
        }
        None => println!("Последняя проверка сети: ещё не выполнялась"),
    }
    println!("Удалённое состояние в этом вызове не проверялось: status использует только локальные данные. Для свежей проверки выполните glupi-core sync check.");
    println!(
        "Навыков в scope: {}; файлов в scope: {}; ожидают снятия с обмена: {}",
        cfg.scope.skills.len(),
        cfg.scope.logical_paths().len(),
        cfg.pending_detach.len()
    );
    if let Ok(Some(base)) = Store::open_active().and_then(|s| s.load_base()) {
        println!(
            "Принятая база: ревизия {} · коммит {}",
            base.revision_id, base.commit
        );
    } else {
        println!("Принятая база: нет (первое подключение)");
    }
}

pub fn doctor_json(report: &DoctorReport, checked_at: &str) -> serde_json::Value {
    let counts = crate::plan::Counts {
        blocked: report
            .issues
            .iter()
            .filter(|i| i.severity == "error")
            .count(),
        ..Default::default()
    };
    serde_json::json!({
        "format_version": 1,
        "command": "doctor",
        "status": report.status.clone(),
        "checked_at": checked_at,
        "network_checked_at": report.network_checked_at.clone(),
        "plan_id": null,
        "changes": counts,
        "reason_codes": report.reason_codes.clone(),
        "details": {
            "git": report.git_version.clone(),
            "hermes": report.hermes_version.clone(),
            "profile": report.profile.clone(),
            "secret_store_available": report.secret_store_available,
            "remote_reachable": report.remote_reachable,
            "remote_branch": report.remote_branch,
            "format_checked": report.format_checked,
            "duplicate_skills": report.duplicate_skills.clone(),
            "issues": report.issues.clone(),
            "inside_git_worktree": report.inside_git_worktree,
        }
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorIssue {
    pub code: String,
    pub severity: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DoctorReport {
    pub status: String,
    pub reason_codes: Vec<String>,
    pub git_version: Option<String>,
    pub hermes_version: Option<String>,
    pub profile: String,
    pub secret_store_available: bool,
    pub remote_reachable: bool,
    pub remote_branch: bool,
    pub network_checked_at: Option<String>,
    pub format_checked: bool,
    pub duplicate_skills: Vec<serde_json::Value>,
    pub issues: Vec<DoctorIssue>,
    pub inside_git_worktree: bool,
    pub exit_code: i32,
}

impl DoctorReport {
    fn add(&mut self, code: &str, severity: &str, detail: String) {
        self.issues.push(DoctorIssue {
            code: code.to_string(),
            severity: severity.to_string(),
            detail,
        });
    }
}

pub fn run_doctor(store: &Store, cfg: &Config) -> Result<DoctorReport> {
    let mut r = DoctorReport {
        profile: cfg.profile.clone(),
        secret_store_available: OsSecretStore.available(),
        ..Default::default()
    };
    // Git
    match std::process::Command::new("git").arg("--version").output() {
        Ok(o) if o.status.success() => {
            r.git_version = Some(String::from_utf8_lossy(&o.stdout).trim().to_string());
        }
        _ => {
            r.reason_codes.push("git_not_found".into());
            r.add(
                "git_not_found",
                "error",
                "git не найден или не запускается".into(),
            );
        }
    }
    // Hermes и профиль
    match hermes_version() {
        Ok(v) => r.hermes_version = Some(v),
        Err(e) => {
            r.reason_codes.push(e.reason.clone());
            r.add(&e.reason, "error", e.message);
        }
    }
    match query_profile(&cfg.profile) {
        Ok(pi) => {
            if pi.profile_dir != cfg.profile_dir {
                r.reason_codes.push("profile_path_changed".into());
                r.add(
                    "profile_path_changed",
                    "error",
                    format!(
                        "путь профиля изменился: {} вместо {}",
                        pi.profile_dir.display(),
                        cfg.profile_dir.display()
                    ),
                );
            }
            if pi.create_dir != cfg.create_dir || pi.skills_roots != cfg.skills_roots {
                r.reason_codes.push("skills_paths_changed".into());
                r.add(
                    "skills_paths_changed",
                    "error",
                    "каталоги навыков Hermes отличаются от настроенных; выполните проверку и при необходимости init/scope"
                        .into(),
                );
            }
        }
        Err(e) => {
            r.reason_codes.push(e.reason.clone());
            r.add(&e.reason, "error", e.message);
        }
    }
    // Доступ к каталогам
    for root in &cfg.skills_roots {
        match fs::read_dir(root) {
            Ok(_) => {}
            Err(_) => {
                r.reason_codes.push("skills_root_inaccessible".into());
                r.add(
                    "skills_root_inaccessible",
                    "error",
                    format!("каталог навыков недоступен: {}", root.display()),
                );
            }
        }
        if root.join(".git").exists() {
            r.inside_git_worktree = true;
        }
    }
    if !cfg.profile_dir.is_dir() {
        r.reason_codes.push("profile_dir_missing".into());
        r.add(
            "profile_dir_missing",
            "error",
            "каталог профиля недоступен".into(),
        );
    }
    // Дубли навыков с приоритетом
    let cands = discover_skills(&cfg.skills_roots);
    let dups = duplicate_skills(&cands);
    for (name, locs) in &dups {
        let arr: Vec<serde_json::Value> = locs
            .iter()
            .map(|c| {
                serde_json::json!({
                    "id": c.id,
                    "root_index": c.root_index,
                    "root": cfg.skills_roots[c.root_index].display().to_string(),
                    "rel_dir": c.rel_dir,
                    "priority": c.root_index,
                    "priority_note": if c.root_index == 0 { "create_dir — высший приоритет" } else { "external_dirs по порядку" }
                })
            })
            .collect();
        r.duplicate_skills
            .push(serde_json::json!({"name": name, "locations": arr}));
        r.add(
            "duplicate_skill",
            "warning",
            format!("навык с именем {name} найден в нескольких местах; выбор не выполняется автоматически, укажите корень явно"),
        );
    }
    // Полнота выбранных навыков, ожидающие согласования
    for sc in &cfg.scope.skills {
        let issues = validate_skill_selection(cfg, sc, &cands);
        for i in issues {
            let severity = if i.code == "pending_hermes_approval" {
                "warning"
            } else {
                "error"
            };
            if severity == "error" {
                r.reason_codes.push(i.code.to_string());
            }
            r.add(i.code, severity, format!("{}: {}", i.path, i.detail));
        }
    }
    // Хранилище секретов
    if !r.secret_store_available {
        r.add(
            "secret_store_unavailable",
            "warning",
            "системное хранилище секретов недоступно: потребуется интерактивный ввод, фоновый запуск будет пропущен"
                .into(),
        );
    }
    // Удалённая часть
    r.network_checked_at = Some(now_utc_rfc3339());
    match validate_remote_url(&cfg.remote_url, local_remote_allowed()) {
        Err(e) => {
            r.reason_codes.push(e.reason.clone());
            r.add(&e.reason, "error", e.message);
            r.remote_reachable = false;
        }
        Ok(()) => {
            let git = Git::open(store.git_dir(), cfg.remote_url.clone())?;
            match git.remote_head(false) {
                Ok(Some(head)) => {
                    r.remote_reachable = true;
                    r.remote_branch = true;
                    // Базовая привязка
                    if let Ok(Some(base)) = store.load_base() {
                        if base.commit != head {
                            let git2 = Git::open(store.git_dir(), cfg.remote_url.clone())?;
                            if git2.fetch_branch(false).is_ok() {
                                match git2.is_ancestor(&base.commit, &head) {
                                    Ok(true) => {}
                                    _ => {
                                        r.reason_codes.push("branch_rewritten".into());
                                        r.add(
                                            "branch_rewritten",
                                            "error",
                                            "удалённая ветка откатилась или разошлась с базой"
                                                .into(),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    // Проверка формата без запроса пароля: только если фраза есть в ОС-хранилище.
                    match OsSecretStore.get(&cfg.group_id) {
                        Ok(Some(pass)) => match fetch_remote(store, cfg, &pass, false) {
                            Ok(remote) => {
                                r.format_checked = true;
                                let issues =
                                    validate_snapshot_contents(&remote.snapshot, Some(&pass));
                                for i in issues {
                                    r.reason_codes.push(i.code.to_string());
                                    r.add(i.code, "error", format!("{}: {}", i.path, i.detail));
                                }
                            }
                            Err(e) => {
                                r.reason_codes.push(e.reason.clone());
                                r.add(&e.reason, "error", e.message);
                            }
                        },
                        _ => {
                            r.add(
                                "format_not_checked",
                                "warning",
                                "формат удалённого снимка не проверен: фраза не сохранена в хранилище ОС, интерактивный ввод в doctor не выполняется".into(),
                            );
                        }
                    }
                }
                Ok(None) => {
                    r.remote_reachable = true;
                    r.remote_branch = false;
                    r.reason_codes.push("remote_branch_missing".into());
                    r.add(
                        "remote_branch_missing",
                        "error",
                        "удалённая ветка glupi-sync-v1 отсутствует".into(),
                    );
                }
                Err(e) => {
                    r.remote_reachable = false;
                    r.reason_codes.push(e.reason.clone());
                    let severity = if e.exit == EXIT_NETWORK {
                        "warning"
                    } else {
                        "error"
                    };
                    r.add(&e.reason, severity, e.message);
                }
            }
        }
    }
    let has_local_errors = r
        .issues
        .iter()
        .any(|i| i.severity == "error" && i.code != "git_network");
    if has_local_errors {
        r.exit_code = EXIT_DATA;
        r.status = "error".into();
    } else if !r.remote_reachable {
        r.exit_code = EXIT_NETWORK;
        r.status = "degraded".into();
    } else if r.issues.iter().any(|i| i.severity == "error") {
        r.exit_code = EXIT_DATA;
        r.status = "error".into();
    } else {
        r.exit_code = EXIT_OK;
        r.status = "ok".into();
    }
    if r.inside_git_worktree {
        r.add(
            "git_worktree",
            "warning",
            "корень навыков находится в рабочей копии Git; синхронизатор не выполняет git add/commit/pull/reset в этой копии и меняет только файлы на диске. Убедитесь, что другой автоматический обмен (git pull, cron, другой синхронизатор) не управляет теми же файлами, и выберите один механизм"
                .into(),
        );
    }
    Ok(r)
}

pub fn print_doctor(r: &DoctorReport) {
    println!("glupi-core sync doctor");
    println!("Git: {}", r.git_version.as_deref().unwrap_or("не найден"));
    println!(
        "Hermes: {}",
        r.hermes_version.as_deref().unwrap_or("не определён")
    );
    println!("Профиль: {}", r.profile);
    println!(
        "Хранилище секретов ОС: {}",
        if r.secret_store_available {
            "доступно"
        } else {
            "недоступно"
        }
    );
    println!(
        "Удалённая ветка: {}",
        if r.remote_branch {
            "доступна"
        } else if r.remote_reachable {
            "не найдена"
        } else {
            "не проверена (нет связи)"
        }
    );
    println!(
        "Проверка формата снимка: {}",
        if r.format_checked {
            "выполнена"
        } else {
            "не выполнялась"
        }
    );
    if !r.duplicate_skills.is_empty() {
        println!("Дубли навыков:");
        for d in &r.duplicate_skills {
            println!("  {d}");
        }
    }
    for i in &r.issues {
        println!("[{}] {}: {}", i.severity, i.code, i.detail);
    }
    println!("Итог: {} (код {})", r.status, r.exit_code);
}

// ---------------------------------------------------------------------------
// Scope

pub fn enumerate_skill_candidates(skill_dir: &Path) -> (Vec<String>, Vec<String>) {
    let mut docs = Vec::new();
    let mut scripts = Vec::new();
    fn walk(root: &Path, cur: &Path, docs: &mut Vec<String>, scripts: &mut Vec<String>) {
        let Ok(rd) = fs::read_dir(cur) else { return };
        let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with('.')
                || matches!(name, "node_modules" | "__pycache__" | "target" | "venv")
            {
                continue;
            }
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            if md.file_type().is_symlink() {
                continue;
            }
            if md.file_type().is_dir() {
                walk(root, &p, docs, scripts);
            } else if md.file_type().is_file() {
                let rel = p
                    .strip_prefix(root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel == "SKILL.md" {
                    docs.push(rel);
                    continue;
                }
                if validate_rel_path(&rel).is_err() {
                    continue;
                }
                let lower = name.to_lowercase();
                let mut is_script = looks_like_script(name) || rel.starts_with("scripts/");
                if !is_script && md.len() <= 4096 {
                    if let Ok(bytes) = fs::read(&p) {
                        if bytes.starts_with(b"#!") {
                            is_script = true;
                        }
                    }
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if md.permissions().mode() & 0o111 != 0 {
                        is_script = true;
                    }
                }
                let _ = lower;
                if is_script {
                    scripts.push(rel);
                } else {
                    docs.push(rel);
                }
            }
        }
    }
    walk(skill_dir, skill_dir, &mut docs, &mut scripts);
    docs.sort();
    scripts.sort();
    (docs, scripts)
}

pub fn print_scope(cfg: &Config) {
    println!(
        "Scope группы {} (устройство {})",
        cfg.group_id, cfg.device_name
    );
    if cfg.scope.skills.is_empty() {
        println!("Навыки: не выбраны");
    } else {
        println!("Навыки:");
        for s in &cfg.scope.skills {
            let root = cfg
                .skills_roots
                .get(s.root_index)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "?".into());
            println!(
                "  {} (root {}: {}, папка {})",
                s.id, s.root_index, root, s.rel_dir
            );
            println!("    файлы: {}", s.files.join(", "));
            if s.scripts.is_empty() {
                println!("    скрипты: не разрешены");
            } else {
                println!("    скрипты: {}", s.scripts.join(", "));
            }
        }
    }
    println!(
        "identity/SOUL.md: {}",
        if cfg.scope.soul {
            "включено"
        } else {
            "выключено"
        }
    );
    println!(
        "memory/USER.md: {}",
        if cfg.scope.user_memory {
            "включено"
        } else {
            "выключено"
        }
    );
    println!(
        "memory/MEMORY.md: {}",
        if cfg.scope.agent_memory {
            "включено"
        } else {
            "выключено"
        }
    );
    if !cfg.pending_detach.is_empty() {
        println!("Ожидают снятия с обмена:");
        for p in &cfg.pending_detach {
            println!("  {p}");
        }
    }
    let changed: Vec<String> = cfg.scope.logical_paths();
    println!("Всего общих файлов: {}", changed.len());
}

fn parse_skill_id_arg(s: &str) -> Result<(String, Option<usize>)> {
    if let Some((id, root)) = s.rsplit_once(':') {
        if let Ok(n) = root.parse::<usize>() {
            validate_rel_path(id)?;
            return Ok((id.to_string(), Some(n)));
        }
    }
    validate_rel_path(s)?;
    Ok((s.to_string(), None))
}

fn select_candidate<'a>(
    cands: &'a [SkillCandidate],
    id: &str,
    root: Option<usize>,
) -> Result<&'a SkillCandidate> {
    let matches: Vec<&SkillCandidate> = cands
        .iter()
        .filter(|c| c.id == id && root.map(|r| c.root_index == r).unwrap_or(true))
        .collect();
    if matches.is_empty() {
        return Err(AppError::data(
            "skill_not_found",
            format!("навык {id} не найден в каталогах навыков"),
        ));
    }
    if matches.len() > 1 {
        let locs: Vec<String> = matches
            .iter()
            .map(|c| format!("root {} (приоритет {})", c.root_index, c.root_index))
            .collect();
        return Err(AppError::data(
            "duplicate_skill_choose_root",
            format!(
                "навык {id} найден в нескольких местах: {}; укажите root явно (id:номер)",
                locs.join(", ")
            ),
        ));
    }
    Ok(matches[0])
}

fn reset_base_for_paths(store: &Store, paths: &BTreeSet<String>) -> Result<()> {
    if let Some(mut base) = store.load_base()? {
        base.files.retain(|f| !paths.contains(&f.path));
        base.detached.retain(|p| !paths.contains(p));
        store.save_base(&base)?;
    }
    Ok(())
}

#[derive(Debug)]
pub enum ScopeCommand {
    Show,
    AddSkill {
        id: String,
        root: Option<usize>,
        files: Option<Vec<String>>,
        scripts: Option<Vec<String>>,
    },
    RemoveSkill {
        id: String,
    },
    Exclude {
        logical: String,
    },
    AllowFile {
        logical: String,
    },
    AllowScript {
        logical: String,
    },
    SetConsent {
        which: String,
        enabled: bool,
    },
}

pub fn apply_scope_command(store: &Store, cfg: &mut Config, cmd: ScopeCommand) -> Result<String> {
    let mut base_touched: BTreeSet<String> = BTreeSet::new();
    let mut msg = String::new();
    let allow_is_script = matches!(&cmd, ScopeCommand::AllowScript { .. });
    match cmd {
        ScopeCommand::Show => {}
        ScopeCommand::AddSkill {
            id,
            root,
            files,
            scripts,
        } => {
            if cfg.scope.skill(&id).is_some() {
                return Err(AppError::data(
                    "skill_already_in_scope",
                    format!("навык {id} уже в scope; используйте --allow-file/--allow-script"),
                ));
            }
            let cands = discover_skills(&cfg.skills_roots);
            let cand = select_candidate(&cands, &id, root)?;
            let (docs_found, scripts_found) = enumerate_skill_candidates(&cand.path);
            let chosen_files = match files {
                Some(f) => f,
                None => docs_found.clone(),
            };
            let chosen_scripts = scripts.unwrap_or_default();
            for f in &chosen_scripts {
                if !scripts_found.contains(f) {
                    return Err(AppError::data(
                        "script_not_found",
                        format!("скрипт {f} не найден в навыке {id}"),
                    ));
                }
            }
            let mut chosen = chosen_files.clone();
            chosen.extend(chosen_scripts.iter().cloned());
            chosen.sort();
            chosen.dedup();
            if chosen.len() > pathsafe::LIMIT_FILES {
                return Err(AppError::data(
                    "limit_exceeded",
                    "слишком много файлов навыка",
                ));
            }
            for f in &chosen {
                validate_rel_path(f)?;
                if !cand.path.join(f).is_file() {
                    return Err(AppError::data(
                        "incomplete_skill",
                        format!("файл {f} отсутствует в навыке {id}"),
                    ));
                }
                if looks_like_script(f) && !chosen_scripts.contains(f) {
                    return Err(AppError::data(
                        "script_requires_approval",
                        format!("скрипт {f} нужно разрешить отдельно (--scripts)"),
                    ));
                }
            }
            if !chosen_files.iter().any(|f| f == "SKILL.md") {
                return Err(AppError::data(
                    "incomplete_skill",
                    "навык должен включать SKILL.md",
                ));
            }
            let sc = SkillScope {
                id: id.clone(),
                root_index: cand.root_index,
                rel_dir: cand.rel_dir.clone(),
                files: chosen_files,
                scripts: chosen_scripts,
            };
            let old_scope = cfg.scope.clone();
            cfg.scope.skills.push(sc);
            cfg.validate()?;
            let issues = validate_skill_selection(cfg, cfg.scope.skill(&id).unwrap(), &cands);
            if !issues.is_empty() {
                cfg.scope = old_scope;
                let list: Vec<String> = issues
                    .iter()
                    .map(|i| format!("{} {}: {}", i.code, i.path, i.detail))
                    .collect();
                return Err(AppError::data(
                    issues[0].code,
                    format!("навык {id} не подключён: {}", list.join("; ")),
                ));
            }
            let s = cfg.scope.skill(&id).unwrap();
            let logicals: Vec<String> = s.all_files().map(|f| s.logical_path(f)).collect();
            cfg.pending_detach.retain(|p| !logicals.contains(p));
            base_touched.extend(logicals.iter().cloned());
            msg = format!(
                "Навык {id} добавлен в scope.\nФайлы: {}\nСкрипты: {}",
                s.files.join(", "),
                if s.scripts.is_empty() {
                    "не разрешены".to_string()
                } else {
                    s.scripts.join(", ")
                }
            );
        }
        ScopeCommand::RemoveSkill { id } => {
            let idx = cfg
                .scope
                .skills
                .iter()
                .position(|s| s.id == id)
                .ok_or_else(|| AppError::data("skill_not_in_scope", "навык не найден в scope"))?;
            let sc = cfg.scope.skills.remove(idx);
            for f in sc.all_files() {
                cfg.pending_detach.push(sc.logical_path(f));
            }
            msg = format!(
                "Навык {id} исключён из scope; локальные файлы оставлены на диске, пути помечены для снятия с обмена"
            );
        }
        ScopeCommand::Exclude { logical } => {
            validate_logical_path(&logical)?;
            match logical.as_str() {
                ALLOWED_IDENTITY_SOUL => {
                    cfg.scope.soul = false;
                    cfg.pending_detach.push(logical.clone());
                }
                ALLOWED_MEMORY_USER => {
                    cfg.scope.user_memory = false;
                    cfg.pending_detach.push(logical.clone());
                }
                ALLOWED_MEMORY_AGENT => {
                    cfg.scope.agent_memory = false;
                    cfg.pending_detach.push(logical.clone());
                }
                _ => {
                    let (id, rel) = cfg.scope.split_skill_logical(&logical).ok_or_else(|| {
                        AppError::data("bad_path", "некорректный путь навыка или навык не в scope")
                    })?;
                    if rel == "SKILL.md" {
                        return Err(AppError::data(
                            "cannot_exclude_skill_md",
                            "SKILL.md нельзя исключить по одному: используйте --remove-skill",
                        ));
                    }
                    let sc = cfg
                        .scope
                        .skill_mut(&id)
                        .ok_or_else(|| AppError::data("skill_not_in_scope", "навык не в scope"))?;
                    let before = sc.files.len() + sc.scripts.len();
                    sc.files.retain(|f| f != &rel);
                    sc.scripts.retain(|f| f != &rel);
                    if before == sc.files.len() + sc.scripts.len() {
                        return Err(AppError::data(
                            "file_not_in_scope",
                            "файл не входит в scope",
                        ));
                    }
                    cfg.pending_detach.push(logical.clone());
                }
            }
            msg = format!(
                "Путь {logical} исключён из обмена; локальная копия остаётся на диске, второй ПК получит пометку detached"
            );
        }
        ScopeCommand::AllowFile { logical } | ScopeCommand::AllowScript { logical } => {
            let is_script = allow_is_script;
            validate_logical_path(&logical)?;
            let (id, rel) = cfg.scope.split_skill_logical(&logical).ok_or_else(|| {
                AppError::data(
                    "bad_path",
                    "ожидается путь навыка skills/<id>/<файл> из текущего scope",
                )
            })?;
            if rel == "SKILL.md" && is_script {
                return Err(AppError::data("bad_path", "SKILL.md не является скриптом"));
            }
            let sc = cfg.scope.skill_mut(&id).ok_or_else(|| {
                AppError::data("skill_not_in_scope", "сначала добавьте навык в scope")
            })?;
            if is_script && !looks_like_script(&rel) && !rel.starts_with("scripts/") {
                return Err(AppError::data(
                    "not_script",
                    "указанный файл не похож на скрипт",
                ));
            }
            if !is_script && looks_like_script(&rel) {
                return Err(AppError::data(
                    "script_requires_approval",
                    "скрипты разрешаются только через --allow-script",
                ));
            }
            if is_script {
                if !sc.scripts.contains(&rel) {
                    sc.scripts.push(rel.clone());
                }
                sc.files.retain(|f| f != &rel);
            } else if !sc.files.contains(&rel) {
                sc.files.push(rel.clone());
                sc.scripts.retain(|f| f != &rel);
            }
            cfg.pending_detach.retain(|p| p != &logical);
            base_touched.insert(logical.clone());
            msg = format!(
                "Файл {logical} разрешён; старая база для него сброшена (первичное подключение)"
            );
        }
        ScopeCommand::SetConsent { which, enabled } => {
            let (flag, logical) = match which.as_str() {
                "soul" => (&mut cfg.scope.soul, ALLOWED_IDENTITY_SOUL),
                "user_memory" => (&mut cfg.scope.user_memory, ALLOWED_MEMORY_USER),
                "agent_memory" => (&mut cfg.scope.agent_memory, ALLOWED_MEMORY_AGENT),
                _ => return Err(AppError::data("bad_consent", "неизвестный вид согласия")),
            };
            *flag = enabled;
            if enabled {
                cfg.pending_detach.retain(|p| p != logical);
                base_touched.insert(logical.to_string());
            } else {
                cfg.pending_detach.push(logical.to_string());
            }
            msg = format!(
                "Согласие для {logical}: {}",
                if enabled {
                    "включено"
                } else {
                    "выключено"
                }
            );
        }
    }
    cfg.pending_detach.sort();
    cfg.pending_detach.dedup();
    cfg.scope = cfg.scope_sorted();
    cfg.validate()?;
    store.save_config(cfg)?;
    if !base_touched.is_empty() {
        reset_base_for_paths(store, &base_touched)?;
    }
    Ok(msg)
}

// ---------------------------------------------------------------------------
// Init

pub struct InitOptions {
    pub profile: Option<String>,
    pub device_name: Option<String>,
    pub mode: Option<String>,
    pub remote_url: Option<String>,
    /// Элементы вида `id` или `id:root_index`.
    pub skills: Option<Vec<String>>,
    pub skill_files: BTreeMap<String, Vec<String>>,
    pub skill_scripts: BTreeMap<String, Vec<String>>,
    pub soul: Option<bool>,
    pub user_memory: Option<bool>,
    pub agent_memory: Option<bool>,
    pub store_passphrase: Option<bool>,
    pub confirm_publish: Option<bool>,
}

pub fn run_init(opts: InitOptions, reader: &mut LineReader) -> Result<i32> {
    let root = state_root();
    if root.join("active.json").exists() {
        return Err(AppError::data(
            "already_initialized",
            "активная группа уже настроена; удалите/смените хранилище осознанно или используйте существующую настройку",
        ));
    }
    let profile = match opts.profile {
        Some(p) => p,
        None => {
            let s = reader.next_line("Профиль Hermes [glupi]: ")?;
            if s.trim().is_empty() {
                "glupi".to_string()
            } else {
                s.trim().to_string()
            }
        }
    };
    // Проверка Hermes: без отката на default.
    let pi = query_profile(&profile)?;
    let device_name = match opts.device_name {
        Some(n) => n,
        None => {
            let s = reader.next_line("Имя этого устройства (локально, не передаётся): ")?;
            if s.trim().is_empty() {
                "device".to_string()
            } else {
                s.trim().to_string()
            }
        }
    };
    let mode = match opts.mode {
        Some(m) => m,
        None => {
            let s = reader
                .next_line("Режим (create — создать группу, join — подключиться) [create]: ")?;
            if s.trim().is_empty() {
                "create".to_string()
            } else {
                s.trim().to_string()
            }
        }
    };
    if mode != "create" && mode != "join" {
        return Err(AppError::data(
            "bad_mode",
            "режим должен быть create или join",
        ));
    }
    let remote_url = match opts.remote_url {
        Some(u) => u,
        None => reader
            .next_line("HTTPS-адрес репозитория: ")?
            .trim()
            .to_string(),
    };
    validate_remote_url(&remote_url, local_remote_allowed())?;

    // Выбор навыков.
    let cands = discover_skills(&pi.skills_roots);
    let skill_specs: Vec<String> = match opts.skills {
        Some(v) => v,
        None => {
            if cands.is_empty() {
                Vec::new()
            } else {
                println!("Найденные навыки:");
                for c in &cands {
                    println!(
                        "  {} (root {}, приоритет {}) — {}",
                        c.id,
                        c.root_index,
                        c.root_index,
                        c.description.as_deref().unwrap_or("")
                    );
                }
                let s = reader
                    .next_line("Навыки для обмена (id через запятую, пусто — без навыков): ")?;
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            }
        }
    };
    let mut scope = Scope::default();
    for spec in &skill_specs {
        let (id, root_req) = parse_skill_id_arg(spec)?;
        let cand = select_candidate(&cands, &id, root_req)?;
        let (docs, scripts) = enumerate_skill_candidates(&cand.path);
        let files = if let Some(f) = opts.skill_files.get(&id) {
            f.clone()
        } else if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            println!("Навык {id}: файлы (без скриптов): {}", docs.join(", "));
            let ans = reader.next_line("Включить эти файлы? [y/N]: ")?;
            if ans.trim().eq_ignore_ascii_case("y") || ans.trim().eq_ignore_ascii_case("да") {
                docs.clone()
            } else {
                return Err(AppError::owner(
                    "scope_files_declined",
                    format!("файлы навыка {id} не подтверждены"),
                ));
            }
        } else {
            docs.clone()
        };
        let chosen_scripts = if let Some(s) = opts.skill_scripts.get(&id) {
            s.clone()
        } else if !scripts.is_empty() && std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            println!("Навык {id}: найденные скрипты: {}", scripts.join(", "));
            let ans = reader.next_line("Разрешить эти скрипты поимённо? [y/N]: ")?;
            if ans.trim().eq_ignore_ascii_case("y") || ans.trim().eq_ignore_ascii_case("да") {
                scripts.clone()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        for f in &files {
            validate_rel_path(f)?;
            if !cand.path.join(f).is_file() {
                return Err(AppError::data(
                    "incomplete_skill",
                    format!("файл {f} отсутствует в навыке {id}"),
                ));
            }
            if looks_like_script(f) && !chosen_scripts.contains(f) {
                return Err(AppError::data(
                    "script_requires_approval",
                    format!("скрипт {f} навыка {id} не разрешён отдельно"),
                ));
            }
        }
        for s in &chosen_scripts {
            if !scripts.contains(s) || !cand.path.join(s).is_file() {
                return Err(AppError::data(
                    "script_not_found",
                    format!("скрипт {s} не найден в навыке {id}"),
                ));
            }
        }
        if !files.iter().any(|f| f == "SKILL.md") {
            return Err(AppError::data(
                "incomplete_skill",
                "навык должен включать SKILL.md",
            ));
        }
        scope.skills.push(SkillScope {
            id: id.clone(),
            root_index: cand.root_index,
            rel_dir: cand.rel_dir.clone(),
            files: files.clone(),
            scripts: chosen_scripts.clone(),
        });
        println!(
            "Навык {id}: файлы [{}], скрипты [{}]",
            files.join(", "),
            if chosen_scripts.is_empty() {
                "не разрешены".into()
            } else {
                chosen_scripts.join(", ")
            }
        );
    }
    // Согласия
    let ask_consent = |flag: Option<bool>, label: &str, reader: &mut LineReader| -> Result<bool> {
        match flag {
            Some(v) => Ok(v),
            None => {
                if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                    let a = reader.next_line(&format!("Включить {label}? [y/N]: "))?;
                    Ok(a.trim().eq_ignore_ascii_case("y") || a.trim().eq_ignore_ascii_case("да"))
                } else {
                    Ok(false)
                }
            }
        }
    };
    scope.soul = ask_consent(opts.soul, "identity/SOUL.md", reader)?;
    scope.user_memory = ask_consent(opts.user_memory, "memory/USER.md", reader)?;
    scope.agent_memory = ask_consent(opts.agent_memory, "memory/MEMORY.md", reader)?;

    // Фраза снимка
    let passphrase = if mode == "create" {
        let p1 = prompt_secret_reader(
            reader,
            "Новая длинная случайная фраза снимка (ввод скрыт): ",
        )?;
        let p2 = prompt_secret_reader(reader, "Повторите фразу снимка: ")?;
        if p1 != p2 {
            return Err(AppError::data("passphrase_mismatch", "фразы не совпадают"));
        }
        if p1.chars().count() < 20 {
            return Err(AppError::data(
                "weak_passphrase",
                "фраза снимка должна быть не короче 20 символов; используйте длинную случайную фразу",
            ));
        }
        println!("Сохраните фразу снимка в личном менеджере паролей. Потеря всех копий фразы исключает штатное восстановление данных из зашифрованной истории.");
        p1
    } else {
        prompt_secret_reader(reader, "Фраза снимка для подключения (ввод скрыт): ")?
    };
    if passphrase.is_empty() {
        return Err(AppError::data("empty_passphrase", "пустая фраза снимка"));
    }
    // Согласие на системное хранилище
    let store_pw = match opts.store_passphrase {
        Some(v) => v,
        None => {
            if std::io::IsTerminal::is_terminal(&std::io::stdin()) && OsSecretStore.available() {
                let a =
                    reader.next_line("Сохранить фразу снимка в системном хранилище ОС? [y/N]: ")?;
                a.trim().eq_ignore_ascii_case("y") || a.trim().eq_ignore_ascii_case("да")
            } else {
                false
            }
        }
    };
    if store_pw && !OsSecretStore.available() {
        return Err(AppError::data(
            "secret_store_unavailable",
            "системное хранилище секретов недоступно",
        ));
    }

    let now = now_utc_rfc3339();
    let device_id = random_id("d", 8)?;

    if mode == "create" {
        let git = Git::open(state_root().join("tmp-git-probe"), remote_url.clone())?;
        // Проверяем пустоту ветки до создания состояния.
        if git.remote_head(true)?.is_some() {
            let _ = fs::remove_dir_all(state_root().join("tmp-git-probe"));
            return Err(AppError::data(
                "remote_branch_not_empty",
                "ветка glupi-sync-v1 уже существует; для подключения используйте режим join",
            ));
        }
        let _ = fs::remove_dir_all(state_root().join("tmp-git-probe"));
        let group_id = random_id("g", 12)?;
        let store = Store::init_group(&root, &group_id)?;
        let mut cfg = Config {
            format_version: 1,
            group_id: group_id.clone(),
            device_id: device_id.clone(),
            device_name,
            profile: pi.profile.clone(),
            profile_dir: pi.profile_dir.clone(),
            skills_roots: pi.skills_roots.clone(),
            create_dir: pi.create_dir.clone(),
            external_dirs: pi.external_dirs.clone(),
            remote_url: remote_url.clone(),
            scope: scope.clone(),
            pending_detach: Vec::new(),
            keychain_consent: store_pw,
            created_at_utc: now.clone(),
            hermes_version: pi.hermes_version.clone(),
            platform: pi.platform.clone(),
        };
        cfg.scope = cfg.scope_sorted();
        cfg.validate()?;
        // Проверка выбранных навыков
        for sc in &cfg.scope.skills {
            let issues = validate_skill_selection(&cfg, sc, &cands);
            if !issues.is_empty() {
                let list: Vec<String> = issues
                    .iter()
                    .map(|i| format!("{} {}: {}", i.code, i.path, i.detail))
                    .collect();
                let _ = fs::remove_dir_all(&store.group_dir);
                let _ = fs::remove_file(root.join("active.json"));
                return Err(AppError::data(issues[0].code, list.join("; ")));
            }
        }
        let local = collect_local(&cfg);
        // Сначала предпросмотр первой публикации.
        println!("Предпросмотр первой публикации группы {group_id}:");
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        for logical in cfg.scope.logical_paths() {
            match local.obs.get(&logical) {
                Some(LocalObs::Present { .. }) => {
                    let bytes = local.contents.get(&logical).cloned().unwrap_or_default();
                    println!("  {} ({} байт)", logical, bytes.len());
                    entries.push((logical, bytes));
                }
                Some(LocalObs::Absent) => {
                    println!("  {} — отсутствует локально (будет пропущен)", logical);
                }
                Some(LocalObs::Failed { code }) => {
                    let _ = fs::remove_dir_all(&store.group_dir);
                    let _ = fs::remove_file(root.join("active.json"));
                    return Err(AppError::data(
                        code.clone(),
                        format!("не удалось прочитать {logical}"),
                    ));
                }
                None => {}
            }
        }
        if entries.is_empty() {
            println!("Нет файлов для первой публикации.");
        }
        let combined_total: usize = entries.iter().map(|(_, b)| b.len()).sum();
        if combined_total as u64 > LIMIT_TOTAL_BYTES {
            let _ = fs::remove_dir_all(&store.group_dir);
            let _ = fs::remove_file(root.join("active.json"));
            return Err(AppError::data(
                "limit_exceeded",
                "превышен суммарный лимит 8 МиБ",
            ));
        }
        let confirm = match opts.confirm_publish {
            Some(v) => v,
            None => {
                if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                    let a = reader
                        .next_line("Опубликовать первый снимок в ветку glupi-sync-v1? [y/N]: ")?;
                    a.trim().eq_ignore_ascii_case("y") || a.trim().eq_ignore_ascii_case("да")
                } else {
                    false
                }
            }
        };
        if !confirm {
            let _ = fs::remove_dir_all(&store.group_dir);
            let _ = fs::remove_file(root.join("active.json"));
            println!("Публикация отменена; настройки не сохранены, ничего не отправлено.");
            return Ok(EXIT_OWNER);
        }
        let rev = random_id("r", 10)?;
        let snapshot = Snapshot::from_parts(
            group_id.clone(),
            None,
            rev,
            device_id.clone(),
            now.clone(),
            entries,
            Vec::new(),
        )?;
        let issues = validate_snapshot_contents(&snapshot, Some(&passphrase));
        if !issues.is_empty() {
            let _ = fs::remove_dir_all(&store.group_dir);
            let _ = fs::remove_file(root.join("active.json"));
            let list: Vec<String> = issues
                .iter()
                .map(|i| format!("{} {}: {}", i.code, i.path, i.detail))
                .collect();
            return Err(AppError::data(issues[0].code, list.join("; ")));
        }
        store.save_config(&cfg)?;
        let blob = encrypt_snapshot(&snapshot, &passphrase)?;
        crate::apply::publish_initial(&store, &cfg, &snapshot, &blob, &passphrase)?;
        if store_pw {
            OsSecretStore.set(&group_id, &passphrase)?;
        }
        let st = StatusFile {
            last_network_check_at_utc: Some(now.clone()),
            last_plan_id: None,
            last_status: Some("first_revision_published".into()),
            last_counts: None,
            last_reason_codes: vec![],
            last_remote_commit: store.load_base()?.map(|b| b.commit),
            last_remote_source: Some("git push первой ревизии".into()),
        };
        store.save_status(&st)?;
        println!(
            "Первая ревизия опубликована: {} ({} файлов).",
            snapshot.revision_id,
            snapshot.files.len()
        );
        println!("Локальный профиль не изменялся. Дальше: glupi-core sync status / check.");
        return Ok(EXIT_OK);
    }

    // join
    let store_probe = Git::open(root.join("tmp-git-probe-join"), remote_url.clone())?;
    let head = match store_probe.remote_head(true)? {
        Some(h) => h,
        None => {
            let _ = fs::remove_dir_all(root.join("tmp-git-probe-join"));
            return Err(AppError::data(
                "remote_branch_missing",
                "в репозитории нет ветки glupi-sync-v1; сначала создайте группу на первом ПК",
            ));
        }
    };
    let _ = fs::remove_dir_all(root.join("tmp-git-probe-join"));
    let tmp_git = Git::open(root.join("tmp-git-join"), remote_url.clone())?;
    let fetched_head = tmp_git.fetch_branch(true)?.unwrap_or(head);
    let (blob, parent) = tmp_git.read_commit_snapshot(&fetched_head)?;
    let snapshot = decrypt_snapshot(&blob, &passphrase, None)?;
    if snapshot.parent_commit != parent {
        let _ = fs::remove_dir_all(root.join("tmp-git-join"));
        return Err(AppError::data(
            "bad_parent",
            "parent_commit снимка не совпадает с родителем коммита",
        ));
    }
    let issues = validate_snapshot_contents(&snapshot, Some(&passphrase));
    if !issues.is_empty() {
        let _ = fs::remove_dir_all(root.join("tmp-git-join"));
        let list: Vec<String> = issues
            .iter()
            .map(|i| format!("{} {}: {}", i.code, i.path, i.detail))
            .collect();
        return Err(AppError::data(issues[0].code, list.join("; ")));
    }
    let _ = fs::remove_dir_all(root.join("tmp-git-join"));
    let group_id = snapshot.group_id.clone();
    let store = Store::init_group(&root, &group_id)?;
    // Копируем временный git? Нет: Git::open создастся при check заново.
    let mut cfg = Config {
        format_version: 1,
        group_id: group_id.clone(),
        device_id: device_id.clone(),
        device_name,
        profile: pi.profile.clone(),
        profile_dir: pi.profile_dir.clone(),
        skills_roots: pi.skills_roots.clone(),
        create_dir: pi.create_dir.clone(),
        external_dirs: pi.external_dirs.clone(),
        remote_url: remote_url.clone(),
        scope: scope.clone(),
        pending_detach: Vec::new(),
        keychain_consent: store_pw,
        created_at_utc: now.clone(),
        hermes_version: pi.hermes_version.clone(),
        platform: pi.platform.clone(),
    };
    cfg.scope = cfg.scope_sorted();
    cfg.validate()?;
    for sc in &cfg.scope.skills {
        let issues = validate_skill_selection(&cfg, sc, &cands);
        if !issues.is_empty() {
            let list: Vec<String> = issues
                .iter()
                .map(|i| format!("{} {}: {}", i.code, i.path, i.detail))
                .collect();
            let _ = fs::remove_dir_all(&store.group_dir);
            let _ = fs::remove_file(root.join("active.json"));
            return Err(AppError::data(issues[0].code, list.join("; ")));
        }
    }
    store.save_config(&cfg)?;
    let meta = RemoteMeta {
        commit: fetched_head.clone(),
        revision_id: snapshot.revision_id.clone(),
        fetched_at_utc: now.clone(),
        ciphertext_sha256: crate::util::sha256_hex(&blob),
        parent_commit: parent,
    };
    store.save_remote_blob(&blob)?;
    store.save_remote_meta(&meta)?;
    if store_pw {
        OsSecretStore.set(&group_id, &passphrase)?;
    }
    // Первый план без публикации и без изменений профиля.
    let local = collect_local(&cfg);
    let checked = now_utc_rfc3339();
    let plan = build_plan_with_local(
        &cfg,
        None,
        &snapshot,
        &meta,
        &checked,
        &passphrase,
        &local,
        None,
    )?;
    save_plan(&store, &plan)?;
    let st = StatusFile {
        last_network_check_at_utc: Some(checked.clone()),
        last_plan_id: Some(plan.plan_id.clone()),
        last_status: Some(
            if plan.hard_blocked() {
                "blocked"
            } else if plan.needs_owner() {
                "needs_decision"
            } else if plan.is_empty() {
                "up_to_date"
            } else {
                "changes"
            }
            .into(),
        ),
        last_counts: Some(plan.counts.clone()),
        last_reason_codes: plan.reason_codes(),
        last_remote_commit: Some(fetched_head),
        last_remote_source: Some("git ls-remote + fetch".into()),
    };
    store.save_status(&st)?;
    println!("Подключение к группе {group_id}. Профиль не изменялся.");
    print_scope(&cfg);
    print_plan_summary(&plan, &cfg);
    Ok(plan.check_exit_code())
}

pub fn validate_url_or_err(url: &str) -> Result<()> {
    validate_remote_url(url, local_remote_allowed())
}

pub fn unused_helpers() {
    let _ = run_hermes;
    let _ = prompt_secret_reader;
    let _ = secrets::SERVICE;
}
