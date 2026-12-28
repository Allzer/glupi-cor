//! Чистая функция трёхстороннего сравнения B (база), L (локально), R (удалённо).
//!
//! Правила применяются по порядку:
//! - L = R: сохранить общее значение без повторной записи;
//! - L = B, R отличается: получить удалённую версию;
//! - R = B, L отличается: опубликовать локальную версию;
//! - L и R отличаются от B и друг от друга: конфликт (обе версии сохраняются).
//!
//! Отсутствие, ошибка чтения и снятие с обмена — три разных состояния.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::looks_like_script;
use crate::snapshot::SnapshotFile;
use crate::store::FileMeta;
use crate::util::sha256_hex;
use crate::validate::LocalObs;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Incoming,
    Outgoing,
    DeleteLocal,
    DeleteRemote,
    Conflict,
    Blocked,
    ScopeRequired,
    Adopt,
    Detached,
    RestoreLocal,
    RestorePublish,
    RestoreBoth,
    RestoreDeleteLocal,
    RestoreConflict,
}

impl ItemKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ItemKind::Incoming => "incoming",
            ItemKind::Outgoing => "outgoing",
            ItemKind::DeleteLocal => "delete_local",
            ItemKind::DeleteRemote => "delete_remote",
            ItemKind::Conflict => "conflict",
            ItemKind::Blocked => "blocked",
            ItemKind::ScopeRequired => "scope_required",
            ItemKind::Adopt => "adopt",
            ItemKind::Detached => "detached",
            ItemKind::RestoreLocal => "restore_local",
            ItemKind::RestorePublish => "restore_publish",
            ItemKind::RestoreBoth => "restore_both",
            ItemKind::RestoreDeleteLocal => "restore_delete_local",
            ItemKind::RestoreConflict => "restore_conflict",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanItem {
    pub item_id: String,
    pub path: String,
    pub kind: ItemKind,
    pub base: Option<FileMeta>,
    pub local: Option<FileMeta>,
    /// present | absent | error
    pub local_state: String,
    pub local_error: Option<String>,
    pub remote: Option<FileMeta>,
    pub requires_confirm: bool,
    pub blocked_code: Option<String>,
    pub blocked_detail: Option<String>,
    /// publish — снять путь с обмена в новом снимке; accept — принять снятие.
    pub detach_direction: Option<String>,
    pub is_script: bool,
}

#[derive(Debug, Clone)]
pub struct CompareInput {
    pub base_files: BTreeMap<String, FileMeta>,
    pub base_detached: BTreeSet<String>,
    pub local_scope: BTreeSet<String>,
    pub local: BTreeMap<String, LocalObs>,
    pub remote_files: BTreeMap<String, FileMeta>,
    pub remote_detached: BTreeSet<String>,
    pub pending_detach: BTreeSet<String>,
}

pub fn item_id_for(path: &str) -> String {
    sha256_hex(path.as_bytes())[..12].to_string()
}

fn present_meta(path: &str, obs: &LocalObs) -> Option<FileMeta> {
    match obs {
        LocalObs::Present { sha256, size } => Some(FileMeta {
            path: path.to_string(),
            sha256: sha256.clone(),
            size: *size,
        }),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_item(
    path: &str,
    kind: ItemKind,
    base: Option<FileMeta>,
    local: Option<FileMeta>,
    local_state: &str,
    local_error: Option<String>,
    remote: Option<FileMeta>,
    is_script: bool,
) -> PlanItem {
    PlanItem {
        item_id: item_id_for(path),
        path: path.to_string(),
        kind,
        base,
        local,
        local_state: local_state.to_string(),
        local_error,
        remote,
        requires_confirm: matches!(kind, ItemKind::DeleteLocal | ItemKind::DeleteRemote),
        blocked_code: None,
        blocked_detail: None,
        detach_direction: None,
        is_script,
    }
}

/// Основная чистая функция сравнения. Никаких обращений к диску и сети.
pub fn compare(input: &CompareInput) -> Vec<PlanItem> {
    let mut paths: BTreeSet<String> = BTreeSet::new();
    paths.extend(input.base_files.keys().cloned());
    paths.extend(input.base_detached.iter().cloned());
    paths.extend(input.local_scope.iter().cloned());
    paths.extend(input.local.keys().cloned());
    paths.extend(input.remote_files.keys().cloned());
    paths.extend(input.remote_detached.iter().cloned());
    paths.extend(input.pending_detach.iter().cloned());

    let mut out = Vec::new();
    for path in paths {
        let base = input.base_files.get(&path).cloned();
        let in_scope = input.local_scope.contains(&path);
        let remote = input.remote_files.get(&path).cloned();
        let remote_is_detached = input.remote_detached.contains(&path);
        let pending = input.pending_detach.contains(&path);
        let obs = input.local.get(&path).cloned().unwrap_or(LocalObs::Absent);
        let is_script = path
            .rsplit('/')
            .next()
            .map(looks_like_script)
            .unwrap_or(false)
            || path.contains("/scripts/");

        // 1. Путь снят с обмена удалённой стороной.
        if remote_is_detached {
            if in_scope && base.is_some() {
                let local_meta = present_meta(&path, &obs);
                let mut it = make_item(
                    &path,
                    ItemKind::ScopeRequired,
                    base.clone(),
                    local_meta,
                    &local_state_str(&obs),
                    None,
                    None,
                    is_script,
                );
                it.blocked_code = Some("remote_detached_local_scope".into());
                it.blocked_detail = Some(
                    "удалённая сторона сняла путь с обмена; локальная копия сохранена, \
                     исключите путь из scope или согласуйте повторное подключение"
                        .into(),
                );
                out.push(it);
                continue;
            }
            if in_scope && base.is_none() {
                // Повторное подключение после локального исключения: первичные правила.
                // Обрабатывается ниже как remote = None, base = None.
            } else {
                // Локально не в scope: принять снятие, файл не трогать.
                if base.is_some() || !input.base_detached.contains(&path) {
                    let local_meta = present_meta(&path, &obs);
                    let mut it = make_item(
                        &path,
                        ItemKind::Detached,
                        base.clone(),
                        local_meta,
                        &local_state_str(&obs),
                        None,
                        None,
                        is_script,
                    );
                    it.detach_direction = Some("accept".into());
                    out.push(it);
                }
                continue;
            }
        }

        // 2. Путь не входит в локальный scope.
        if !in_scope {
            if pending {
                if remote.is_some() || base.is_some() {
                    let local_meta = present_meta(&path, &obs);
                    let mut it = make_item(
                        &path,
                        ItemKind::Detached,
                        base.clone(),
                        local_meta,
                        &local_state_str(&obs),
                        None,
                        remote.clone(),
                        is_script,
                    );
                    if remote.is_some() {
                        it.detach_direction = Some("publish".into());
                    } else {
                        it.detach_direction = Some("accept".into());
                        it.blocked_detail = Some("excluded_locally_remote_absent".into());
                    }
                    out.push(it);
                }
                continue;
            }
            if remote.is_some() {
                let local_meta = present_meta(&path, &obs);
                let mut it = make_item(
                    &path,
                    ItemKind::ScopeRequired,
                    base.clone(),
                    local_meta,
                    &local_state_str(&obs),
                    None,
                    remote.clone(),
                    is_script,
                );
                let code = if is_script {
                    "new_script"
                } else if path.starts_with("skills/") {
                    "new_skill_or_scope_expansion"
                } else {
                    "new_consent_required"
                };
                it.blocked_code = Some(code.into());
                it.blocked_detail = Some(
                    "путь есть в удалённом снимке, но не разрешён локально; \
                     добавьте его в scope на этом устройстве"
                        .into(),
                );
                out.push(it);
                continue;
            }
            // Удалённо пути нет; если был в базе — зафиксировать снятие локально.
            if base.is_some() {
                let local_meta = present_meta(&path, &obs);
                let mut it = make_item(
                    &path,
                    ItemKind::Detached,
                    base.clone(),
                    local_meta,
                    &local_state_str(&obs),
                    None,
                    None,
                    is_script,
                );
                it.detach_direction = Some("accept".into());
                it.blocked_detail = Some("excluded_locally_remote_absent".into());
                out.push(it);
            }
            continue;
        }

        // 3. Локальная ошибка чтения — не удаление.
        if let LocalObs::Failed { code } = &obs {
            let mut it = make_item(
                &path,
                ItemKind::Blocked,
                base.clone(),
                None,
                "error",
                Some(code.clone()),
                remote.clone(),
                is_script,
            );
            it.blocked_code = Some(code.clone());
            it.blocked_detail =
                Some("локальный файл не прочитан; данные не считаются удалёнными".into());
            out.push(it);
            continue;
        }

        let l_meta = present_meta(&path, &obs);
        let l_state = local_state_str(&obs);
        let empty_error = None;

        // 4. Тройное сравнение.
        match (remote.clone(), base.clone()) {
            (Some(r), Some(b)) => match &l_meta {
                Some(l) => {
                    if l.sha256 == r.sha256 {
                        if b.sha256 != r.sha256 {
                            out.push(make_item(
                                &path,
                                ItemKind::Adopt,
                                Some(b),
                                Some(l.clone()),
                                &l_state,
                                empty_error,
                                Some(r),
                                is_script,
                            ));
                        }
                    } else if l.sha256 == b.sha256 && r.sha256 != b.sha256 {
                        out.push(make_item(
                            &path,
                            ItemKind::Incoming,
                            Some(b),
                            Some(l.clone()),
                            &l_state,
                            empty_error,
                            Some(r),
                            is_script,
                        ));
                    } else if r.sha256 == b.sha256 && l.sha256 != b.sha256 {
                        out.push(make_item(
                            &path,
                            ItemKind::Outgoing,
                            Some(b),
                            Some(l.clone()),
                            &l_state,
                            empty_error,
                            Some(r),
                            is_script,
                        ));
                    } else if l.sha256 != b.sha256 && r.sha256 != b.sha256 && l.sha256 != r.sha256 {
                        out.push(make_item(
                            &path,
                            ItemKind::Conflict,
                            Some(b),
                            Some(l.clone()),
                            &l_state,
                            empty_error,
                            Some(r),
                            is_script,
                        ));
                    }
                }
                None => {
                    if r.sha256 == b.sha256 {
                        // Локально удалено, удалённо без изменений.
                        out.push(make_item(
                            &path,
                            ItemKind::DeleteRemote,
                            Some(b),
                            None,
                            "absent",
                            empty_error,
                            Some(r),
                            is_script,
                        ));
                    } else {
                        // Удаление против правки.
                        out.push(make_item(
                            &path,
                            ItemKind::Conflict,
                            Some(b),
                            None,
                            "absent",
                            empty_error,
                            Some(r),
                            is_script,
                        ));
                    }
                }
            },
            (Some(r), None) => match &l_meta {
                Some(l) => {
                    if l.sha256 == r.sha256 {
                        out.push(make_item(
                            &path,
                            ItemKind::Adopt,
                            None,
                            Some(l.clone()),
                            &l_state,
                            empty_error,
                            Some(r),
                            is_script,
                        ));
                    } else {
                        // Первое подключение: разные тексты — конфликт.
                        out.push(make_item(
                            &path,
                            ItemKind::Conflict,
                            None,
                            Some(l.clone()),
                            &l_state,
                            empty_error,
                            Some(r),
                            is_script,
                        ));
                    }
                }
                None => {
                    // Файл только на удалённой стороне: добавить локально.
                    out.push(make_item(
                        &path,
                        ItemKind::Incoming,
                        None,
                        None,
                        "absent",
                        empty_error,
                        Some(r),
                        is_script,
                    ));
                }
            },
            (None, Some(b)) => {
                if let Some(l) = &l_meta {
                    if l.sha256 == b.sha256 {
                        // Удалено удалённой стороной, локально не менялось.
                        out.push(make_item(
                            &path,
                            ItemKind::DeleteLocal,
                            Some(b),
                            Some(l.clone()),
                            &l_state,
                            empty_error,
                            None,
                            is_script,
                        ));
                    } else {
                        // Удалённая сторона удалила, локально правка — конфликт.
                        out.push(make_item(
                            &path,
                            ItemKind::Conflict,
                            Some(b),
                            Some(l.clone()),
                            &l_state,
                            empty_error,
                            None,
                            is_script,
                        ));
                    }
                } else {
                    // Обе стороны уже без файла: нужно только продвинуть базу.
                    out.push(make_item(
                        &path,
                        ItemKind::Adopt,
                        Some(b),
                        None,
                        "absent",
                        empty_error,
                        None,
                        is_script,
                    ));
                }
            }
            (None, None) => {
                // Файл только на локальной стороне (или повторное подключение).
                if let Some(l) = &l_meta {
                    out.push(make_item(
                        &path,
                        ItemKind::Outgoing,
                        None,
                        Some(l.clone()),
                        &l_state,
                        empty_error,
                        None,
                        is_script,
                    ));
                }
            }
        }
    }
    out.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.kind.as_str().cmp(b.kind.as_str()))
    });
    out
}

fn local_state_str(obs: &LocalObs) -> String {
    match obs {
        LocalObs::Present { .. } => "present".into(),
        LocalObs::Absent => "absent".into(),
        LocalObs::Failed { .. } => "error".into(),
    }
}

/// Преобразование FileMeta из SnapshotFile.
pub fn meta_from_snapshot_file(f: &SnapshotFile) -> FileMeta {
    FileMeta {
        path: f.path.clone(),
        sha256: f.sha256.clone(),
        size: f.size,
    }
}
