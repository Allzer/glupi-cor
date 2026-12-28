//! Команда diff: локальный просмотр точных изменений плана по направлениям.

use std::collections::BTreeMap;

use crate::apply::load_journal;
use crate::compare::ItemKind;
use crate::config::Config;
use crate::diff::unified_diff;
use crate::error::{AppError, Result};
use crate::pathsafe::{read_local_file_limited, ReadOutcome, LIMIT_FILE_BYTES};
use crate::plan::{load_manual_bytes, load_plan, Plan, Resolution};
use crate::snapshot::{decrypt_snapshot, Snapshot};
use crate::store::Store;
use crate::util::sha256_hex;

struct DiffContext {
    base: BTreeMap<String, Vec<u8>>,
    remote: BTreeMap<String, Vec<u8>>,
    source: Option<BTreeMap<String, Vec<u8>>>,
}

fn load_maps(store: &Store, cfg: &Config, plan: &Plan, passphrase: &str) -> Result<DiffContext> {
    let base = match &plan.base_revision {
        Some(rev) => {
            let blob = store.load_snapshot_blob(rev)?;
            let snap = decrypt_snapshot(&blob, passphrase, Some(&cfg.group_id))?;
            snap.decoded_files()?.into_iter().collect()
        }
        None => BTreeMap::new(),
    };
    let meta = store.load_remote_meta()?;
    let remote_blob = store.load_remote_blob()?;
    let remote_ok = meta
        .as_ref()
        .map(|m| {
            m.commit == plan.remote_commit && m.ciphertext_sha256 == plan.remote_ciphertext_sha256
        })
        .unwrap_or(false);
    if !remote_ok || sha256_hex(&remote_blob) != plan.remote_ciphertext_sha256 {
        return Err(AppError::data(
            "diff_cache_stale",
            "локальный кэш удалённого снимка не соответствует плану; выполните check заново",
        ));
    }
    let remote_snap = decrypt_snapshot(&remote_blob, passphrase, Some(&cfg.group_id))?;
    let remote: BTreeMap<String, Vec<u8>> = remote_snap.decoded_files()?.into_iter().collect();
    let source = match &plan.restore {
        Some(ri) => {
            let blob = store.load_snapshot_blob(&ri.source_revision)?;
            let snap: Snapshot = decrypt_snapshot(&blob, passphrase, Some(&cfg.group_id))?;
            Some(snap.decoded_files()?.into_iter().collect())
        }
        None => None,
    };
    Ok(DiffContext {
        base,
        remote,
        source,
    })
}

fn local_bytes(cfg: &Config, logical: &str) -> Option<Vec<u8>> {
    let target = cfg.scope.target_for(cfg, logical)?;
    match read_local_file_limited(&target.root, &target.rel, LIMIT_FILE_BYTES) {
        ReadOutcome::Present { bytes, .. } => Some(bytes),
        _ => None,
    }
}

fn show_diff(old: Option<&[u8]>, new: Option<&[u8]>, old_label: &str, new_label: &str) {
    print!("{}", unified_diff(old, new, old_label, new_label));
}

pub fn print_plan_diff(store: &Store, cfg: &Config, plan_id: &str, passphrase: &str) -> Result<()> {
    let plan = load_plan(store, plan_id)?;
    if load_journal(store)?.is_some() {
        eprintln!("Внимание: есть незавершённая операция; diff показывает сохранённый план.");
    }
    let ctx = load_maps(store, cfg, &plan, passphrase)?;
    println!("План {} · {}", plan.plan_id, plan.compact_summary());
    if let Some(ri) = &plan.restore {
        println!(
            "Восстановление из снимка {}{}",
            ri.source_revision,
            ri.source_commit
                .as_ref()
                .map(|c| format!(" (коммит {c})"))
                .unwrap_or_default()
        );
    }
    for it in &plan.items {
        let p = &it.path;
        let res = plan.resolutions.get(&it.item_id);
        let base_b = ctx.base.get(p).map(|v| v.as_slice());
        let remote_b = ctx.remote.get(p).map(|v| v.as_slice());
        let source_b = ctx
            .source
            .as_ref()
            .and_then(|m| m.get(p))
            .map(|v| v.as_slice());
        let local_now = local_bytes(cfg, p);
        let local_b = local_now.as_deref();
        let local_changed = match (&it.local, &local_now) {
            (Some(l), Some(b)) => l.sha256 != sha256_hex(b),
            (None, None) => false,
            _ => true,
        };
        println!("\n=== {} [{}] item {} ===", p, it.kind.as_str(), it.item_id);
        if local_changed && it.local_state != "absent" && it.kind != ItemKind::ScopeRequired {
            println!(
                "(внимание: локальный файл изменился после check — план может быть устаревшим)"
            );
        }
        if let Some(d) = &it.detach_direction {
            println!("Направление снятия с обмена: {d}; локальная копия не удаляется.");
        }
        if let Some(c) = &it.blocked_code {
            println!("Код: {c}");
        }
        if let Some(d) = &it.blocked_detail {
            println!("Пояснение: {d}");
        }
        match it.kind {
            ItemKind::Incoming => {
                show_diff(
                    base_b,
                    remote_b,
                    &format!("{p} (база/отсутствует)"),
                    &format!("{p} (удалённо)"),
                );
            }
            ItemKind::Outgoing => {
                show_diff(
                    base_b,
                    local_b,
                    &format!("{p} (база/отсутствует)"),
                    &format!("{p} (локально)"),
                );
            }
            ItemKind::DeleteLocal => {
                show_diff(
                    base_b.or(remote_b),
                    None,
                    &format!("{p} (база)"),
                    &format!("{p} (будет удалён локально)"),
                );
            }
            ItemKind::DeleteRemote => {
                show_diff(
                    base_b.or(local_b),
                    None,
                    &format!("{p} (база)"),
                    &format!("{p} (будет удалён из обмена)"),
                );
            }
            ItemKind::Conflict => match res {
                Some(Resolution::Local) => {
                    println!("Решение владельца: local");
                    show_diff(
                        base_b,
                        local_b,
                        &format!("{p} (база)"),
                        &format!("{p} (локально — будет опубликовано)"),
                    );
                }
                Some(Resolution::Remote) => {
                    println!("Решение владельца: remote");
                    show_diff(
                        base_b,
                        remote_b,
                        &format!("{p} (база)"),
                        &format!("{p} (удалённо — будет записано)"),
                    );
                }
                Some(r @ Resolution::Manual { .. }) => {
                    println!("Решение владельца: ручная версия");
                    let manual = load_manual_bytes(store, r, passphrase)?;
                    show_diff(
                        base_b,
                        Some(&manual),
                        &format!("{p} (база)"),
                        &format!("{p} (подготовленный текст)"),
                    );
                }
                None => {
                    show_diff(
                        base_b,
                        local_b,
                        &format!("{p} (база)"),
                        &format!("{p} (локально)"),
                    );
                    show_diff(
                        base_b,
                        remote_b,
                        &format!("{p} (база)"),
                        &format!("{p} (удалённо)"),
                    );
                    println!(
                        "Разрешение: glupi-core sync resolve {} {} --take local|remote | --file <путь>",
                        plan.plan_id, it.item_id
                    );
                }
            },
            ItemKind::RestoreConflict => {
                let desired = source_b.or(remote_b);
                match res {
                    Some(Resolution::Local) => {
                        println!("Решение владельца: local (локальная версия будет опубликована)");
                        show_diff(
                            base_b,
                            local_b,
                            &format!("{p} (база)"),
                            &format!("{p} (локально)"),
                        );
                    }
                    Some(Resolution::Remote) => {
                        println!("Решение владельца: remote (версия снимка будет записана)");
                        show_diff(
                            base_b,
                            desired,
                            &format!("{p} (база)"),
                            &format!("{p} (снимок)"),
                        );
                    }
                    Some(r @ Resolution::Manual { .. }) => {
                        println!("Решение владельца: ручная версия");
                        let manual = load_manual_bytes(store, r, passphrase)?;
                        show_diff(
                            base_b,
                            Some(&manual),
                            &format!("{p} (база)"),
                            &format!("{p} (подготовленный текст)"),
                        );
                    }
                    None => {
                        show_diff(
                            base_b,
                            local_b,
                            &format!("{p} (база)"),
                            &format!("{p} (локально)"),
                        );
                        show_diff(
                            base_b,
                            desired,
                            &format!("{p} (база)"),
                            &format!("{p} (снимок)"),
                        );
                        println!(
                            "Разрешение: glupi-core sync resolve {} {} --take local|remote | --file <путь>",
                            plan.plan_id, it.item_id
                        );
                    }
                }
            }
            ItemKind::Adopt => {
                println!("Содержимое совпадает; перезаписи не будет.");
            }
            ItemKind::Detached => {
                println!("Путь снимается с обмена или уже снят; локальная копия остаётся.");
            }
            ItemKind::ScopeRequired => {
                println!("Содержимое не показывается до локального разрешения.");
                println!(
                    "Удалённый файл: {} байт, sha256 {}",
                    it.remote.as_ref().map(|m| m.size).unwrap_or(0),
                    it.remote.as_ref().map(|m| m.sha256.as_str()).unwrap_or("-")
                );
            }
            ItemKind::Blocked => {
                println!("Изменение заблокировано; содержимое не выводится.");
            }
            ItemKind::RestoreLocal => {
                show_diff(
                    local_b,
                    source_b.or(remote_b),
                    &format!("{p} (локально)"),
                    &format!("{p} (снимок)"),
                );
            }
            ItemKind::RestorePublish => {
                let desired = source_b.or(remote_b);
                show_diff(
                    remote_b,
                    desired,
                    &format!("{p} (текущий обмен)"),
                    &format!("{p} (снимок)"),
                );
            }
            ItemKind::RestoreBoth => {
                let desired = source_b.or(remote_b);
                show_diff(
                    local_b,
                    desired,
                    &format!("{p} (локально)"),
                    &format!("{p} (снимок)"),
                );
                show_diff(
                    remote_b,
                    desired,
                    &format!("{p} (текущий обмен)"),
                    &format!("{p} (снимок)"),
                );
            }
            ItemKind::RestoreDeleteLocal => {
                show_diff(
                    local_b,
                    None,
                    &format!("{p} (локально)"),
                    &format!("{p} (будет удалён)"),
                );
            }
        }
    }
    Ok(())
}
