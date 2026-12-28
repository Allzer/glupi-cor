//! Автономная самопроверка `glupi-core sync test`: временные каталоги,
//! локальный bare-репозиторий, никаких рабочих профилей, сети и хранилища ОС.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::apply::{apply_plan, publish_initial, ApplyOptions};
use crate::compare::ItemKind;
use crate::config::{Config, Scope, SkillScope};
use crate::error::Result;
use crate::pathsafe::{check_collisions, validate_logical_path};
use crate::plan::{resolve_item, ResolveDecision};
use crate::restore::run_restore;
use crate::secrets::LineReader;
use crate::secretscan::scan_file;
use crate::snapshot::{decrypt_snapshot, encrypt_snapshot, Snapshot};
use crate::store::Store;
use crate::sync::{fetch_remote, run_check};
use crate::util::{hex_encode, now_utc_rfc3339, random_bytes};
use crate::validate::collect_local;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfTestReport {
    pub format_version: u32,
    pub command: String,
    pub status: String,
    pub checked_at: String,
    pub network_checked_at: Option<String>,
    pub plan_id: Option<String>,
    pub changes: crate::plan::Counts,
    pub reason_codes: Vec<String>,
    pub details: Details,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Details {
    pub checks: Vec<CheckResult>,
}

fn make_device(base: &Path, name: &str, gid: &str, remote_url: &str) -> Result<(Store, Config)> {
    let dev = base.join(name);
    let profile = dev.join("profile");
    let skills = dev.join("skills");
    let skill = skills.join("demo");
    fs::create_dir_all(skill.join("references"))?;
    fs::create_dir_all(profile.join("memories"))?;
    fs::write(
        skill.join("SKILL.md"),
        "---\nname: demo\ndescription: \"Тестовый навык для самопроверки.\"\n---\n\nСмотри references/rules.md.\n",
    )?;
    fs::write(skill.join("references/rules.md"), "правило один\n")?;
    fs::write(profile.join("SOUL.md"), "тестовая личность\n")?;
    fs::write(profile.join("memories/USER.md"), "пользователь тест\n")?;
    fs::write(profile.join("memories/MEMORY.md"), "памятка тест\n")?;
    let state_root = dev.join("state");
    let store = Store::init_group(&state_root, gid)?;
    let cfg = Config {
        format_version: 1,
        group_id: gid.to_string(),
        device_id: format!("d-{name}"),
        device_name: name.to_string(),
        profile: "test".into(),
        profile_dir: profile.clone(),
        skills_roots: vec![skills.clone()],
        create_dir: skills.clone(),
        external_dirs: vec![],
        remote_url: remote_url.to_string(),
        scope: Scope {
            skills: vec![SkillScope {
                id: "demo".into(),
                root_index: 0,
                rel_dir: "demo".into(),
                files: vec!["SKILL.md".into(), "references/rules.md".into()],
                scripts: vec![],
            }],
            soul: true,
            user_memory: true,
            agent_memory: true,
        },
        pending_detach: vec![],
        keychain_consent: false,
        created_at_utc: now_utc_rfc3339(),
        hermes_version: "selftest".into(),
        platform: if cfg!(windows) { "windows" } else { "linux" }.into(),
    };
    store.save_config(&cfg)?;
    Ok((store, cfg))
}

pub fn run_self_test() -> SelfTestReport {
    struct Guard;
    impl Guard {
        fn new() -> Self {
            crate::git::set_selftest_local(true);
            Guard
        }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            crate::git::set_selftest_local(false);
        }
    }
    let _guard = Guard::new();
    let mut checks = Vec::new();
    let pass = hex_encode(&random_bytes(24).unwrap_or_else(|_| vec![7u8; 24]));
    let tmp = match tempfile::tempdir() {
        Ok(t) => t,
        Err(e) => {
            return finish(vec![CheckResult {
                name: "tempdir".into(),
                ok: false,
                detail: format!("не удалось создать временный каталог: {e}"),
            }])
        }
    };
    let work = tmp.path();
    let bare = work.join("remote.git");
    let git_ok = std::process::Command::new("git")
        .args(["init", "--bare", "--quiet"])
        .arg(&bare)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    checks.push(CheckResult {
        name: "git_bare".into(),
        ok: git_ok,
        detail: "локальный bare-репозиторий создан".into(),
    });
    if !git_ok {
        return finish(checks);
    }
    let remote_url = bare.to_string_lossy().to_string();

    // 1. Пути, коллизии, секреты, крипто.
    let path_ok = validate_logical_path("skills/duo/SKILL.md").is_ok()
        && validate_logical_path("skills/../evil/SKILL.md").is_err()
        && validate_logical_path("skills/a/CON").is_err()
        && validate_logical_path("skills/a/b:c").is_err()
        && check_collisions(["skills/a/x", "skills/a/X"]).is_err()
        && validate_logical_path("identity/SOUL.md").is_ok()
        && validate_logical_path("memory/USER.md").is_ok();
    let secret_ok = !scan_file(
        "memory/USER.md",
        b"token = ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        None,
    )
    .is_empty()
        && scan_file("memory/USER.md", "обычный текст".as_bytes(), None).is_empty();
    let snap = Snapshot::from_parts(
        "g-test".into(),
        None,
        "r-test".into(),
        "d-a".into(),
        now_utc_rfc3339(),
        vec![("skills/demo/SKILL.md".into(), b"hello".to_vec())],
        vec![],
    );
    let crypto_ok = match snap {
        Ok(s) => match encrypt_snapshot(&s, &pass) {
            Ok(ct) => {
                decrypt_snapshot(&ct, &pass, Some("g-test")).is_ok()
                    && decrypt_snapshot(&ct, "wrong-long-passphrase-000", Some("g-test")).is_err()
            }
            Err(_) => false,
        },
        Err(_) => false,
    };
    checks.push(CheckResult {
        name: "paths_crypto_secrets".into(),
        ok: path_ok && secret_ok && crypto_ok,
        detail: format!("пути={path_ok}, секреты={secret_ok}, шифрование={crypto_ok}"),
    });

    // 2. Две независимые установки: публикация A, подключение B, обратное изменение.
    let sync_ok = (|| -> Result<(bool, String)> {
        let gid = "g-selftest";
        let (store_a, cfg_a) = make_device(work, "a", gid, &remote_url)?;
        let (store_b, cfg_b) = make_device(work, "b", gid, &remote_url)?;
        // Первая публикация A.
        let local_a = collect_local(&cfg_a);
        let files_a: Vec<(String, Vec<u8>)> = local_a
            .contents
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let snap_a = Snapshot::from_parts(
            gid.into(),
            None,
            "r-first".into(),
            cfg_a.device_id.clone(),
            now_utc_rfc3339(),
            files_a,
            vec![],
        )?;
        let blob_a = encrypt_snapshot(&snap_a, &pass)?;
        publish_initial(&store_a, &cfg_a, &snap_a, &blob_a, &pass)?;

        // B: первичное подключение (база отсутствует).
        let _ = fetch_remote(&store_b, &cfg_b, &pass, false)?;
        let (plan_b0, _, base_b0) = run_check(&store_b, &cfg_b, &pass, false, None)?;
        if base_b0.is_some() {
            return Ok((false, "у B неожиданно появилась база до apply".into()));
        }
        if plan_b0.hard_blocked() || plan_b0.needs_owner() {
            return Ok((
                false,
                format!("план подключения B: {}", plan_b0.compact_summary()),
            ));
        }
        let mut lr = LineReader::new();
        let out_b = apply_plan(
            &store_b,
            &cfg_b,
            &plan_b0.plan_id,
            &pass,
            &ApplyOptions {
                interactive: false,
                yes: true,
                confirm_deletions: true,
            },
            &mut lr,
        )?;
        if !out_b.applied {
            return Ok((false, "apply B не применил первое подключение".into()));
        }
        let base_b = store_b.load_base()?.unwrap_or_else(|| unreachable!());
        if base_b.revision_id != snap_a.revision_id {
            return Ok((false, "база B не совпала с первой ревизией A".into()));
        }

        // A меняет навык → B получает.
        let skill_a = work.join("a/skills/demo/SKILL.md");
        let mut text = fs::read_to_string(&skill_a)?;
        text.push_str("\nизменение A\n");
        fs::write(&skill_a, text)?;
        let (plan_a, _, _) = run_check(&store_a, &cfg_a, &pass, false, None)?;
        if !plan_a.items.iter().any(|i| i.kind == ItemKind::Outgoing) {
            return Ok((false, "A не увидел исходящую правку".into()));
        }
        apply_plan(
            &store_a,
            &cfg_a,
            &plan_a.plan_id,
            &pass,
            &ApplyOptions {
                interactive: false,
                yes: true,
                confirm_deletions: true,
            },
            &mut lr,
        )?;
        let (plan_b1, _, _) = run_check(&store_b, &cfg_b, &pass, false, None)?;
        if !plan_b1.items.iter().any(|i| i.kind == ItemKind::Incoming) {
            return Ok((false, "B не увидел входящую правку".into()));
        }
        apply_plan(
            &store_b,
            &cfg_b,
            &plan_b1.plan_id,
            &pass,
            &ApplyOptions {
                interactive: false,
                yes: true,
                confirm_deletions: true,
            },
            &mut lr,
        )?;
        let b_text = fs::read_to_string(work.join("b/skills/demo/SKILL.md"))?;
        if !b_text.contains("изменение A") {
            return Ok((false, "B не получил изменение A".into()));
        }

        // Конфликт памяти USER.md: обе стороны меняют по-разному.
        fs::write(
            work.join("a/profile/memories/USER.md"),
            "пользователь: версия A\n",
        )?;
        fs::write(
            work.join("b/profile/memories/USER.md"),
            "пользователь: версия B\n",
        )?;
        let (plan_a2, _, _) = run_check(&store_a, &cfg_a, &pass, false, None)?;
        apply_plan(
            &store_a,
            &cfg_a,
            &plan_a2.plan_id,
            &pass,
            &ApplyOptions {
                interactive: false,
                yes: true,
                confirm_deletions: true,
            },
            &mut lr,
        )?;
        let (plan_b2, _, _) = run_check(&store_b, &cfg_b, &pass, false, None)?;
        let conflict_item = plan_b2
            .items
            .iter()
            .find(|i| i.path == "memory/USER.md" && i.kind == ItemKind::Conflict)
            .cloned();
        let Some(ci) = conflict_item else {
            return Ok((false, "B не увидел конфликт USER.md".into()));
        };
        if plan_b2.check_exit_code() != 2 {
            return Ok((false, "код check при конфликте не равен 2".into()));
        }
        let resolved = resolve_item(
            &store_b,
            &plan_b2.plan_id,
            &ci.item_id,
            ResolveDecision::Remote,
            &pass,
        )?;
        if resolved.plan_id == plan_b2.plan_id || resolved.counts.unresolved_conflicts != 0 {
            return Ok((
                false,
                "resolve не выдал новый план без нерешённых конфликтов".into(),
            ));
        }
        apply_plan(
            &store_b,
            &cfg_b,
            &resolved.plan_id,
            &pass,
            &ApplyOptions {
                interactive: false,
                yes: true,
                confirm_deletions: true,
            },
            &mut lr,
        )?;
        let final_user = fs::read_to_string(work.join("b/profile/memories/USER.md"))?;
        if final_user != "пользователь: версия A\n" {
            return Ok((
                false,
                "B не получил выбранную удалённую версию памяти".into(),
            ));
        }

        // Восстановление первой ревизии как новый план и новый коммит.
        let history = store_a.load_history()?;
        let first_snapshot = history
            .entries
            .iter()
            .find(|e| e.snapshot_id == "r-first")
            .map(|e| e.snapshot_id.clone());
        let Some(src) = first_snapshot else {
            return Ok((false, "первая ревизия отсутствует в истории A".into()));
        };
        let restore_plan = run_restore(&store_a, &cfg_a, &src, &pass)?;
        if restore_plan.items.is_empty() {
            return Ok((false, "restore не показал отличий".into()));
        }
        apply_plan(
            &store_a,
            &cfg_a,
            &restore_plan.plan_id,
            &pass,
            &ApplyOptions {
                interactive: false,
                yes: true,
                confirm_deletions: true,
            },
            &mut lr,
        )?;
        let head_after = store_a
            .load_base()?
            .map(|b| b.revision_id)
            .unwrap_or_default();
        if head_after != src {
            let (plan_b3, _, _) = run_check(&store_b, &cfg_b, &pass, false, None)?;
            apply_plan(
                &store_b,
                &cfg_b,
                &plan_b3.plan_id,
                &pass,
                &ApplyOptions {
                    interactive: false,
                    yes: true,
                    confirm_deletions: true,
                },
                &mut lr,
            )?;
            let restored = fs::read_to_string(work.join("b/skills/demo/SKILL.md"))?;
            if restored.contains("изменение A") {
                return Ok((false, "restore не вернул прежнее содержимое на B".into()));
            }
        }
        Ok((
            true,
            "две установки, конфликт, resolve и restore проверены на временных каталогах".into(),
        ))
    })();
    match sync_ok {
        Ok((ok, detail)) => checks.push(CheckResult {
            name: "two_devices_conflict_restore".into(),
            ok,
            detail,
        }),
        Err(e) => checks.push(CheckResult {
            name: "two_devices_conflict_restore".into(),
            ok: false,
            detail: format!("ошибка самопроверки: {}", e.message),
        }),
    }
    finish(checks)
}

fn finish(checks: Vec<CheckResult>) -> SelfTestReport {
    let ok = checks.iter().all(|c| c.ok);
    SelfTestReport {
        format_version: 1,
        command: "test".into(),
        status: if ok { "ok".into() } else { "failed".into() },
        checked_at: now_utc_rfc3339(),
        network_checked_at: None,
        plan_id: None,
        changes: crate::plan::Counts::default(),
        reason_codes: if ok {
            vec![]
        } else {
            vec!["selftest_failed".into()]
        },
        details: Details { checks },
    }
}
