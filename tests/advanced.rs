mod common;

use common::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

fn item_for(v: &serde_json::Value, path: &str, kind: &str) -> String {
    v["items"]
        .as_array()
        .unwrap_or(&Vec::new())
        .iter()
        .find(|i| i["path"].as_str() == Some(path) && i["kind"].as_str() == Some(kind))
        .map(|i| i["item_id"].as_str().unwrap_or("").to_string())
        .unwrap_or_default()
}

fn assert_ok(out: &std::process::Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed (code {:?})\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn synced(tmp: &Path) -> (std::path::PathBuf, TestDevice, TestDevice) {
    let bare = tmp.join("remote.git");
    init_bare(&bare);
    let a = TestDevice::new(tmp, "a", &bare);
    let b = TestDevice::new(tmp, "b", &bare);
    assert_ok(&init_create(&a), "init A");
    let join = init_join(&b);
    let out = String::from_utf8_lossy(&join.stdout).to_string();
    let pid = out
        .split("ID плана:")
        .nth(1)
        .unwrap_or("")
        .trim()
        .split(|c: char| c == '.' || c.is_whitespace())
        .next()
        .unwrap_or("")
        .to_string();
    assert_ok(&apply(&b, &pid), "apply join B");
    (bare, a, b)
}

#[test]
fn scenario_06_delete_confirm_and_delete_vs_edit_conflict() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, a, b) = synced(tmp.path());

    // Удаление всего навыка: отдельная строка и подтверждение.
    let skill_dir = a.skills_dir.join("demo");
    fs::remove_dir_all(&skill_dir).unwrap();
    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0, "план с удалением строится: {:?}", v);
    assert_eq!(v["changes"]["deletions"].as_u64().unwrap(), 3);
    let pid = plan_id_from_json(&v);
    // Без подтверждения владельца apply отклоняется.
    let no_yes = apply_plain(&a, &pid);
    assert_eq!(no_yes.status.code(), Some(2));
    let no_del = a.run(&["sync", "apply", &pid, "--yes"], &format!("{PASS}\n"));
    assert_eq!(
        no_del.status.code(),
        Some(2),
        "удаления требуют отдельного подтверждения"
    );
    assert_eq!(
        git_commit_count(&bare),
        1,
        "ветка не изменилась до подтверждения"
    );
    assert_ok(&apply(&a, &pid), "apply delete confirmed");
    assert_eq!(git_commit_count(&bare), 2);

    // Второй ПК: удаление локальных файлов тоже требует подтверждения.
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 0);
    assert_eq!(v["changes"]["deletions"].as_u64().unwrap(), 3);
    let pid_b = plan_id_from_json(&v);
    let no_del_b = b.run(&["sync", "apply", &pid_b, "--yes"], &format!("{PASS}\n"));
    assert_eq!(no_del_b.status.code(), Some(2));
    assert!(b.skill_file("SKILL.md").exists());
    assert_ok(&apply(&b, &pid_b), "apply delete on B");
    assert!(!b.skill_file("SKILL.md").exists());
    assert!(!b.skill_file("references/rules.md").exists());

    // Удаление против правки: A удалила USER.md, B её отредактировала.
    fs::remove_file(a.memory("USER.md")).unwrap();
    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0);
    let pid = plan_id_from_json(&v);
    assert_ok(&apply(&a, &pid), "apply A memory deletion");

    // B ещё не принимала удаление USER.md и редактирует файл локально.
    fs::write(
        b.memory("USER.md"),
        "пользователь: правка B после удаления A\n",
    )
    .unwrap();
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 2, "удаление против правки — конфликт");
    assert!(v["changes"]["conflicts"].as_u64().unwrap() >= 1);
    let item = item_for(&v, "memory/USER.md", "conflict");
    assert!(!item.is_empty());
    assert!(b.memory("USER.md").exists(), "локальная правка не удалена");
    let pict = plan_id_from_json(&v);
    let r = resolve(&b, &pict, &item, &["--take", "local"]);
    assert_ok(&r, "resolve delete-vs-edit local");
    let pid2 = String::from_utf8_lossy(&r.stdout)
        .split("ID плана:")
        .nth(1)
        .unwrap_or("")
        .trim()
        .split(|c: char| c == '.' || c.is_whitespace())
        .next()
        .unwrap_or("")
        .to_string();
    assert_ok(&apply(&b, &pid2), "apply keep local after delete-vs-edit");
    assert_eq!(
        fs::read_to_string(b.memory("USER.md")).unwrap(),
        "пользователь: правка B после удаления A\n"
    );
    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0);
    assert_ok(
        &apply(&a, &plan_id_from_json(&v)),
        "apply A receives kept version",
    );
    assert_eq!(
        fs::read_to_string(a.memory("USER.md")).unwrap(),
        "пользователь: правка B после удаления A\n"
    );
}

#[test]
fn scenario_06_missing_root_and_read_error_are_not_deletions() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, a, b) = synced(tmp.path());

    // Пропавший корень каталога навыков.
    let moved = b.root.join("skills-moved");
    fs::rename(&b.skills_dir, &moved).unwrap();
    let (code, v, out) = check_json(&b);
    assert_eq!(
        code,
        4,
        "пропавший корень — ошибка чтения: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        v["changes"]["deletions"].as_u64().unwrap(),
        0,
        "не считается удалением"
    );
    assert!(v["changes"]["blocked"].as_u64().unwrap() >= 1);
    assert!(moved.join("demo/SKILL.md").exists());
    // allow: apply must refuse blocked plan
    let pid = plan_id_from_json(&v);
    let ap = apply(&b, &pid);
    assert_eq!(ap.status.code(), Some(4));
    fs::rename(&moved, &b.skills_dir).unwrap();
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 0);
    assert_eq!(v["changes"]["total"].as_u64().unwrap(), 0);
    assert_eq!(git_commit_count(&bare), 1);

    // Отказ чтения файла (chmod 000) — тоже не удаление.
    #[cfg(unix)]
    {
        let f = b.skill_file("references/rules.md");
        let mut perms = fs::metadata(&f).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o000);
        fs::set_permissions(&f, perms).unwrap();
        let (code, v, _) = check_json(&b);
        assert_eq!(code, 4);
        assert_eq!(v["changes"]["deletions"].as_u64().unwrap(), 0);
        assert!(v["changes"]["blocked"].as_u64().unwrap() >= 1);
        let mut perms = fs::metadata(&f).unwrap().permissions();
        perms.set_mode(0o644);
        fs::set_permissions(&f, perms).unwrap();
        let (code, v, _) = check_json(&b);
        assert_eq!(code, 0);
        assert_eq!(v["changes"]["total"].as_u64().unwrap(), 0);
    }
    let _ = &a;
}

#[test]
fn scenario_06_scope_exclusion_keeps_local_copies_and_detaches() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, a, b) = synced(tmp.path());

    let out = b.run(&["sync", "scope", "--remove-skill", "demo"], "");
    assert_ok(&out, "scope remove on B");
    assert!(
        b.skill_file("SKILL.md").exists(),
        "локальная копия остаётся"
    );
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 0);
    let det = item_for(&v, "skills/demo/SKILL.md", "detached");
    assert!(
        !det.is_empty(),
        "снятие с обмена фиксируется как detached: {:?}",
        v
    );
    assert_eq!(v["changes"]["deletions"].as_u64().unwrap(), 0);
    let pid = plan_id_from_json(&v);
    assert_ok(&apply(&b, &pid), "apply detach B");
    assert_eq!(git_commit_count(&bare), 2);
    assert!(
        b.skill_file("SKILL.md").exists(),
        "после apply копия на месте"
    );

    // A видит detached и не удаляет файлы; нужно решение владельца (код 2).
    let (code, v, _) = check_json(&a);
    assert_eq!(
        code, 2,
        "detached при активном scope требует решения: {:?}",
        v
    );
    assert!(v["changes"]["needs_permission"].as_u64().unwrap() >= 1);
    assert!(a.skill_file("SKILL.md").exists());
    let pid_a = plan_id_from_json(&v);
    assert_eq!(apply(&a, &pid_a).status.code(), Some(2));
    assert_ok(
        &a.run(&["sync", "scope", "--remove-skill", "demo"], ""),
        "scope remove A",
    );
    assert!(a.skill_file("SKILL.md").exists());
    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0, "после исключения на A: {:?}", v);
    let pid_a2 = plan_id_from_json(&v);
    assert_ok(&apply(&a, &pid_a2), "apply detach accept A");
    assert!(a.skill_file("SKILL.md").exists());
    assert_eq!(check_json(&a).1["changes"]["total"].as_u64().unwrap(), 0);
    assert_eq!(check_json(&b).1["changes"]["total"].as_u64().unwrap(), 0);
}

#[test]
fn scenario_07_concurrent_publish_one_rejected_both_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, a, b) = synced(tmp.path());

    let mut sa = fs::read_to_string(a.skill_file("SKILL.md")).unwrap();
    sa.push_str("\nконкурентная правка A\n");
    fs::write(a.skill_file("SKILL.md"), sa).unwrap();
    fs::write(b.memory("USER.md"), "пользователь: конкурентная правка B\n").unwrap();

    let (_, va, _) = check_json(&a);
    let (_, vb, _) = check_json(&b);
    let pida = plan_id_from_json(&va);
    let pidb = plan_id_from_json(&vb);
    assert_ok(&apply(&a, &pida), "apply A first");
    let commits_after_a = git_commit_count(&bare);
    assert_eq!(commits_after_a, 2);

    // B пытается применить план от старого родителя — отклонено, файлы не тронуты.
    let out_b = apply(&b, &pidb);
    assert_eq!(
        out_b.status.code(),
        Some(5),
        "план B устарел: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    assert_eq!(git_commit_count(&bare), 2, "B не создал коммит");
    assert_eq!(
        fs::read_to_string(b.memory("USER.md")).unwrap(),
        "пользователь: конкурентная правка B\n"
    );

    // Пересчёт плана B: обе правки объединяются.
    let (code, vb2, _) = check_json(&b);
    assert_eq!(code, 0);
    assert!(vb2["changes"]["incoming"].as_u64().unwrap() >= 1);
    assert!(vb2["changes"]["outgoing"].as_u64().unwrap() >= 1);
    assert_ok(&apply(&b, &plan_id_from_json(&vb2)), "apply B recomputed");
    assert_eq!(git_commit_count(&bare), 3);
    assert!(fs::read_to_string(b.skill_file("SKILL.md"))
        .unwrap()
        .contains("конкурентная правка A"));
    assert_eq!(
        fs::read_to_string(b.memory("USER.md")).unwrap(),
        "пользователь: конкурентная правка B\n"
    );

    let (code, va2, _) = check_json(&a);
    assert_eq!(code, 0);
    assert_ok(&apply(&a, &plan_id_from_json(&va2)), "apply A receives B");
    assert_eq!(
        fs::read_to_string(a.memory("USER.md")).unwrap(),
        "пользователь: конкурентная правка B\n"
    );
    assert_eq!(
        fs::read_to_string(b.skill_file("SKILL.md")).unwrap(),
        fs::read_to_string(a.skill_file("SKILL.md")).unwrap()
    );
}

#[test]
fn scenario_08_stale_plan_on_file_or_permission_change() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, a, _b) = synced(tmp.path());

    fs::write(a.skill_file("templates/note.txt"), "версия 1\n").unwrap();
    let (_, v, _) = check_json(&a);
    let pid = plan_id_from_json(&v);
    // Файл изменён между check и apply.
    fs::write(a.skill_file("templates/note.txt"), "версия 2\n").unwrap();
    let out = apply(&a, &pid);
    assert_eq!(
        out.status.code(),
        Some(5),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(git_commit_count(&bare), 1, "коммит не создан");
    assert_eq!(
        fs::read_to_string(a.skill_file("templates/note.txt")).unwrap(),
        "версия 2\n"
    );

    // Разрешение (scope) изменено между check и apply.
    let (_, v2, _) = check_json(&a);
    let pid2 = plan_id_from_json(&v2);
    assert_ok(
        &a.run(&["sync", "scope", "--exclude", "memory/MEMORY.md"], ""),
        "scope exclude memory",
    );
    let out2 = apply(&a, &pid2);
    assert_eq!(
        out2.status.code(),
        Some(5),
        "смена разрешений делает план устаревшим: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(git_commit_count(&bare), 1);
}

#[test]
fn scenario_09_crash_after_push_recover_and_unknown_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, a, b) = synced(tmp.path());

    // 1) Обрыв после принятия коммита удалённой веткой.
    let mut sa = fs::read_to_string(a.skill_file("SKILL.md")).unwrap();
    sa.push_str("\nобрыв после push\n");
    fs::write(a.skill_file("SKILL.md"), sa).unwrap();
    let (_, v, _) = check_json(&a);
    let pid = plan_id_from_json(&v);
    let crashed = apply_env(
        &a,
        &pid,
        &[("GLUPI_CORE_FAULT_CRASH_AFTER", "after_push_before_journal")],
    );
    assert_eq!(crashed.status.code(), Some(99));
    assert!(a.state_file("journal.json").exists());
    assert_eq!(git_commit_count(&bare), 2, "коммит уже в ветке");
    // Новый check до recover требует восстановления (код 6).
    let pre = a.run(&["sync", "check", "--json"], &format!("{PASS}\n"));
    assert_eq!(pre.status.code(), Some(6));
    let rec = recover(&a);
    assert_ok(&rec, "recover after push");
    assert!(!a.state_file("journal.json").exists());
    assert_eq!(git_commit_count(&bare), 2, "повторной публикации нет");
    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0);
    assert_eq!(
        v["changes"]["total"].as_u64().unwrap(),
        0,
        "база подтверждена: {:?}",
        v
    );
    let rec2 = recover(&a);
    assert_ok(&rec2, "repeated recover");
    assert!(String::from_utf8_lossy(&rec2.stdout).contains("Незавершённых операций нет"));
    let (_, vb, _) = check_json(&b);
    assert_ok(
        &apply(&b, &plan_id_from_json(&vb)),
        "B receives published commit",
    );

    // 2) Коммит создан, но push не выполнен; сети нет → неизвестный результат.
    fs::write(a.memory("USER.md"), "пользователь: обрыв до push\n").unwrap();
    let (_, v, _) = check_json(&a);
    let pid2 = plan_id_from_json(&v);
    let crashed2 = apply_env(
        &a,
        &pid2,
        &[("GLUPI_CORE_FAULT_CRASH_AFTER", "after_commit_journal")],
    );
    assert_eq!(crashed2.status.code(), Some(99));
    assert!(a.state_file("journal.json").exists());
    let commits_before = git_commit_count(&bare);
    // Имитируем отсутствие сети: переносим bare-репозиторий.
    let bare_off = tmp.path().join("remote-offline.git");
    fs::rename(&bare, &bare_off).unwrap();
    let offline = recover(&a);
    assert_eq!(
        offline.status.code(),
        Some(3),
        "нет связи — результат отправки неизвестен: {}",
        String::from_utf8_lossy(&offline.stderr)
    );
    assert!(
        a.state_file("journal.json").exists(),
        "журнал сохраняется до следующей проверки"
    );
    // Сеть вернулась: выясняется, что коммит не попал в ветку — операция отменяется.
    fs::rename(&bare_off, &bare).unwrap();
    assert_eq!(git_commit_count(&bare), commits_before);
    let rec3 = recover(&a);
    assert_ok(&rec3, "recover confirmed not pushed");
    assert!(!a.state_file("journal.json").exists());
    assert_eq!(
        git_commit_count(&bare),
        commits_before,
        "вслепую не отправлено"
    );
    assert_eq!(
        fs::read_to_string(a.memory("USER.md")).unwrap(),
        "пользователь: обрыв до push\n"
    );
    // Новая проверка видит ту же правку и может её опубликовать.
    let (code, v3, _) = check_json(&a);
    assert_eq!(code, 0);
    assert!(v3["changes"]["outgoing"].as_u64().unwrap() >= 1);
    assert_ok(&apply(&a, &plan_id_from_json(&v3)), "apply after abort");
    assert_eq!(git_commit_count(&bare), commits_before + 1);
}

#[test]
fn scenario_10_crash_each_write_recover_and_foreign_edit_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, a, b) = synced(tmp.path());

    // A меняет два файла одного навыка и публикует.
    let mut sa = fs::read_to_string(a.skill_file("SKILL.md")).unwrap();
    sa.push_str("\nдва файла\n");
    fs::write(a.skill_file("SKILL.md"), sa).unwrap();
    fs::write(a.skill_file("references/rules.md"), "правило: два\n").unwrap();
    let (_, v, _) = check_json(&a);
    let pid = plan_id_from_json(&v);
    let crash_prepare = apply_env(
        &a,
        &pid,
        &[("GLUPI_CORE_FAULT_CRASH_AFTER", "after_prepare")],
    );
    assert_eq!(crash_prepare.status.code(), Some(99));
    assert!(a.state_file("journal.json").exists());
    assert_eq!(git_commit_count(&bare), 1, "публикации ещё не было");
    let rec_abort = recover(&a);
    assert_ok(&rec_abort, "recover abort prepared");
    assert!(!a.state_file("journal.json").exists());
    // Временные файлы очищены.
    let leftover: Vec<_> = fs::read_dir(a.skill_file("references").parent().unwrap())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".glupi-core."))
        .collect();
    assert!(leftover.is_empty(), "временные файлы очищены");
    assert_eq!(git_commit_count(&bare), 1);
    let (_, v, _) = check_json(&a);
    assert_eq!(
        plan_id_from_json(&v),
        pid,
        "план детерминирован после отмены"
    );
    assert_ok(&apply(&a, &pid), "apply after abort");
    assert_eq!(git_commit_count(&bare), 2);

    // B получает два файла; обрыв после первой записи.
    let (code, vb, _) = check_json(&b);
    assert_eq!(code, 0);
    let pid_b = plan_id_from_json(&vb);
    let crashed = apply_env(
        &b,
        &pid_b,
        &[("GLUPI_CORE_FAULT_CRASH_AFTER", "after_write_1")],
    );
    assert_eq!(crashed.status.code(), Some(99));
    assert!(b.state_file("journal.json").exists());
    assert!(fs::read_to_string(b.skill_file("SKILL.md"))
        .unwrap()
        .contains("два файла"));
    // Второй файл ещё не записан — сторонняя правка.
    fs::write(
        b.skill_file("references/rules.md"),
        "сторонняя правка после сбоя\n",
    )
    .unwrap();
    let rec = recover(&b);
    assert_ok(&rec, "recover B with foreign edit");
    assert!(!b.state_file("journal.json").exists());
    // Сторонняя правка сохранена, не перезаписана.
    assert_eq!(
        fs::read_to_string(b.skill_file("references/rules.md")).unwrap(),
        "сторонняя правка после сбоя\n"
    );
    assert!(fs::read_to_string(b.skill_file("SKILL.md"))
        .unwrap()
        .contains("два файла"));
    // Следующий план показывает свежую правку как исходящую.
    let (code, v2, _) = check_json(&b);
    assert_eq!(code, 0);
    assert!(v2["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["path"] == "skills/demo/references/rules.md"));
    assert_ok(&apply(&b, &plan_id_from_json(&v2)), "publish foreign edit");
    let (_, va, _) = check_json(&a);
    assert_ok(
        &apply(&a, &plan_id_from_json(&va)),
        "A receives foreign edit",
    );
    assert_eq!(
        fs::read_to_string(a.skill_file("references/rules.md")).unwrap(),
        "сторонняя правка после сбоя\n"
    );
}

#[test]
fn scenario_11_busy_lock_and_confirmation() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, a, _b) = synced(tmp.path());
    fs::write(a.skill_file("templates/note.txt"), "занято\n").unwrap();
    let (_, v, _) = check_json(&a);
    let pid = plan_id_from_json(&v);

    // Без --yes в неинтерактивном режиме применение не выполняется.
    let no_confirm = apply_plain(&a, &pid);
    assert_eq!(no_confirm.status.code(), Some(2));
    assert_eq!(git_commit_count(&bare), 1);

    // Вторая копия программы держит эксклюзивную блокировку.
    let group_dir = a.group_dir();
    let store = glupi_core::store::Store {
        root: a.xdg.join("glupi-core"),
        group_dir,
    };
    let guard = glupi_core::apply::acquire_lock(&store).unwrap();
    let busy = apply(&a, &pid);
    assert_eq!(
        busy.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&busy.stderr)
    );
    assert_eq!(git_commit_count(&bare), 1);
    drop(guard);
    assert_ok(&apply(&a, &pid), "apply after lock released");
    assert_eq!(git_commit_count(&bare), 2);
}

fn raw_snapshot_json(
    group: &str,
    parent: Option<&str>,
    files: Vec<serde_json::Value>,
    version: u32,
) -> Vec<u8> {
    let v = serde_json::json!({
        "format_version": version,
        "group_id": group,
        "parent_commit": parent,
        "revision_id": format!("r-raw-{}", version),
        "device_id": "d-raw",
        "created_at_utc": "2026-12-28T00:00:00Z",
        "files": files,
        "detached": [],
    });
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn scenario_12_invalid_snapshots_blocked_before_write() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, a, b) = synced(tmp.path());
    let gid = b.group_id();
    let head = git_head(&bare);
    let before = b.snapshot_tree_hashes();

    // Неверная фраза при подключении.
    let c = TestDevice::new(tmp.path(), "c", &bare);
    let bad_pass = c.run(
        &[
            "sync",
            "init",
            "--profile",
            "test",
            "--device-name",
            "C",
            "--mode",
            "join",
            "--remote-url",
            bare.to_str().unwrap(),
            "--skill",
            "demo",
            "--soul",
            "--user-memory",
            "--agent-memory",
            "--no-store-passphrase",
        ],
        "wrong-passphrase-000000000000\n",
    );
    assert_eq!(
        bad_pass.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&bad_pass.stderr)
    );
    assert!(!c.xdg.join("glupi-core/active.json").exists());

    // Чужая группа.
    let foreign = raw_snapshot_json("g-foreign-group", Some(&head), vec![], 1);
    let bytes = glupi_core::snapshot::encrypt_bytes(&foreign, PASS).unwrap();
    push_raw_snapshot(&bare, &bytes, Some(&head));
    let (code, _, out) = check_json(&b);
    assert_eq!(code, 4);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("другой группе")
            || String::from_utf8_lossy(&out.stderr).contains("foreign")
    );
    set_branch(&bare, &head);

    // Повреждение.
    push_raw_snapshot(&bare, b"not-an-age-object", Some(&head));
    let (code, _, out) = check_json(&b);
    assert_eq!(code, 4);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("расшифровать")
            || String::from_utf8_lossy(&out.stderr).contains("поврежд")
    );
    set_branch(&bare, &head);

    // Неизвестная версия формата.
    let unknown = raw_snapshot_json(&gid, Some(&head), vec![], 99);
    let enc = glupi_core::snapshot::encrypt_bytes(&unknown, PASS).unwrap();
    push_raw_snapshot(&bare, &enc, Some(&head));
    let (code, _, out) = check_json(&b);
    assert_eq!(code, 4);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("версия формата")
            || String::from_utf8_lossy(&out.stderr).contains("unsupported")
    );
    set_branch(&bare, &head);

    // Превышение лимита файла (1 МиБ + 1 байт).
    let big = vec![b'a'; 1024 * 1024 + 1];
    let b64 = glupi_core::util::b64_encode(&big);
    let sha = glupi_core::util::sha256_hex(&big);
    let files = vec![serde_json::json!({
        "path": "skills/demo/SKILL.md", "size": big.len(), "sha256": sha, "content": b64
    })];
    let over = raw_snapshot_json(&gid, Some(&head), files, 1);
    let enc = glupi_core::snapshot::encrypt_bytes(&over, PASS).unwrap();
    push_raw_snapshot(&bare, &enc, Some(&head));
    let (code, _, out) = check_json(&b);
    assert_eq!(code, 4);
    assert!(String::from_utf8_lossy(&out.stderr).contains("лимит"));
    set_branch(&bare, &head);

    // Обход корня / зарезервированное имя / абсолютный путь.
    for bad_path in [
        "skills/demo/../evil.txt",
        "skills/demo/CON",
        "/etc/passwd",
        "C:/Windows/evil",
        "skills/demo/a:b",
        "skills/syncbrain/SKILL.md",
    ] {
        let files = vec![serde_json::json!({
            "path": bad_path, "size": 1, "sha256": glupi_core::util::sha256_hex(b"x"), "content": glupi_core::util::b64_encode(b"x")
        })];
        let raw = raw_snapshot_json(&gid, Some(&head), files, 1);
        let enc = glupi_core::snapshot::encrypt_bytes(&raw, PASS).unwrap();
        push_raw_snapshot(&bare, &enc, Some(&head));
        let (code, _, out) = check_json(&b);
        assert_eq!(
            code,
            4,
            "путь {bad_path} должен быть отклонён: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        set_branch(&bare, &head);
    }

    // Ничего не записано и файлы B не изменены.
    assert_eq!(b.snapshot_tree_hashes(), before);
    assert_eq!(git_commit_count(&bare), 1);

    // Откат ветки обнаруживается после успешной проверки следующей ревизии.
    fs::write(a.skill_file("templates/note.txt"), "новая ревизия\n").unwrap();
    let (_, va, _) = check_json(&a);
    assert_ok(&apply(&a, &plan_id_from_json(&va)), "apply A new revision");
    let new_head = git_head(&bare);
    assert_ne!(new_head, head);
    let (code, _, _) = check_json(&b);
    assert_eq!(code, 0, "B увидел новую ревизию");
    set_branch(&bare, &head); // откат ветки на прежний коммит
    let (code, _, out) = check_json(&b);
    assert_eq!(
        code,
        4,
        "откат ветки должен блокироваться: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    set_branch(&bare, &new_head);

    // Исчезновение ветки.
    let del = std::process::Command::new("git")
        .arg("-C")
        .arg(&bare)
        .args(["update-ref", "-d", "refs/heads/glupi-sync-v1"])
        .status()
        .unwrap();
    assert!(del.success());
    let (code, _, out) = check_json(&b);
    assert_eq!(code, 4);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("отсутствует")
            || String::from_utf8_lossy(&out.stderr).contains("remote_branch_missing")
    );
    set_branch(&bare, &new_head);
    let _ = BTreeMap::<String, String>::new();
}
