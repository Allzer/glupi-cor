mod common;

use common::*;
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

fn plan_from_output(out: &str) -> String {
    out.split("ID плана:")
        .nth(1)
        .unwrap_or("")
        .trim()
        .split(|c: char| c == '.' || c.is_whitespace())
        .next()
        .unwrap_or("")
        .to_string()
}

#[test]
fn scenario_13_cyrillic_spaces_crlf_case_collisions_and_links() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.git");
    init_bare(&bare);
    let a = TestDevice::new(tmp.path(), "a", &bare);
    let b = TestDevice::new(tmp.path(), "b", &bare);
    let files =
        "SKILL.md,references/rules.md,references/Правила работы.md,templates/Файл с пробелом.txt";
    let skill_content = "---\nname: demo\ndescription: \"Тестовый навык синхронизации.\"\n---\n\nСмотри `references/rules.md`, `references/Правила работы.md` и `templates/Файл с пробелом.txt`.\n";
    fs::write(a.skill_file("SKILL.md"), skill_content).unwrap();
    fs::create_dir_all(a.skill_file("references")).unwrap();
    fs::write(
        a.skill_file("references/Правила работы.md"),
        "строка CRLF\r\nвторая\r\n",
    )
    .unwrap();
    fs::write(
        a.skill_file("templates/Файл с пробелом.txt"),
        "LF\nстрока\n",
    )
    .unwrap();
    // На B те же файлы (для локального разрешения при подключении).
    fs::write(b.skill_file("SKILL.md"), skill_content).unwrap();
    fs::write(
        b.skill_file("references/Правила работы.md"),
        "строка CRLF\r\nвторая\r\n",
    )
    .unwrap();
    fs::write(
        b.skill_file("templates/Файл с пробелом.txt"),
        "LF\nстрока\n",
    )
    .unwrap();

    let create = a.run(
        &[
            "sync",
            "init",
            "--profile",
            "test",
            "--device-name",
            "A",
            "--mode",
            "create",
            "--remote-url",
            bare.to_str().unwrap(),
            "--skill",
            "demo",
            "--skill-files",
            &format!("demo={files}"),
            "--soul",
            "--user-memory",
            "--agent-memory",
            "--no-store-passphrase",
            "--confirm-publish",
        ],
        &format!("{PASS}\n{PASS}\n"),
    );
    assert_ok(&create, "init create cyrillic");
    let join = b.run(
        &[
            "sync",
            "init",
            "--profile",
            "test",
            "--device-name",
            "B",
            "--mode",
            "join",
            "--remote-url",
            bare.to_str().unwrap(),
            "--skill",
            "demo",
            "--skill-files",
            &format!("demo={files}"),
            "--soul",
            "--user-memory",
            "--agent-memory",
            "--no-store-passphrase",
        ],
        &format!("{PASS}\n"),
    );
    assert_ok(&join, "join cyrillic");
    let pid = plan_from_output(&String::from_utf8_lossy(&join.stdout));
    assert_ok(&apply(&b, &pid), "apply join cyrillic");
    assert_eq!(
        fs::read(b.skill_file("references/Правила работы.md")).unwrap(),
        "строка CRLF\r\nвторая\r\n".as_bytes()
    );
    assert_eq!(
        fs::read(b.skill_file("templates/Файл с пробелом.txt")).unwrap(),
        "LF\nстрока\n".as_bytes()
    );
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 0);
    assert_eq!(v["changes"]["total"].as_u64().unwrap(), 0);

    // Символическая ссылка: не читается и не публикуется, внешний файл не тронут.
    let outside = tmp.path().join("outside-secret.txt");
    fs::write(&outside, "внешний файл не трогать\n").unwrap();
    let rules_b = b.skill_file("references/rules.md");
    let backup = fs::read(&rules_b).unwrap();
    fs::remove_file(&rules_b).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, &rules_b).unwrap();
        let (code, v, _) = check_json(&b);
        assert_eq!(code, 4, "символическая ссылка должна блокироваться");
        assert_eq!(v["changes"]["deletions"].as_u64().unwrap(), 0);
        assert!(v["changes"]["blocked"].as_u64().unwrap() >= 1);
        assert_eq!(
            fs::read(&outside).unwrap(),
            "внешний файл не трогать\n".as_bytes()
        );
        fs::remove_file(&rules_b).unwrap();
        fs::write(&rules_b, &backup).unwrap();

        // Жёсткая ссылка.
        let hard = tmp.path().join("hardlink-outside.txt");
        fs::write(&hard, &backup).unwrap();
        fs::remove_file(&rules_b).unwrap();
        fs::hard_link(&hard, &rules_b).unwrap();
        let (code, v, _) = check_json(&b);
        assert_eq!(code, 4, "жёсткая ссылка должна блокироваться");
        assert_eq!(v["changes"]["deletions"].as_u64().unwrap(), 0);
        fs::remove_file(&rules_b).unwrap();
        fs::write(&rules_b, &backup).unwrap();
        let _ = fs::remove_file(&hard);
    }
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 0);
    assert_eq!(v["changes"]["total"].as_u64().unwrap(), 0);

    // Коллизия регистра в удалённом снимке отклоняется до записи.
    let head = git_head(&bare);
    let gid = b.group_id();
    let files_json = vec![
        serde_json::json!({"path":"skills/demo/x.txt","size":1,"sha256":glupi_core::util::sha256_hex(b"a"),"content":glupi_core::util::b64_encode(b"a")}),
        serde_json::json!({"path":"skills/demo/X.txt","size":1,"sha256":glupi_core::util::sha256_hex(b"b"),"content":glupi_core::util::b64_encode(b"b")}),
    ];
    let raw = serde_json::json!({
        "format_version": 1, "group_id": gid, "parent_commit": head, "revision_id": "r-case",
        "device_id": "d-x", "created_at_utc": "2026-12-28T00:00:00Z", "files": files_json, "detached": []
    });
    let enc =
        glupi_core::snapshot::encrypt_bytes(&serde_json::to_vec(&raw).unwrap(), PASS).unwrap();
    push_raw_snapshot(&bare, &enc, Some(&head));
    let (code, _, out) = check_json(&b);
    assert_eq!(
        code,
        4,
        "коллизия регистра: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("коллизия")
            || String::from_utf8_lossy(&out.stderr).contains("bad_snapshot")
    );
    set_branch(&bare, &head);

    // Библиотечные проверки опасных имён.
    for bad in [
        "skills/demo/CON",
        "skills/demo/con.txt",
        "skills/demo/LPT1",
        "skills/demo/trail.",
        "skills/demo/trail ",
        "skills/demo/a:b",
        "skills/demo/a\\b",
        "skills/demo/../x",
        "skills/syncbrain/SKILL.md",
        "/abs/path",
        "C:/x",
        "//server/share",
        ".env",
        "skills/demo/.env",
    ] {
        assert!(
            glupi_core::pathsafe::validate_logical_path(bad).is_err(),
            "опасный путь принят: {bad}"
        );
    }
    assert!(glupi_core::pathsafe::validate_logical_path("skills/demo/Правила работы.md").is_ok());
    assert!(glupi_core::pathsafe::check_collisions([
        "skills/demo/Правила.md",
        "skills/demo/правила.md"
    ])
    .is_err());
    assert_eq!(
        fs::read(&outside).unwrap(),
        "внешний файл не трогать\n".as_bytes()
    );
}

#[test]
fn scenario_14_secrets_and_always_local_files() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, a, b) = synced(tmp.path());
    let secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    let original = fs::read_to_string(a.skill_file("SKILL.md")).unwrap();
    fs::write(
        a.skill_file("SKILL.md"),
        format!("{original}\ntoken = {secret}\n"),
    )
    .unwrap();
    let (code, v, out) = check_json(&a);
    assert_eq!(
        code,
        4,
        "секрет должен блокировать: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(v["changes"]["blocked"].as_u64().unwrap() >= 1);
    let blob_reason = v["reason_codes"].to_string();
    assert!(blob_reason.contains("secret_detected"));
    assert!(!String::from_utf8_lossy(&out.stdout).contains(secret));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(secret));
    let pid = plan_id_from_json(&v);
    let ap = apply(&a, &pid);
    assert_eq!(ap.status.code(), Some(4));
    assert_eq!(git_commit_count(&bare), 1, "секрет не опубликован");
    // Содержимое не попало открытым текстом в состояние, журнал и Git.
    let check_no_secret = |bytes: &[u8]| {
        assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
        assert!(!bytes.windows(PASS.len()).any(|w| w == PASS.as_bytes()));
    };
    let mut stack = vec![a.group_dir()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                check_no_secret(&fs::read(&p).unwrap());
            }
        }
    }
    check_no_secret(&fs::read(a.profile_dir.join(".env")).unwrap());
    check_no_secret(git_log(&bare).as_bytes());
    // Блоб снимка в Git не содержит секрет открытым текстом.
    let gitdir_tmp = tempfile::tempdir().unwrap();
    let clone = gitdir_tmp.path().join("service.git");
    let _ = std::process::Command::new("git")
        .args(["init", "--bare", "--quiet"])
        .arg(&clone)
        .status()
        .unwrap();
    let _ = std::process::Command::new("git")
        .arg("-C")
        .arg(&clone)
        .args([
            "fetch",
            "--quiet",
            bare.to_str().unwrap(),
            "refs/heads/glupi-sync-v1:refs/heads/glupi-sync-v1",
        ])
        .status()
        .unwrap();
    let blob = std::process::Command::new("git")
        .arg("-C")
        .arg(&clone)
        .args(["cat-file", "blob", "refs/heads/glupi-sync-v1:snapshot.age"])
        .output()
        .unwrap();
    check_no_secret(&blob.stdout);
    // Восстанавливаем файл.
    fs::write(a.skill_file("SKILL.md"), original).unwrap();
    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0);
    assert_eq!(v["changes"]["total"].as_u64().unwrap(), 0);

    // Служебные файлы не входят в снимок и локальные копии не тронуты.
    let (code, vb, _) = check_json(&b);
    assert_eq!(code, 0);
    assert_eq!(vb["changes"]["total"].as_u64().unwrap(), 0);
    let group = a.group_id();
    let cached = fs::read(a.state_file("cache/remote.snapshot.age")).unwrap();
    let snap = glupi_core::snapshot::decrypt_snapshot(&cached, PASS, Some(&group)).unwrap();
    for f in &snap.files {
        assert!(!f.path.ends_with("config.yaml"));
        assert!(!f.path.ends_with("state.db"));
        assert!(!f.path.ends_with("auth.json"));
        assert!(!f.path.contains(".env"));
        assert!(!f.path.contains("syncbrain"));
        let bytes = glupi_core::util::b64_decode(&f.content).unwrap();
        assert!(!bytes.windows(8).any(|w| w == b"sqlite-s"));
    }
    // Прямые запреты путей.
    for bad in [
        ".env",
        ".env.local",
        "auth.json",
        "config.yaml",
        "state.db",
        "skills/demo/id_rsa",
        "skills/demo/x.pem",
    ] {
        assert!(
            glupi_core::pathsafe::validate_rel_path(bad).is_err(),
            "{bad}"
        );
    }
    // Файлы профиля не изменились.
    assert_eq!(
        fs::read_to_string(a.profile_dir.join(".env")).unwrap(),
        "OPENAI_API_KEY=sk-synthetic-local-only\n"
    );
    assert_eq!(
        fs::read_to_string(a.profile_dir.join("auth.json")).unwrap(),
        "{\"token\":\"synthetic-auth\"}\n"
    );
}

#[test]
fn scenario_15_new_script_pending_and_blocked_skill() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, a, b) = synced(tmp.path());
    let marker = tmp.path().join("script-executed-marker");
    fs::create_dir_all(a.skill_file("scripts")).unwrap();
    fs::write(
        a.skill_file("scripts/new.sh"),
        format!("#!/bin/sh\necho executed > '{}'\n", marker.display()),
    )
    .unwrap();
    let scope = a.run(
        &[
            "sync",
            "scope",
            "--allow-script",
            "skills/demo/scripts/new.sh",
        ],
        "",
    );
    assert_ok(&scope, "allow script on A");
    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0);
    let pid = plan_id_from_json(&v);
    assert_ok(&apply(&a, &pid), "publish new script from A");

    // B без разрешения скрипта: требуется новое разрешение, файл не создан, не исполнен.
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 2, "новый скрипт требует разрешения: {:?}", v);
    assert!(v["changes"]["needs_permission"].as_u64().unwrap() >= 1);
    let item = item_for(&v, "skills/demo/scripts/new.sh", "scope_required");
    assert!(!item.is_empty());
    let ap = apply(&b, &plan_id_from_json(&v));
    assert_eq!(ap.status.code(), Some(2));
    assert!(!b.skill_file("scripts/new.sh").exists());
    assert!(!marker.exists());

    // Разрешаем поимённо и применяем: скрипт появляется, но не исполняется.
    assert_ok(
        &b.run(
            &[
                "sync",
                "scope",
                "--allow-script",
                "skills/demo/scripts/new.sh",
            ],
            "",
        ),
        "allow script B",
    );
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 0, "{:?}", v);
    assert_ok(&apply(&b, &plan_id_from_json(&v)), "apply script B");
    assert!(b.skill_file("scripts/new.sh").exists());
    assert!(
        !marker.exists(),
        "синхронизатор не исполняет полученные файлы"
    );
    assert_eq!(check_json(&b).1["changes"]["total"].as_u64().unwrap(), 0);

    // Ожидающее согласование Hermes блокирует правки того же навыка.
    let pending_dir = b.profile_dir.join("pending/skills");
    fs::create_dir_all(&pending_dir).unwrap();
    fs::write(
        pending_dir.join("approval-1.json"),
        "{\"skill\":\"demo\",\"path\":\"skills/demo/references/rules.md\"}",
    )
    .unwrap();
    fs::write(
        a.skill_file("references/rules.md"),
        "правило: новая версия\n",
    )
    .unwrap();
    let (_, va, _) = check_json(&a);
    assert_ok(&apply(&a, &plan_id_from_json(&va)), "publish rule edit A");
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 4, "pending approval блокирует: {:?}", v);
    assert!(v["reason_codes"]
        .to_string()
        .contains("pending_hermes_approval"));
    assert_eq!(apply(&b, &plan_id_from_json(&v)).status.code(), Some(4));
    assert_eq!(
        fs::read_to_string(b.skill_file("references/rules.md")).unwrap(),
        "правило: один\n"
    );
    fs::remove_file(pending_dir.join("approval-1.json")).unwrap();

    // Заблокированный в Hermes навык не активируется.
    let blocked_out = b.run_env(
        &["sync", "check", "--json"],
        &format!("{PASS}\n"),
        &[("FAKE_BLOCKED", "demo")],
    );
    assert_eq!(
        blocked_out.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&blocked_out.stderr)
    );
    let bv: serde_json::Value = serde_json::from_slice(&blocked_out.stdout).unwrap();
    assert!(bv["reason_codes"].to_string().contains("skill_blocked"));
    assert_eq!(
        fs::read_to_string(b.skill_file("references/rules.md")).unwrap(),
        "правило: один\n"
    );

    let (code, v, _) = check_json(&b);
    assert_eq!(code, 0);
    assert_ok(
        &apply(&b, &plan_id_from_json(&v)),
        "apply rule edit after unblock",
    );
    assert_eq!(
        fs::read_to_string(b.skill_file("references/rules.md")).unwrap(),
        "правило: новая версия\n"
    );
    assert!(!marker.exists());
    assert_eq!(git_commit_count(&bare), 3);
}

#[test]
fn scenario_16_restore_plan_cancel_and_new_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let (bare, a, b) = synced(tmp.path());
    let history: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(a.state_file("history.json")).unwrap()).unwrap();
    let first_snapshot = history["entries"][0]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    let old_skill = fs::read_to_string(a.skill_file("SKILL.md")).unwrap();
    let old_user = fs::read_to_string(a.memory("USER.md")).unwrap();

    // Новая ревизия: меняем навык и память.
    let mut new_skill = old_skill.clone();
    new_skill.push_str("\nновая версия\n");
    fs::write(a.skill_file("SKILL.md"), &new_skill).unwrap();
    fs::write(a.memory("USER.md"), "пользователь: новая версия\n").unwrap();
    let (_, va, _) = check_json(&a);
    assert_ok(
        &apply(&a, &plan_id_from_json(&va)),
        "publish new revision A",
    );
    let (_, vb, _) = check_json(&b);
    assert_ok(
        &apply(&b, &plan_id_from_json(&vb)),
        "B receives new revision",
    );
    assert_eq!(git_commit_count(&bare), 2);

    // Неизвестный ID отклоняется.
    let unknown = a.run(
        &["sync", "restore", "r-does-not-exist-123"],
        &format!("{PASS}\n"),
    );
    assert_eq!(unknown.status.code(), Some(4));

    let rest = a.run(&["sync", "restore", &first_snapshot], &format!("{PASS}\n"));
    assert_ok(&rest, "restore plan");
    let out = String::from_utf8_lossy(&rest.stdout);
    assert!(out.contains("Восстановить") || out.contains("Вернуть"));
    let pid = plan_from_output(&out);
    // Отмена до применения: ничего не изменилось.
    assert_eq!(git_commit_count(&bare), 2);
    assert_eq!(
        fs::read_to_string(a.skill_file("SKILL.md")).unwrap(),
        new_skill
    );
    let cancel = apply_plain(&a, &pid);
    assert_eq!(cancel.status.code(), Some(2));
    assert_eq!(git_commit_count(&bare), 2);
    assert_eq!(
        fs::read_to_string(a.skill_file("SKILL.md")).unwrap(),
        new_skill
    );

    // Применение: новый коммит поверх ветки, старая история сохранена.
    let old_head = git_head(&bare);
    assert_ok(&apply(&a, &pid), "apply restore A");
    assert_eq!(git_commit_count(&bare), 3, "restore создаёт новый коммит");
    let anc = std::process::Command::new("git")
        .arg("-C")
        .arg(&bare)
        .args([
            "merge-base",
            "--is-ancestor",
            &old_head,
            "refs/heads/glupi-sync-v1",
        ])
        .status()
        .unwrap();
    assert!(anc.success(), "старая история не переписана");
    assert_eq!(
        fs::read_to_string(a.skill_file("SKILL.md")).unwrap(),
        old_skill
    );
    assert_eq!(fs::read_to_string(a.memory("USER.md")).unwrap(), old_user);
    let hist2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(a.state_file("history.json")).unwrap()).unwrap();
    assert!(hist2["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["snapshot_id"] == first_snapshot));
    assert_eq!(hist2["entries"].as_array().unwrap().len(), 3);

    // B получает откат как обычные входящие изменения.
    let (code, vb2, _) = check_json(&b);
    assert_eq!(code, 0, "{:?}", vb2);
    assert_ok(&apply(&b, &plan_id_from_json(&vb2)), "B receives restore");
    assert_eq!(
        fs::read_to_string(b.skill_file("SKILL.md")).unwrap(),
        old_skill
    );
    assert_eq!(fs::read_to_string(b.memory("USER.md")).unwrap(), old_user);
    assert_eq!(check_json(&a).1["changes"]["total"].as_u64().unwrap(), 0);
}

#[test]
fn scenario_17_syncbrain_skill_and_cli_json_contract() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let skill = fs::read_to_string(Path::new(manifest).join("skills/syncbrain/SKILL.md")).unwrap();
    let (name, desc) = glupi_core::hermes::parse_frontmatter(&skill).expect("frontmatter");
    assert_eq!(name, "syncbrain");
    assert!(
        desc.chars().count() <= 60,
        "описание длиннее 60 символов: {}",
        desc
    );
    assert!(desc.ends_with('.'), "описание должно заканчиваться точкой");
    for needle in [
        "/syncbrain status",
        "/syncbrain test",
        "glupi-core sync check --json",
        "glupi-core sync status --json",
        "glupi-core sync test --json",
        "Ничего не применено",
        "apply",
        "resolve",
        "recover",
    ] {
        assert!(skill.contains(needle), "в навыке нет {needle}");
    }

    let tmp = tempfile::tempdir().unwrap();
    let (bare, a, _b) = synced(tmp.path());
    // status --json доступен без парольной фразы.
    let status = a.run(&["sync", "status", "--json"], "");
    assert_ok(&status, "status json");
    let sv: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(sv["format_version"], 1);
    assert_eq!(sv["command"], "status");
    assert!(sv["network_checked_at"].is_string());
    assert!(sv.get("plan_id").is_some());
    assert!(sv.get("changes").is_some());
    assert!(sv.get("reason_codes").is_some());

    // check --json и человеческий вывод дают один и тот же план.
    fs::write(a.skill_file("templates/note.txt"), "через skill\n").unwrap();
    let (code, j, _) = check_json(&a);
    assert_eq!(code, 0);
    assert_eq!(j["format_version"], 1);
    assert_eq!(j["command"], "check");
    assert!(j["network_checked_at"].is_string());
    let pid = plan_id_from_json(&j);
    let (code_h, human, _) = check_human(&a);
    assert_eq!(code_h, 0);
    assert_eq!(
        plan_from_output(&human),
        pid,
        "CLI и JSON показывают один план"
    );
    // Повторный check без изменений — тот же ID.
    let (_, j2, _) = check_json(&a);
    assert_eq!(plan_id_from_json(&j2), pid);
    // Статус после check обновлён.
    let status2 = a.run(&["sync", "status", "--json"], "");
    let sv2: serde_json::Value = serde_json::from_slice(&status2.stdout).unwrap();
    assert_eq!(sv2["plan_id"], pid);
    assert_eq!(sv2["details"]["remote_state_fresh"], false);
    assert_eq!(git_commit_count(&bare), 1, "check ничего не публикует");

    // doctor --json: локальная часть, дубли навыков с приоритетом.
    let doc = a.run(&["sync", "doctor", "--json"], "");
    assert_ok(&doc, "doctor json");
    let dj: serde_json::Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(dj["format_version"], 1);
    assert_eq!(dj["command"], "doctor");
    assert!(dj["checked_at"].is_string());
    assert!(dj["details"]["issues"].is_array());
    let dup_dir = a.skills_dir.join("category/demo");
    fs::create_dir_all(&dup_dir).unwrap();
    fs::write(
        dup_dir.join("SKILL.md"),
        "---\nname: demo\ndescription: \"Вторая копия.\"\n---\n",
    )
    .unwrap();
    let doc2 = a.run(&["sync", "doctor", "--json"], "");
    let dj2: serde_json::Value = serde_json::from_slice(&doc2.stdout).unwrap();
    let dups = dj2["details"]["duplicate_skills"].as_array().unwrap();
    let dup = dups
        .iter()
        .find(|d| d["name"] == "demo")
        .expect("дубль demo должен быть показан");
    let locs = dup["locations"].as_array().unwrap();
    assert_eq!(locs.len(), 2);
    assert!(locs
        .iter()
        .all(|l| l["priority"].is_number() && l["root"].is_string()));
    fs::remove_dir_all(a.skills_dir.join("category")).unwrap();
}

#[test]
fn scenario_18_background_check_no_changes_no_prompt_and_dedup() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.git");
    init_bare(&bare);
    let a = TestDevice::new(tmp.path(), "a", &bare);
    let b = TestDevice::new(tmp.path(), "b", &bare);
    let fakebin = tmp.path().join("fakebin");
    let secret_file = tmp.path().join("fake-secret-store");
    let notify_log = tmp.path().join("notify.log");
    write_exec(
        &fakebin.join("secret-tool"),
        r#"#!/bin/sh
case "$1" in
  lookup) if [ -f "$FAKE_SECRET_FILE" ]; then cat "$FAKE_SECRET_FILE"; exit 0; fi; exit 1;;
  store) cat > "$FAKE_SECRET_FILE"; exit 0;;
esac
exit 1
"#,
    );
    write_exec(
        &fakebin.join("notify-send"),
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$FAKE_NOTIFY_LOG\"\n",
    );
    let path_env = format!(
        "{}:{}",
        fakebin.to_string_lossy(),
        std::env::var("PATH").unwrap_or_default()
    );
    let secret_s = secret_file.to_string_lossy().to_string();
    let notify_s = notify_log.to_string_lossy().to_string();
    let envs = [
        ("PATH", path_env.as_str()),
        ("FAKE_SECRET_FILE", secret_s.as_str()),
        ("FAKE_NOTIFY_LOG", notify_s.as_str()),
    ];
    // A создаёт группу с согласием на системное хранилище (подменённое тестовым).
    let create = a.run_env(
        &[
            "sync",
            "init",
            "--profile",
            "test",
            "--device-name",
            "A",
            "--mode",
            "create",
            "--remote-url",
            bare.to_str().unwrap(),
            "--skill",
            "demo",
            "--soul",
            "--user-memory",
            "--agent-memory",
            "--store-passphrase",
            "--confirm-publish",
        ],
        &format!("{PASS}\n{PASS}\n"),
        &envs,
    );
    assert_ok(&create, "init create with test secret store");
    assert_eq!(fs::read_to_string(&secret_file).unwrap().trim(), PASS);
    // B подключается обычно.
    let join = init_join(&b);
    let pid = plan_from_output(&String::from_utf8_lossy(&join.stdout));
    assert_ok(&apply(&b, &pid), "apply join B");

    // A меняет файл локально (есть что показать), но фон не должен публиковать.
    fs::write(a.skill_file("templates/note.txt"), "фоновая проверка\n").unwrap();
    let tree_before = a.snapshot_tree_hashes();
    let commits_before = git_commit_count(&bare);
    let bg1 = a.run_env(&["sync", "bg-check"], "", &envs);
    assert_ok(&bg1, "bg-check 1");
    assert_eq!(git_commit_count(&bare), commits_before, "фон не публикует");
    assert_eq!(
        a.snapshot_tree_hashes(),
        tree_before,
        "фон не меняет профиль"
    );
    let log1 = fs::read_to_string(&notify_log).unwrap_or_default();
    assert_eq!(log1.lines().count(), 1, "одно уведомление: {log1}");
    assert!(log1.contains("glupi-core:"));
    assert!(log1.contains("План "));
    assert!(!log1.contains(PASS));
    assert!(!log1.contains("SKILL"));
    assert!(!log1.contains("skills/"));
    assert!(!log1.contains(a.root.to_string_lossy().as_ref()));

    // Повторная фоновая проверка без изменений: уведомление не дублируется.
    let bg2 = a.run_env(&["sync", "bg-check"], "", &envs);
    assert_ok(&bg2, "bg-check 2");
    assert!(String::from_utf8_lossy(&bg2.stdout).contains("повторное уведомление не отправлялось"));
    assert_eq!(
        fs::read_to_string(&notify_log)
            .unwrap_or_default()
            .lines()
            .count(),
        1
    );
    assert_eq!(git_commit_count(&bare), commits_before);
    assert_eq!(a.snapshot_tree_hashes(), tree_before);

    // Без фразы в системном хранилище фоновый запуск пропускается без ввода.
    fs::remove_file(&secret_file).unwrap();
    let bg3 = a.run_env(&["sync", "bg-check"], "", &envs);
    assert_eq!(bg3.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&bg3.stdout).contains("пропущен"));
    assert_eq!(
        fs::read_to_string(&notify_log)
            .unwrap_or_default()
            .lines()
            .count(),
        1
    );
    assert_eq!(git_commit_count(&bare), commits_before);
}

#[test]
fn scenario_19_git_worktree_untouched_and_local_permissions_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.git");
    init_bare(&bare);
    let a = TestDevice::new(tmp.path(), "a", &bare);
    let b = TestDevice::new(tmp.path(), "b", &bare);
    assert_ok(&init_create(&a), "init A");
    let join = init_join(&b);
    let pid = plan_from_output(&String::from_utf8_lossy(&join.stdout));
    assert_ok(&apply(&b, &pid), "apply join B");

    // Рабочая копия skills-каталога A с собственным Git-репозиторием.
    let skills = &a.skills_dir;
    let git = |args: &[&str]| -> std::process::Output {
        std::process::Command::new("git")
            .arg("-C")
            .arg(skills)
            .args(args)
            .env("GIT_AUTHOR_NAME", "owner")
            .env("GIT_AUTHOR_EMAIL", "owner@example.invalid")
            .env("GIT_COMMITTER_NAME", "owner")
            .env("GIT_COMMITTER_EMAIL", "owner@example.invalid")
            .output()
            .unwrap()
    };
    assert!(git(&["init", "--quiet"]).status.success());
    assert!(git(&["add", "."]).status.success());
    let commit = git(&["commit", "--quiet", "-m", "initial"]);
    assert!(
        commit.status.success(),
        "{}",
        String::from_utf8_lossy(&commit.stderr)
    );
    let head_before = String::from_utf8_lossy(&git(&["rev-parse", "HEAD"]).stdout)
        .trim()
        .to_string();
    let index_before = fs::read(skills.join(".git/index")).unwrap();

    // B меняет файл и публикует; A применяет входящую правку.
    fs::write(b.skill_file("references/rules.md"), "правило: из B\n").unwrap();
    let (_, vb, _) = check_json(&b);
    assert_ok(&apply(&b, &plan_id_from_json(&vb)), "B publish");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            a.skill_file("references/rules.md"),
            fs::Permissions::from_mode(0o640),
        )
        .unwrap();
    }
    let (code, va, _) = check_json(&a);
    assert_eq!(code, 0);
    assert_ok(&apply(&a, &plan_id_from_json(&va)), "A apply incoming");
    assert_eq!(
        fs::read_to_string(a.skill_file("references/rules.md")).unwrap(),
        "правило: из B\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(a.skill_file("references/rules.md"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640, "локальные права файла должны сохраняться");
    }
    // Никаких git add/commit/reset в рабочей копии skills-репозитория.
    let head_after = String::from_utf8_lossy(&git(&["rev-parse", "HEAD"]).stdout)
        .trim()
        .to_string();
    assert_eq!(head_before, head_after, "HEAD рабочей копии не изменился");
    assert_eq!(
        index_before,
        fs::read(skills.join(".git/index")).unwrap(),
        "индекс не изменился"
    );
    let status = String::from_utf8_lossy(&git(&["status", "--porcelain"]).stdout).to_string();
    assert!(
        status.contains(" M demo/references/rules.md"),
        "ожидается только изменение на диске: {status:?}"
    );
    assert!(
        !status.contains("M  "),
        "в индексе ничего не должно быть: {status:?}"
    );
}
