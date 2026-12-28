mod common;

use common::*;
use std::fs;

fn plan_id_from_human(out: &str) -> String {
    let after = out.split("ID плана:").nth(1).unwrap_or("");
    after
        .trim()
        .split(|c: char| c == '.' || c.is_whitespace())
        .next()
        .unwrap_or("")
        .to_string()
}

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

fn count_changes(v: &serde_json::Value) -> u64 {
    v["changes"]["total"].as_u64().unwrap_or(0)
}

#[test]
fn scenario_01_03_two_installs_bidirectional_repeat_and_private_files() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.git");
    init_bare(&bare);
    let a = TestDevice::new(tmp.path(), "a", &bare);
    let b = TestDevice::new(tmp.path(), "b", &bare);
    let out = init_create(&a);
    assert_ok(&out, "init create A");
    assert!(String::from_utf8_lossy(&out.stdout).contains("Первая ревизия опубликована"));
    assert_eq!(git_commit_count(&bare), 1);

    let out = init_join(&b);
    assert_ok(&out, "init join B");
    let pid = plan_id_from_human(&String::from_utf8_lossy(&out.stdout));
    assert!(!pid.is_empty(), "join must show plan id");
    assert_ok(&apply(&b, &pid), "apply first join B");
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 0);
    assert_eq!(count_changes(&v), 0);
    assert_eq!(
        fs::read_to_string(b.skill_file("SKILL.md")).unwrap(),
        fs::read_to_string(a.skill_file("SKILL.md")).unwrap()
    );

    // A меняет навык → B получает.
    let mut text = fs::read_to_string(a.skill_file("SKILL.md")).unwrap();
    text.push_str("\nизменение A\n");
    fs::write(a.skill_file("SKILL.md"), &text).unwrap();
    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0);
    assert!(v["changes"]["outgoing"].as_u64().unwrap() >= 1);
    let pid = plan_id_from_json(&v);
    assert_ok(&apply(&a, &pid), "apply A outgoing");
    assert_eq!(git_commit_count(&bare), 2);
    // B выключен/не в сети во время публикации A — теперь получает.
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 0);
    assert!(v["changes"]["incoming"].as_u64().unwrap() >= 1);
    let pid = plan_id_from_json(&v);
    assert_ok(&apply(&b, &pid), "apply B incoming");
    assert!(fs::read_to_string(b.skill_file("SKILL.md"))
        .unwrap()
        .contains("изменение A"));
    assert_eq!(count_changes(&check_json(&b).1), 0);

    // Обратное направление: B меняет память → A получает.
    let user_b = "пользователь: обновлено с B\n";
    fs::write(b.memory("USER.md"), user_b).unwrap();
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 0);
    let pid = plan_id_from_json(&v);
    assert_ok(&apply(&b, &pid), "apply B memory");
    assert_eq!(git_commit_count(&bare), 3);
    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0);
    let pid = plan_id_from_json(&v);
    assert_ok(&apply(&a, &pid), "apply A memory");
    assert_eq!(fs::read_to_string(a.memory("USER.md")).unwrap(), user_b);
    assert_eq!(count_changes(&check_json(&a).1), 0);

    // Повтор без правок: тот же ID плана, нет коммита и перезаписи файлов.
    let before_mtime = fs::metadata(a.skill_file("SKILL.md"))
        .unwrap()
        .modified()
        .unwrap();
    let (code, v1, _) = check_json(&a);
    assert_eq!(code, 0);
    assert_eq!(count_changes(&v1), 0);
    let (code, v2, _) = check_json(&a);
    assert_eq!(code, 0);
    assert_eq!(plan_id_from_json(&v1), plan_id_from_json(&v2));
    let quick = a.run(&["sync"], &format!("{PASS}\n"));
    assert_ok(&quick, "quick sync empty");
    assert_eq!(git_commit_count(&bare), 3);
    let after_mtime = fs::metadata(a.skill_file("SKILL.md"))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(
        before_mtime, after_mtime,
        "повтор не должен перезаписывать файл"
    );

    // Локальные служебные файлы не изменились и не попали в снимок.
    assert_eq!(
        fs::read_to_string(a.profile_dir.join(".env")).unwrap(),
        "OPENAI_API_KEY=sk-synthetic-local-only\n"
    );
    assert_eq!(
        fs::read_to_string(a.profile_dir.join("auth.json")).unwrap(),
        "{\"token\":\"synthetic-auth\"}\n"
    );
    assert_eq!(
        fs::read_to_string(a.profile_dir.join("config.yaml")).unwrap(),
        "skills:\n  create_dir: test\n"
    );
    let group = a.group_id();
    let blob = fs::read(a.state_file("cache/remote.snapshot.age")).unwrap();
    let snap = glupi_core::snapshot::decrypt_snapshot(&blob, PASS, Some(&group)).unwrap();
    for f in &snap.files {
        assert!(
            f.path.starts_with("skills/demo/")
                || f.path.starts_with("identity/")
                || f.path.starts_with("memory/"),
            "лишний путь в снимке: {}",
            f.path
        );
        let bytes = glupi_core::util::b64_decode(&f.content).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("synthetic-local-only"));
        assert!(!text.contains("synthetic-auth"));
    }
    // Парольная фраза и секреты не лежат открытым текстом в локальном хранилище и Git.
    let mut stack = vec![a.group_dir()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(bytes) = fs::read(&p) {
                assert!(
                    !bytes.windows(PASS.len()).any(|w| w == PASS.as_bytes()),
                    "фраза найдена в {:?}",
                    p
                );
                assert!(
                    !bytes.windows(12).any(|w| w == b"synthetic-au"),
                    "секрет найден в {:?}",
                    p
                );
            }
        }
    }
    let log = git_log(&bare);
    assert!(log.contains("glupi-sync snapshot"));
    assert!(!log.contains(PASS));
    assert!(!log.contains("dev-a"));
}

#[test]
fn scenario_02_first_join_conflicts_keep_both_versions_and_resolve() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.git");
    init_bare(&bare);
    let a = TestDevice::new(tmp.path(), "a", &bare);
    let b = TestDevice::new(tmp.path(), "b", &bare);
    assert_ok(&init_create(&a), "init A");

    // Непустая Windows-сторона с отличающимися текстами.
    let mut b_skill = fs::read_to_string(b.skill_file("SKILL.md")).unwrap();
    b_skill.push_str("\nлокальная версия B\n");
    fs::write(b.skill_file("SKILL.md"), &b_skill).unwrap();
    fs::write(b.memory("USER.md"), "пользователь: локальная версия B\n").unwrap();

    let join = init_join(&b);
    let join_code = join.status.code().unwrap();
    assert_eq!(
        join_code,
        2,
        "при конфликтах подключение сообщает код 2: {}",
        String::from_utf8_lossy(&join.stderr)
    );
    let pid = plan_id_from_human(&String::from_utf8_lossy(&join.stdout));
    assert!(!pid.is_empty());
    // Файлы B не перезаписаны во время init/join.
    assert!(fs::read_to_string(b.skill_file("SKILL.md"))
        .unwrap()
        .contains("локальная версия B"));

    let (code, v, _) = check_json(&b);
    assert_eq!(code, 2);
    assert_eq!(v["changes"]["conflicts"].as_u64().unwrap(), 2);
    let skill_item = item_for(&v, "skills/demo/SKILL.md", "conflict");
    let user_item = item_for(&v, "memory/USER.md", "conflict");
    assert!(!skill_item.is_empty() && !user_item.is_empty());

    // Зашифрованные копии обеих версий сохранены вне каталогов Hermes.
    let plan_after_check = plan_id_from_json(&v);
    let cdir = b.state_file("conflicts").join(&plan_after_check);
    let local_copy = cdir.join(format!("{skill_item}.local.age"));
    let remote_copy = cdir.join(format!("{skill_item}.remote.age"));
    assert!(local_copy.is_file() && remote_copy.is_file());
    let raw = fs::read(&local_copy).unwrap();
    assert!(
        !raw.windows(10).any(|w| w == "локальная ".as_bytes()),
        "копия конфликта должна быть зашифрована"
    );

    // Применение неразрешённого плана отклоняется.
    let apply_old = apply(&b, &plan_after_check);
    assert_eq!(apply_old.status.code(), Some(2));
    assert!(fs::read_to_string(b.skill_file("SKILL.md"))
        .unwrap()
        .contains("локальная версия B"));

    // diff показывает обе версии раздельно.
    let d = diff(&b, &plan_after_check);
    assert_ok(&d, "diff conflict");
    let dtext = String::from_utf8_lossy(&d.stdout);
    assert!(dtext.contains("локальная версия B") && dtext.contains("Тестовый навык"));

    // Разрешаем: SKILL.md — удалённая версия; USER.md — локальная версия.
    let r1 = resolve(&b, &plan_after_check, &skill_item, &["--take", "remote"]);
    assert_ok(&r1, "resolve skill remote");
    let pid1 = plan_id_from_human(&String::from_utf8_lossy(&r1.stdout));
    assert_ne!(pid1, plan_after_check);
    let r2 = resolve(&b, &pid1, &user_item, &["--take", "local"]);
    assert_ok(&r2, "resolve user local");
    let pid2 = plan_id_from_human(&String::from_utf8_lossy(&r2.stdout));
    assert_ne!(pid2, pid1);
    // Решение ничего не применило.
    assert!(fs::read_to_string(b.skill_file("SKILL.md"))
        .unwrap()
        .contains("локальная версия B"));
    assert_ok(&apply(&b, &pid2), "apply resolved B");
    assert_eq!(
        fs::read_to_string(b.skill_file("SKILL.md")).unwrap(),
        fs::read_to_string(a.skill_file("SKILL.md")).unwrap()
    );
    assert_eq!(
        fs::read_to_string(b.memory("USER.md")).unwrap(),
        "пользователь: локальная версия B\n"
    );
    assert_eq!(count_changes(&check_json(&b).1), 0);

    // Локальная версия памяти ушла в обмен; A её получает.
    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0);
    assert_ok(&apply(&a, &plan_id_from_json(&v)), "apply A merge");
    assert_eq!(
        fs::read_to_string(a.memory("USER.md")).unwrap(),
        "пользователь: локальная версия B\n"
    );
    assert_eq!(
        fs::read_to_string(a.skill_file("SKILL.md")).unwrap(),
        fs::read_to_string(b.skill_file("SKILL.md")).unwrap()
    );
}

#[test]
fn scenario_04_independent_files_merge_and_identical_change_no_conflict() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.git");
    init_bare(&bare);
    let a = TestDevice::new(tmp.path(), "a", &bare);
    let b = TestDevice::new(tmp.path(), "b", &bare);
    assert_ok(&init_create(&a), "init A");
    let join = init_join(&b);
    let pid = plan_id_from_human(&String::from_utf8_lossy(&join.stdout));
    assert_ok(&apply(&b, &pid), "apply join B");

    // Разные файлы с обеих сторон.
    let mut sa = fs::read_to_string(a.skill_file("SKILL.md")).unwrap();
    sa.push_str("\nправка A в навыке\n");
    fs::write(a.skill_file("SKILL.md"), sa).unwrap();
    fs::write(b.memory("USER.md"), "пользователь: правка B\n").unwrap();

    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0);
    assert_ok(&apply(&a, &plan_id_from_json(&v)), "apply A");

    let (code, v, _) = check_json(&b);
    assert_eq!(code, 0);
    assert_eq!(v["changes"]["conflicts"].as_u64().unwrap(), 0);
    assert!(v["changes"]["incoming"].as_u64().unwrap() >= 1);
    assert!(v["changes"]["outgoing"].as_u64().unwrap() >= 1);
    assert_ok(&apply(&b, &plan_id_from_json(&v)), "apply B merged plan");
    assert!(fs::read_to_string(b.skill_file("SKILL.md"))
        .unwrap()
        .contains("правка A в навыке"));
    assert_eq!(
        fs::read_to_string(b.memory("USER.md")).unwrap(),
        "пользователь: правка B\n"
    );

    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0);
    assert_ok(&apply(&a, &plan_id_from_json(&v)), "apply A incoming");
    assert_eq!(
        fs::read_to_string(a.memory("USER.md")).unwrap(),
        "пользователь: правка B\n"
    );
    assert_eq!(count_changes(&check_json(&a).1), 0);

    // Одинаковое изменение одного файла не конфликтует.
    fs::write(a.memory("MEMORY.md"), "памятка: одинаково\n").unwrap();
    fs::write(b.memory("MEMORY.md"), "памятка: одинаково\n").unwrap();
    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0);
    assert_ok(&apply(&a, &plan_id_from_json(&v)), "apply A identical");
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 0);
    assert_eq!(v["changes"]["conflicts"].as_u64().unwrap(), 0);
    let adopt = item_for(&v, "memory/MEMORY.md", "adopt");
    assert!(
        !adopt.is_empty(),
        "ожидается принятие совпадающей версии без перезаписи"
    );
    assert_ok(&apply(&b, &plan_id_from_json(&v)), "apply B adopt");
    assert_eq!(
        fs::read_to_string(b.memory("MEMORY.md")).unwrap(),
        "памятка: одинаково\n"
    );
    assert_eq!(count_changes(&check_json(&b).1), 0);
}

#[test]
fn scenario_05_conflict_manual_file_resolution_no_markers() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.git");
    init_bare(&bare);
    let a = TestDevice::new(tmp.path(), "a", &bare);
    let b = TestDevice::new(tmp.path(), "b", &bare);
    assert_ok(&init_create(&a), "init A");
    let join = init_join(&b);
    let pid = plan_id_from_human(&String::from_utf8_lossy(&join.stdout));
    assert_ok(&apply(&b, &pid), "apply join B");

    let mut sa = fs::read_to_string(a.skill_file("SKILL.md")).unwrap();
    sa.push_str("\nверсия A\n");
    fs::write(a.skill_file("SKILL.md"), sa).unwrap();
    let (_, v, _) = check_json(&a);
    assert_ok(&apply(&a, &plan_id_from_json(&v)), "apply A");

    let mut sb = fs::read_to_string(b.skill_file("SKILL.md")).unwrap();
    sb.push_str("\nверсия B\n");
    fs::write(b.skill_file("SKILL.md"), sb).unwrap();
    let (code, v, _) = check_json(&b);
    assert_eq!(code, 2);
    let item = item_for(&v, "skills/demo/SKILL.md", "conflict");
    assert!(!item.is_empty());
    // Рабочий файл не содержит маркеров конфликта.
    let work = fs::read_to_string(b.skill_file("SKILL.md")).unwrap();
    assert!(!work.contains("<<<<<<<") && !work.contains("======="));

    let manual_path = tmp.path().join("manual-skill.md");
    let manual =
        "---\nname: demo\ndescription: \"Тестовый навык синхронизации.\"\n---\n\nручная версия\n";
    fs::write(&manual_path, manual).unwrap();
    let r = resolve(
        &b,
        &plan_id_from_json(&v),
        &item,
        &["--file", manual_path.to_str().unwrap()],
    );
    assert_ok(&r, "resolve manual");
    let pid2 = plan_id_from_human(&String::from_utf8_lossy(&r.stdout));
    // До apply файл не изменён.
    assert!(fs::read_to_string(b.skill_file("SKILL.md"))
        .unwrap()
        .contains("версия B"));
    assert_ok(&apply(&b, &pid2), "apply manual");
    assert_eq!(
        fs::read_to_string(b.skill_file("SKILL.md")).unwrap(),
        manual
    );
    assert!(!fs::read_to_string(b.skill_file("SKILL.md"))
        .unwrap()
        .contains("<<<<<<<"));
    assert_eq!(count_changes(&check_json(&b).1), 0);

    let (code, v, _) = check_json(&a);
    assert_eq!(code, 0);
    assert_ok(&apply(&a, &plan_id_from_json(&v)), "apply A manual");
    assert_eq!(
        fs::read_to_string(a.skill_file("SKILL.md")).unwrap(),
        manual
    );
}
