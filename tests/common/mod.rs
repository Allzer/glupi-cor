#![allow(dead_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

pub const PASS: &str = "test-passphrase-0123456789-abcdef";
pub const BIN: &str = env!("CARGO_BIN_EXE_glupi-core");

pub fn write_exec(path: &Path, content: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

pub struct TestDevice {
    pub root: PathBuf,
    pub xdg: PathBuf,
    pub profile_dir: PathBuf,
    pub skills_dir: PathBuf,
    pub hermes_bin: PathBuf,
    pub bare: PathBuf,
}

impl TestDevice {
    pub fn new(base: &Path, name: &str, bare: &Path) -> Self {
        let root = base.join(format!("dev-{name}"));
        let xdg = root.join("xdg");
        let profile_dir = root.join("profile");
        let skills_dir = root.join("skills");
        fs::create_dir_all(profile_dir.join("memories")).unwrap();
        fs::create_dir_all(skills_dir.join("demo/references")).unwrap();
        fs::create_dir_all(skills_dir.join("demo/templates")).unwrap();
        fs::create_dir_all(&xdg).unwrap();
        fs::write(
            skills_dir.join("demo/SKILL.md"),
            "---\nname: demo\ndescription: \"Тестовый навык синхронизации.\"\n---\n\nСмотри references/rules.md и templates/note.txt.\n",
        )
        .unwrap();
        fs::write(
            skills_dir.join("demo/references/rules.md"),
            "правило: один\n",
        )
        .unwrap();
        fs::write(skills_dir.join("demo/templates/note.txt"), "шаблон\n").unwrap();
        fs::write(profile_dir.join("SOUL.md"), "личность: тест\n").unwrap();
        fs::write(profile_dir.join("memories/USER.md"), "пользователь: тест\n").unwrap();
        fs::write(profile_dir.join("memories/MEMORY.md"), "памятка: тест\n").unwrap();
        // Файлы, которые всегда остаются локальными.
        fs::write(
            profile_dir.join(".env"),
            "OPENAI_API_KEY=sk-synthetic-local-only\n",
        )
        .unwrap();
        fs::write(
            profile_dir.join("auth.json"),
            "{\"token\":\"synthetic-auth\"}\n",
        )
        .unwrap();
        fs::write(
            profile_dir.join("config.yaml"),
            "skills:\n  create_dir: test\n",
        )
        .unwrap();
        fs::write(profile_dir.join("state.db"), "sqlite-synthetic").unwrap();
        let hermes_bin = root.join("fake-hermes");
        let script = r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "Hermes Agent v0.0.0-test · stable · local test"
  exit 0
fi
if [ "$1" = "-p" ]; then
  prof="$2"
  shift 2
  if [ "$1" = "profile" ]; then
    printf '\nActive profile: %s\nPath:           %s\nModel:          test\n' "$prof" "$FAKE_PROFILE_DIR"
    exit 0
  fi
  if [ "$1" = "config" ] && [ "$2" = "get" ]; then
    key="$3"
    case "$key" in
      skills)
        blocked=""
        if [ -n "$FAKE_BLOCKED" ]; then blocked=", \"blocked_skills\": [\"$FAKE_BLOCKED\"]"; fi
        printf '{"create_dir": "%s", "external_dirs": []%s}\n' "$FAKE_CREATE_DIR" "$blocked"
        exit 0
        ;;
      skills.create_dir)
        printf '"%s"\n' "$FAKE_CREATE_DIR"
        exit 0
        ;;
      skills.external_dirs)
        printf '[]\n'
        exit 0
        ;;
    esac
  fi
fi
echo "fake hermes: unsupported arguments: $*" >&2
exit 1
"#;
        write_exec(&hermes_bin, script);
        Self {
            root,
            xdg,
            profile_dir,
            skills_dir,
            hermes_bin,
            bare: bare.to_path_buf(),
        }
    }

    pub fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env("XDG_DATA_HOME", &self.xdg)
            .env("GLUPI_CORE_HERMES_BIN", &self.hermes_bin)
            .env("GLUPI_CORE_ALLOW_LOCAL_REMOTE", "1")
            .env("FAKE_PROFILE_DIR", &self.profile_dir)
            .env("FAKE_CREATE_DIR", &self.skills_dir)
            .env_remove("FAKE_BLOCKED");
        c
    }

    pub fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut c = self.cmd(args);
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        if let Some(mut s) = child.stdin.take() {
            let _ = s.write_all(stdin.as_bytes());
        }
        child.wait_with_output().unwrap()
    }

    pub fn run_env(&self, args: &[&str], stdin: &str, envs: &[(&str, &str)]) -> Output {
        let mut c = self.cmd(args);
        for (k, v) in envs {
            c.env(k, v);
        }
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        if let Some(mut s) = child.stdin.take() {
            let _ = s.write_all(stdin.as_bytes());
        }
        child.wait_with_output().unwrap()
    }

    pub fn skill_file(&self, rel: &str) -> PathBuf {
        self.skills_dir.join("demo").join(rel)
    }

    pub fn memory(&self, name: &str) -> PathBuf {
        self.profile_dir.join("memories").join(name)
    }

    pub fn group_id(&self) -> String {
        let active: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(self.xdg.join("glupi-core/active.json")).unwrap(),
        )
        .unwrap();
        active["group_id"].as_str().unwrap().to_string()
    }

    pub fn group_dir(&self) -> PathBuf {
        self.xdg.join("glupi-core/groups").join(self.group_id())
    }

    pub fn state_file(&self, rel: &str) -> PathBuf {
        self.group_dir().join(rel)
    }

    pub fn snapshot_tree_hashes(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        walk_hashes(&self.skills_dir, "skills", &mut out);
        walk_hashes(&self.profile_dir, "profile", &mut out);
        out.sort();
        out
    }
}

fn walk_hashes(root: &Path, prefix: &str, out: &mut Vec<(String, String)>) {
    let Ok(rd) = fs::read_dir(root) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let md = fs::symlink_metadata(&p).unwrap();
        let rel = format!(
            "{prefix}/{}",
            p.strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        );
        if md.is_dir() {
            walk_hashes(&p, &rel, out);
        } else if md.file_type().is_file() {
            let bytes = fs::read(&p).unwrap_or_default();
            out.push((rel, glupi_core::util::sha256_hex(&bytes)));
        }
    }
}

pub fn init_bare(path: &Path) {
    let out = Command::new("git")
        .args(["init", "--bare", "--quiet"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git init bare: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

pub fn init_create(dev: &TestDevice) -> Output {
    let bare = dev.bare.to_string_lossy().to_string();
    dev.run(
        &[
            "sync",
            "init",
            "--profile",
            "test",
            "--device-name",
            &format!("device-{}", dev.root.file_name().unwrap().to_string_lossy()),
            "--mode",
            "create",
            "--remote-url",
            &bare,
            "--skill",
            "demo",
            "--soul",
            "--user-memory",
            "--agent-memory",
            "--no-store-passphrase",
            "--confirm-publish",
        ],
        &format!("{PASS}\n{PASS}\n"),
    )
}

pub fn init_join(dev: &TestDevice) -> Output {
    let bare = dev.bare.to_string_lossy().to_string();
    dev.run(
        &[
            "sync",
            "init",
            "--profile",
            "test",
            "--device-name",
            &format!("device-{}", dev.root.file_name().unwrap().to_string_lossy()),
            "--mode",
            "join",
            "--remote-url",
            &bare,
            "--skill",
            "demo",
            "--soul",
            "--user-memory",
            "--agent-memory",
            "--no-store-passphrase",
        ],
        &format!("{PASS}\n"),
    )
}

pub fn check_json(dev: &TestDevice) -> (i32, serde_json::Value, Output) {
    let out = dev.run(&["sync", "check", "--json"], &format!("{PASS}\n"));
    let code = out.status.code().unwrap_or(-1);
    let val = serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
    (code, val, out)
}

pub fn check_human(dev: &TestDevice) -> (i32, String, Output) {
    let out = dev.run(&["sync", "check"], &format!("{PASS}\n"));
    let code = out.status.code().unwrap_or(-1);
    let s = String::from_utf8_lossy(&out.stdout).to_string();
    (code, s, out)
}

pub fn plan_id_from_json(v: &serde_json::Value) -> String {
    v["plan_id"].as_str().unwrap_or("").to_string()
}

pub fn diff(dev: &TestDevice, plan_id: &str) -> Output {
    dev.run(&["sync", "diff", plan_id], &format!("{PASS}\n"))
}

pub fn resolve(dev: &TestDevice, plan_id: &str, item_id: &str, extra: &[&str]) -> Output {
    let mut args = vec!["sync", "resolve", plan_id, item_id];
    args.extend_from_slice(extra);
    dev.run(&args, &format!("{PASS}\n"))
}

pub fn apply(dev: &TestDevice, plan_id: &str) -> Output {
    dev.run(
        &["sync", "apply", plan_id, "--yes", "--confirm-deletions"],
        &format!("{PASS}\n"),
    )
}

pub fn apply_env(dev: &TestDevice, plan_id: &str, envs: &[(&str, &str)]) -> Output {
    dev.run_env(
        &["sync", "apply", plan_id, "--yes", "--confirm-deletions"],
        &format!("{PASS}\n"),
        envs,
    )
}

pub fn apply_plain(dev: &TestDevice, plan_id: &str) -> Output {
    dev.run(&["sync", "apply", plan_id], &format!("{PASS}\n"))
}

pub fn recover(dev: &TestDevice) -> Output {
    dev.run(&["sync", "recover"], &format!("{PASS}\n"))
}

pub fn git_commit_count(bare: &Path) -> usize {
    let out = Command::new("git")
        .arg("-C")
        .arg(bare)
        .args(["rev-list", "--count", "refs/heads/glupi-sync-v1"])
        .output()
        .unwrap();
    if !out.status.success() {
        return 0;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or(0)
}

pub fn git_head(bare: &Path) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(bare)
        .args(["rev-parse", "refs/heads/glupi-sync-v1"])
        .output()
        .unwrap();
    if !out.status.success() {
        return String::new();
    }
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

pub fn git_log(bare: &Path) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(bare)
        .args(["log", "--format=fuller", "refs/heads/glupi-sync-v1"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

pub fn git_parents(bare: &Path) -> Vec<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(bare)
        .args(["rev-list", "--parents", "refs/heads/glupi-sync-v1"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|s| s.to_string())
        .collect()
}

/// Публикация сырого (произвольного) содержимого snapshot.age в ветку.
pub fn push_raw_snapshot(bare: &Path, bytes: &[u8], parent: Option<&str>) -> String {
    let tmp = tempfile::tempdir().unwrap();
    let gitdir = tmp.path().join("g.git");
    let clone = Command::new("git")
        .args(["clone", "--bare", "--quiet"])
        .arg(bare)
        .arg(&gitdir)
        .output()
        .unwrap();
    assert!(
        clone.status.success(),
        "clone bare: {}",
        String::from_utf8_lossy(&clone.stderr)
    );
    let mut child = Command::new("git")
        .arg("-C")
        .arg(&gitdir)
        .args(["hash-object", "-w", "-t", "blob", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let blob = String::from_utf8_lossy(&child.wait_with_output().unwrap().stdout)
        .trim()
        .to_string();
    let tree_line = format!("100644 blob {blob}\tsnapshot.age\n");
    let mut child = Command::new("git")
        .arg("-C")
        .arg(&gitdir)
        .args(["mktree"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(tree_line.as_bytes())
        .unwrap();
    let tree = String::from_utf8_lossy(&child.wait_with_output().unwrap().stdout)
        .trim()
        .to_string();
    let mut args = vec!["commit-tree".to_string(), tree];
    if let Some(p) = parent {
        args.push("-p".into());
        args.push(p.into());
    }
    args.push("-m".into());
    args.push("glupi-sync snapshot".into());
    let commit = Command::new("git")
        .arg("-C")
        .arg(&gitdir)
        .args(&args)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@localhost")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@localhost")
        .output()
        .unwrap();
    assert!(
        commit.status.success(),
        "commit-tree failed: {}",
        String::from_utf8_lossy(&commit.stderr)
    );
    let commit_sha = String::from_utf8_lossy(&commit.stdout).trim().to_string();
    let push = Command::new("git")
        .arg("-C")
        .arg(&gitdir)
        .args([
            "push",
            "--force",
            bare.to_str().unwrap(),
            &format!("{commit_sha}:refs/heads/glupi-sync-v1"),
        ])
        .output()
        .unwrap();
    assert!(
        push.status.success(),
        "git push raw failed: {}",
        String::from_utf8_lossy(&push.stderr)
    );
    commit_sha
}

pub fn set_branch(bare: &Path, sha: &str) {
    let out = Command::new("git")
        .arg("-C")
        .arg(bare)
        .args(["update-ref", "refs/heads/glupi-sync-v1", sha])
        .output()
        .unwrap();
    assert!(out.status.success());
}
