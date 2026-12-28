//! Транспорт Git: только std::process::Command с раздельными аргументами,
//! без командной оболочки. Служебный bare-репозиторий создаётся вне профиля
//! и проектов; удалённое дерево не выписывается на диск (no checkout).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{AppError, Result};
use crate::pathsafe::LIMIT_ENCRYPTED_BYTES;
use crate::util::{secure_dir, sha256_hex};

pub const SYNC_BRANCH: &str = "refs/heads/glupi-sync-v1";
const SNAPSHOT_NAME: &str = "snapshot.age";

/// Локальный тестовый bare-репозиторий разрешён только в отладочной сборке
/// с явным тестовым флагом либо внутри встроенной самопроверки `sync test`
/// (флаг процесса, недоступный извне). Релизная сборка для реального обмена
/// принимает только HTTPS.
pub fn local_remote_allowed() -> bool {
    if SELFTEST_LOCAL.load(std::sync::atomic::Ordering::SeqCst) {
        return true;
    }
    cfg!(debug_assertions)
        && std::env::var("GLUPI_CORE_ALLOW_LOCAL_REMOTE")
            .ok()
            .as_deref()
            == Some("1")
}

static SELFTEST_LOCAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_selftest_local(v: bool) {
    SELFTEST_LOCAL.store(v, std::sync::atomic::Ordering::SeqCst);
}

pub fn validate_remote_url(url: &str, allow_local: bool) -> Result<()> {
    if url.is_empty()
        || url.trim() != url
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AppError::data(
            "bad_remote_url",
            "некорректный адрес репозитория",
        ));
    }
    if let Some(rest) = url.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(AppError::data(
                "bad_remote_url",
                "адрес HTTPS не должен содержать встроенные учётные данные",
            ));
        }
        if rest.contains('\\') {
            return Err(AppError::data("bad_remote_url", "некорректный HTTPS-адрес"));
        }
        let path_part = rest.strip_prefix(authority).unwrap_or("");
        if path_part.is_empty() || path_part == "/" {
            return Err(AppError::data("bad_remote_url", "пустой путь репозитория"));
        }
        return Ok(());
    }
    if allow_local && Path::new(url).is_absolute() && !url.contains("://") {
        // Изолированный локальный тестовый репозиторий (только debug-сборка
        // и только при явном тестовом флаге). Ошибки доступа к нему
        // классифицируются транспортом как сетевые.
        return Ok(());
    }
    Err(AppError::data(
        "bad_remote_url",
        "для реального обмена разрешён только явно настроенный HTTPS-адрес без учётных данных",
    ))
}

#[derive(Debug)]
pub struct Git {
    git_dir: PathBuf,
    remote_url: String,
}

#[derive(Debug)]
pub enum PushOutcome {
    Pushed,
    Rejected(String),
    /// Сеть/транспорт: результат отправки неизвестен.
    Unknown(String),
}

impl Git {
    pub fn open(git_dir: PathBuf, remote_url: String) -> Result<Self> {
        let g = Self {
            git_dir,
            remote_url,
        };
        if !g.git_dir.exists() {
            secure_dir(g.git_dir.parent().unwrap_or(Path::new(".")))?;
            fs::create_dir_all(&g.git_dir)?;
            crate::util::restrict_mode(&g.git_dir, 0o700)?;
            let st = g.run_raw(&["init", "--bare", "--quiet"], false)?;
            if !st.status.success() {
                return Err(AppError::data(
                    "git_error",
                    "не удалось создать служебный Git-каталог",
                ));
            }
        }
        Ok(g)
    }

    pub fn remote_url(&self) -> &str {
        &self.remote_url
    }

    pub fn set_remote_url(&mut self, url: String) {
        self.remote_url = url;
    }

    fn run_raw(&self, args: &[&str], interactive: bool) -> Result<std::process::Output> {
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(&self.git_dir)
            .args(["-c", "http.sslVerify=true"])
            .args(args)
            .stdin(Stdio::null());
        if !interactive {
            cmd.env("GIT_TERMINAL_PROMPT", "0");
        }
        // Никаких персональных данных в служебных коммитах.
        cmd.env("GIT_AUTHOR_NAME", "glupi-core")
            .env("GIT_AUTHOR_EMAIL", "glupi-core@localhost")
            .env("GIT_COMMITTER_NAME", "glupi-core")
            .env("GIT_COMMITTER_EMAIL", "glupi-core@localhost")
            .env_remove("GIT_SSL_NO_VERIFY");
        let out = cmd.output().map_err(|e| {
            AppError::data("git_not_found", format!("не удалось запустить git: {e}"))
        })?;
        Ok(out)
    }

    fn run_checked(
        &self,
        args: &[&str],
        interactive: bool,
        what: &str,
    ) -> Result<std::process::Output> {
        let out = self.run_raw(args, interactive)?;
        if !out.status.success() {
            let err = sanitize_git_error(&out.stderr, &self.remote_url);
            return Err(classify_git_error(what, &err));
        }
        Ok(out)
    }

    /// Вершина удалённой ветки или None, если ветки нет.
    pub fn remote_head(&self, interactive: bool) -> Result<Option<String>> {
        let out = self.run_checked(
            &["ls-remote", "--heads", &self.remote_url, SYNC_BRANCH],
            interactive,
            "не удалось получить вершину удалённой ветки",
        )?;
        let s = String::from_utf8_lossy(&out.stdout);
        let line = s.lines().next().unwrap_or("").trim();
        if line.is_empty() {
            return Ok(None);
        }
        let sha = line.split_whitespace().next().unwrap_or("");
        if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AppError::data("git_error", "некорректный ответ ls-remote"));
        }
        Ok(Some(sha.to_string()))
    }

    /// Получить удалённую ветку в служебный репозиторий без checkout.
    pub fn fetch_branch(&self, interactive: bool) -> Result<Option<String>> {
        let head = self.remote_head(interactive)?;
        if head.is_none() {
            return Ok(None);
        }
        let refspec = format!("{SYNC_BRANCH}:refs/glupi-sync/remote");
        self.run_checked(
            &[
                "fetch",
                "--no-tags",
                "--quiet",
                "--force",
                &self.remote_url,
                &refspec,
            ],
            interactive,
            "не удалось получить удалённую ветку",
        )?;
        let out = self.run_checked(
            &["rev-parse", "--verify", "refs/glupi-sync/remote"],
            interactive,
            "не удалось определить полученную ревизию",
        )?;
        let fetched = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if let Some(h) = &head {
            if &fetched != h {
                // Ветка успела измениться между ls-remote и fetch: повторяем один раз.
                let head2 = self.remote_head(interactive)?;
                let refspec = format!("{SYNC_BRANCH}:refs/glupi-sync/remote");
                self.run_checked(
                    &[
                        "fetch",
                        "--no-tags",
                        "--quiet",
                        "--force",
                        &self.remote_url,
                        &refspec,
                    ],
                    interactive,
                    "не удалось получить удалённую ветку",
                )?;
                let out = self.run_checked(
                    &["rev-parse", "--verify", "refs/glupi-sync/remote"],
                    interactive,
                    "не удалось определить полученную ревизию",
                )?;
                let fetched2 = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if head2.as_deref() != Some(fetched2.as_str()) {
                    return Err(AppError::stale(
                        "remote_race",
                        "удалённая ветка изменилась во время получения",
                    ));
                }
                return Ok(Some(fetched2));
            }
        }
        Ok(Some(fetched))
    }

    pub fn is_ancestor(&self, ancestor: &str, descendant: &str) -> Result<bool> {
        let out = self.run_raw(
            &["merge-base", "--is-ancestor", ancestor, descendant],
            false,
        )?;
        match out.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(AppError::data(
                "git_error",
                format!(
                    "не удалось проверить историю: {}",
                    sanitize_git_error(&out.stderr, &self.remote_url)
                ),
            )),
        }
    }

    /// Чтение одного коммита без checkout: ровно один обычный файл snapshot.age.
    /// Возвращает (байты, родитель коммита).
    pub fn read_commit_snapshot(&self, commit: &str) -> Result<(Vec<u8>, Option<String>)> {
        let t = self.run_checked(
            &["cat-file", "-t", commit],
            false,
            "не удалось прочитать тип коммита",
        )?;
        if String::from_utf8_lossy(&t.stdout).trim() != "commit" {
            return Err(AppError::data(
                "bad_snapshot",
                "объект не является коммитом",
            ));
        }
        let parents_out = self.run_checked(
            &["rev-list", "--parents", "-n", "1", commit],
            false,
            "не удалось прочитать родителя коммита",
        )?;
        let line = String::from_utf8_lossy(&parents_out.stdout);
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() || parts.len() > 2 {
            return Err(AppError::data(
                "bad_snapshot",
                "коммит должен иметь не более одного родителя",
            ));
        }
        let parent = parts.get(1).map(|s| s.to_string());
        let tree_out = self.run_checked(
            &["ls-tree", commit],
            false,
            "не удалось прочитать дерево коммита",
        )?;
        let text = String::from_utf8_lossy(&tree_out.stdout);
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        if lines.len() != 1 {
            return Err(AppError::data(
                "bad_snapshot",
                "в дереве коммита должен быть ровно один файл snapshot.age",
            ));
        }
        let line = lines[0];
        let (meta, name) = line
            .split_once('\t')
            .ok_or_else(|| AppError::data("bad_snapshot", "некорректное дерево коммита"))?;
        if name != SNAPSHOT_NAME {
            return Err(AppError::data(
                "bad_snapshot",
                "в дереве коммита найден неожиданный файл",
            ));
        }
        let meta_parts: Vec<&str> = meta.split_whitespace().collect();
        if meta_parts.len() != 3 || meta_parts[0] != "100644" || meta_parts[1] != "blob" {
            return Err(AppError::data(
                "bad_snapshot",
                "snapshot.age должен быть обычным файлом",
            ));
        }
        let blob = meta_parts[2];
        let size_out = self.run_checked(
            &["cat-file", "-s", blob],
            false,
            "не удалось определить размер объекта",
        )?;
        let size: u64 = String::from_utf8_lossy(&size_out.stdout)
            .trim()
            .parse()
            .map_err(|_| AppError::data("bad_snapshot", "некорректный размер объекта"))?;
        if size > LIMIT_ENCRYPTED_BYTES {
            return Err(AppError::data(
                "limit_exceeded",
                "зашифрованный снимок превышает допустимый размер",
            ));
        }
        let out = self.run_raw(&["cat-file", "blob", blob], false)?;
        if !out.status.success() {
            return Err(AppError::data(
                "bad_snapshot",
                "не удалось прочитать объект снимка",
            ));
        }
        if out.stdout.len() as u64 != size {
            return Err(AppError::data(
                "bad_snapshot",
                "размер прочитанного объекта не совпадает",
            ));
        }
        Ok((out.stdout, parent))
    }

    pub fn ciphertext_sha256(bytes: &[u8]) -> String {
        sha256_hex(bytes)
    }

    /// Создание коммита с единственным файлом snapshot.age (plumbing, без checkout).
    pub fn create_snapshot_commit(
        &self,
        snapshot_bytes: &[u8],
        parent: Option<&str>,
    ) -> Result<String> {
        // hash-object -w --stdin
        let mut child = Command::new("git")
            .arg("-C")
            .arg(&self.git_dir)
            .args(["hash-object", "-w", "-t", "blob", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| AppError::data("git_error", format!("git: {e}")))?;
        {
            use std::io::Write;
            let stdin = child
                .stdin
                .as_mut()
                .ok_or_else(|| AppError::data("git_error", "stdin git недоступен"))?;
            stdin.write_all(snapshot_bytes)?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(AppError::data(
                "git_error",
                format!(
                    "git hash-object: {}",
                    sanitize_git_error(&out.stderr, &self.remote_url)
                ),
            ));
        }
        let blob = String::from_utf8_lossy(&out.stdout).trim().to_string();

        let tree_line = format!("100644 blob {blob}\t{SNAPSHOT_NAME}\n");
        let mut child = Command::new("git")
            .arg("-C")
            .arg(&self.git_dir)
            .args(["mktree"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| AppError::data("git_error", format!("git: {e}")))?;
        {
            use std::io::Write;
            let stdin = child
                .stdin
                .as_mut()
                .ok_or_else(|| AppError::data("git_error", "stdin git недоступен"))?;
            stdin.write_all(tree_line.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(AppError::data(
                "git_error",
                format!(
                    "git mktree: {}",
                    sanitize_git_error(&out.stderr, &self.remote_url)
                ),
            ));
        }
        let tree = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let mut args = vec!["commit-tree", tree.as_str()];
        if let Some(p) = parent {
            args.push("-p");
            args.push(p);
        }
        args.push("-m");
        args.push("glupi-sync snapshot");
        let out = self.run_checked(&args, false, "не удалось создать коммит")?;
        let commit = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AppError::data(
                "git_error",
                "некорректный ID созданного коммита",
            ));
        }
        Ok(commit)
    }

    /// Обычный fast-forward push без force.
    pub fn push(&self, commit: &str, interactive: bool) -> Result<PushOutcome> {
        let refspec = format!("{commit}:{SYNC_BRANCH}");
        let out = self.run_raw(
            &["push", "--porcelain", &self.remote_url, &refspec],
            interactive,
        )?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = sanitize_git_error(&out.stderr, &self.remote_url);
        let combined = format!("{stdout}\n{stderr}");
        if out.status.success() {
            if stdout.lines().any(|l| l.starts_with('!')) {
                return Ok(PushOutcome::Rejected(combined));
            }
            return Ok(PushOutcome::Pushed);
        }
        let lower = combined.to_lowercase();
        if lower.contains("non-fast-forward")
            || lower.contains("fetch first")
            || lower.contains("rejected")
            || lower.contains("stale info")
            || lower.contains("[remote rejected]")
            || lower.contains("protected branch")
        {
            return Ok(PushOutcome::Rejected(combined));
        }
        Ok(PushOutcome::Unknown(combined))
    }

    /// Проверка, входит ли коммит из журнала в историю удалённой ветки.
    /// Возвращает None, если ветка отсутствует.
    pub fn commit_in_remote(&self, commit: &str, interactive: bool) -> Result<Option<bool>> {
        let Some(head) = self.fetch_branch(interactive)? else {
            return Ok(None);
        };
        if head == commit {
            return Ok(Some(true));
        }
        Ok(Some(self.is_ancestor(commit, &head)?))
    }
}

fn sanitize_git_error(stderr: &[u8], remote_url: &str) -> String {
    let s = String::from_utf8_lossy(stderr);
    let line = s
        .lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty())
        .unwrap_or("ошибка git");
    // На всякий случай убираем возможные учётные данные из URL в сообщении.
    let mut out = line.replace(remote_url, &redact_url(remote_url));
    if let Some(at) = out.find("https://") {
        if let Some(slash) = out[at + 8..].find('@') {
            let end = at + 8 + slash;
            if let Some(scheme_end) = out[at..].find("://") {
                let start_cred = at + scheme_end + 3;
                let mut cred = out[start_cred..end].to_string();
                cred.push('@');
                out = out.replace(&cred, "");
            }
        }
    }
    out
}

fn redact_url(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("https://") {
        if let Some((_, host)) = rest.split_once('@') {
            return format!("https://{host}");
        }
    }
    url.to_string()
}

fn classify_git_error(what: &str, err: &str) -> AppError {
    let lower = err.to_lowercase();
    let network = lower.contains("unable to access")
        || lower.contains("could not resolve")
        || lower.contains("failed to connect")
        || lower.contains("authentication failed")
        || lower.contains("could not read username")
        || lower.contains("terminal prompts disabled")
        || lower.contains("timed out")
        || lower.contains("connection refused")
        || lower.contains("does not appear to be a git repository")
        || lower.contains("repository not found")
        || lower.contains("permission denied")
        || lower.contains("returned error: 5")
        || lower.contains("ssl certificate");
    if network {
        AppError::network("git_network", format!("{what}: {err}"))
    } else {
        AppError::data("git_error", format!("{what}: {err}"))
    }
}

/// Проверка, что URL не содержит встроенных учётных данных (для конфига).
pub fn is_https_without_credentials(url: &str) -> bool {
    validate_remote_url(url, false).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_remote_urls() {
        assert!(validate_remote_url("https://example.com/u/r.git", false).is_ok());
        assert!(validate_remote_url("https://user:pass@example.com/u/r.git", false).is_err());
        assert!(validate_remote_url("http://example.com/u/r.git", false).is_err());
        assert!(validate_remote_url("git@github.com:u/r.git", false).is_err());
        assert!(validate_remote_url("/tmp/repo.git", false).is_err());
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("bare.git");
        fs::create_dir_all(path.join("objects")).unwrap();
        fs::write(path.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        assert!(validate_remote_url(path.to_str().unwrap(), true).is_ok());
        let _: PathBuf = path;
    }
}
