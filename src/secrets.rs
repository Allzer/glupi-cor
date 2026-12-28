//! Хранилище секретов: интерфейс, системное хранилище ОС и скрытый ввод.
//!
//! Парольная фраза снимка никогда не передаётся через аргументы командной
//! строки, TOML/JSON, переменные процесса, чат или журналы.

use std::io::{IsTerminal, Read};
use std::process::{Command, Stdio};

use crate::error::{AppError, Result};

pub const SERVICE: &str = "glupi-core";

pub trait SecretStore {
    fn available(&self) -> bool;
    fn get(&self, group_id: &str) -> Result<Option<String>>;
    fn set(&self, group_id: &str, secret: &str) -> Result<()>;
}

/// Системное хранилище: в Linux используется libsecret (`secret-tool`),
/// если утилита установлена. На Windows без проверенной реализации интерфейса
/// хранилище считается недоступным — тогда применяется интерактивный ввод,
/// а фоновый запуск пропускается.
pub struct OsSecretStore;

impl SecretStore for OsSecretStore {
    fn available(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            which("secret-tool").is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn get(&self, group_id: &str) -> Result<Option<String>> {
        if !self.available() {
            return Ok(None);
        }
        #[cfg(target_os = "linux")]
        {
            let out = Command::new("secret-tool")
                .args(["lookup", "service", SERVICE, "group", group_id])
                .output()
                .map_err(|e| AppError::data("secret_store", format!("secret-tool: {e}")))?;
            if !out.status.success() {
                return Ok(None);
            }
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if s.is_empty() {
                Ok(None)
            } else {
                Ok(Some(s))
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = group_id;
            Ok(None)
        }
    }

    fn set(&self, group_id: &str, secret: &str) -> Result<()> {
        if !self.available() {
            return Err(AppError::data(
                "secret_store_unavailable",
                "системное хранилище секретов недоступно",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let mut child = Command::new("secret-tool")
                .args([
                    "store",
                    "--label",
                    "glupi-core snapshot passphrase",
                    "service",
                    SERVICE,
                    "group",
                    group_id,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| AppError::data("secret_store", format!("secret-tool: {e}")))?;
            {
                use std::io::Write;
                let stdin = child.stdin.as_mut().ok_or_else(|| {
                    AppError::data("secret_store", "не удалось открыть stdin secret-tool")
                })?;
                stdin.write_all(secret.as_bytes())?;
                stdin.write_all(b"\n")?;
            }
            let out = child.wait_with_output()?;
            if !out.status.success() {
                return Err(AppError::data(
                    "secret_store",
                    "не удалось сохранить фразу в системном хранилище",
                ));
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (group_id, secret);
            Ok(())
        }
    }
}

fn which(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Скрытый ввод фразы. В интерактивном терминале используется rpassword;
/// при перенаправленном stdin (тесты, автоматизация) читается строка без эха.
pub fn prompt_hidden(prompt: &str) -> Result<String> {
    if std::io::stdin().is_terminal() {
        let s = rpassword::prompt_password(prompt)
            .map_err(|e| AppError::data("input_error", format!("ошибка ввода: {e}")))?;
        Ok(s)
    } else {
        eprint!("{prompt}");
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| AppError::data("input_error", format!("ошибка ввода: {e}")))?;
        // Берём только первую строку — остальные могут быть ответами на другие вопросы.
        // Поэтому читаем построчно из lock stdin.
        let line = s.lines().next().unwrap_or("").to_string();
        // Возвращаем остаток в буфер невозможно, поэтому для не-TTY используется
        // построчное чтение ниже (см. StdinLines).
        Ok(line)
    }
}

/// Построчный ввод для не-TTY сценариев (тесты и скрипты). Держит stdin
/// заблокированным и не теряет строки между вопросами.
pub struct LineReader {
    lines: std::collections::VecDeque<String>,
    eof: bool,
}

impl Default for LineReader {
    fn default() -> Self {
        Self::new()
    }
}

impl LineReader {
    pub fn new() -> Self {
        Self {
            lines: std::collections::VecDeque::new(),
            eof: false,
        }
    }

    pub fn next_line(&mut self, prompt: &str) -> Result<String> {
        if std::io::stdin().is_terminal() {
            // В терминале используем обычный ввод строки (не секретный).
            eprint!("{prompt}");
            let mut s = String::new();
            std::io::stdin().read_line(&mut s)?;
            return Ok(s.trim_matches(['\r', '\n']).to_string());
        }
        if let Some(l) = self.lines.pop_front() {
            return Ok(l);
        }
        if self.eof {
            return Ok(String::new());
        }
        let mut buf = String::new();
        let n = std::io::stdin().read_to_string(&mut buf)?;
        if n == 0 {
            self.eof = true;
            return Ok(String::new());
        }
        for l in buf.lines() {
            self.lines.push_back(l.trim_end_matches('\r').to_string());
        }
        Ok(self.lines.pop_front().unwrap_or_default())
    }
}

/// Секретный ввод с построчным расходом stdin в не-TTY режиме.
pub fn prompt_secret_reader(reader: &mut LineReader, prompt: &str) -> Result<String> {
    if std::io::stdin().is_terminal() {
        let s = rpassword::prompt_password(prompt)
            .map_err(|e| AppError::data("input_error", format!("ошибка ввода: {e}")))?;
        Ok(s)
    } else {
        eprint!("{prompt}");
        reader.next_line("")
    }
}

/// Получение фразы снимка: системное хранилище (если разрешено и доступно)
/// или интерактивный скрытый ввод. В фоновом режиме ввод запрещён.
pub fn get_passphrase(
    store: &dyn SecretStore,
    group_id: &str,
    allow_prompt: bool,
    reader: &mut LineReader,
) -> Result<String> {
    if let Some(s) = store.get(group_id)? {
        if !s.is_empty() {
            return Ok(s);
        }
    }
    if !allow_prompt {
        return Err(AppError::network(
            "passphrase_unavailable",
            "фраза снимка недоступна без интерактивного ввода",
        ));
    }
    let s = prompt_secret_reader(reader, "Фраза снимка (ввод скрыт): ")?;
    if s.is_empty() {
        return Err(AppError::data("empty_passphrase", "пустая фраза снимка"));
    }
    Ok(s)
}

/// Чтение только из системного хранилища (для фонового режима).
pub fn get_passphrase_background(store: &dyn SecretStore, group_id: &str) -> Result<String> {
    if let Some(s) = store.get(group_id)? {
        if !s.is_empty() {
            return Ok(s);
        }
    }
    Err(AppError::network(
        "passphrase_unavailable",
        "фоновый запуск пропущен: фраза снимка не сохранена в хранилище ОС",
    ))
}

pub fn read_stdin_all() -> Result<String> {
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s)?;
    Ok(s)
}
