//! Коды завершения и типы ошибок приложения.
//!
//! Коды из ТЗ:
//! 0 — команда выполнена (для check смотреть поле changes);
//! 2 — нужен выбор владельца, есть конфликт или новое разрешение;
//! 3 — нет связи или доступа к репозиторию;
//! 4 — ошибка проверки данных, конфигурации или совместимости;
//! 5 — план устарел или удалённая ветка успела измениться;
//! 6 — нужна проверка прерванной операции;
//! 7 — локальный профиль занят либо идёт другая синхронизация.

use std::fmt;

pub const EXIT_OK: i32 = 0;
pub const EXIT_OWNER: i32 = 2;
pub const EXIT_NETWORK: i32 = 3;
pub const EXIT_DATA: i32 = 4;
pub const EXIT_STALE: i32 = 5;
pub const EXIT_RECOVER: i32 = 6;
pub const EXIT_BUSY: i32 = 7;

#[derive(Debug, Clone)]
pub struct AppError {
    pub exit: i32,
    pub reason: String,
    pub message: String,
}

impl AppError {
    pub fn new(exit: i32, reason: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            exit,
            reason: reason.into(),
            message: message.into(),
        }
    }

    pub fn owner(reason: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(EXIT_OWNER, reason, message)
    }

    pub fn network(reason: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(EXIT_NETWORK, reason, message)
    }

    pub fn data(reason: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(EXIT_DATA, reason, message)
    }

    pub fn stale(reason: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(EXIT_STALE, reason, message)
    }

    pub fn recover(reason: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(EXIT_RECOVER, reason, message)
    }

    pub fn busy(reason: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(EXIT_BUSY, reason, message)
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{}]", self.message, self.reason)
    }
}

impl std::error::Error for AppError {}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        Self::data("io_error", format!("ошибка ввода-вывода: {e}"))
    }
}

impl From<serde_json::Error> for AppError {
    fn from(e: serde_json::Error) -> Self {
        Self::data("json_error", format!("ошибка формата JSON: {e}"))
    }
}

pub type Result<T> = std::result::Result<T, AppError>;
