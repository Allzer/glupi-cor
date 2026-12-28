//! Фоновая проверка (только check, без публикации, изменений профиля,
//! интерактивного ввода и вызова модели) и установка таймера силами владельца.

use std::fs;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::error::{AppError, Result};
use crate::plan::Plan;
use crate::secrets::{get_passphrase_background, OsSecretStore};
use crate::store::Store;
use crate::sync::run_check;
#[cfg(target_os = "linux")]
use crate::util::home_dir;
use crate::util::{now_utc_rfc3339, sha256_hex, write_atomic};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct BgState {
    last_fingerprint: Option<String>,
    last_notified_at_utc: Option<String>,
    last_status: Option<String>,
    last_plan_id: Option<String>,
}

fn load_bg_state(store: &Store) -> BgState {
    fs::read_to_string(store.bg_state_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_bg_state(store: &Store, st: &BgState) -> Result<()> {
    write_atomic(
        &store.bg_state_path(),
        &serde_json::to_vec_pretty(st)?,
        0o600,
    )
}

fn plan_fingerprint(plan: &Plan) -> String {
    let status = if plan.hard_blocked() {
        "blocked"
    } else if plan.needs_owner() {
        "needs_decision"
    } else if plan.is_empty() {
        "up_to_date"
    } else {
        "changes"
    };
    sha256_hex(format!("{}|{}|{}", plan.plan_id, status, plan.counts.total).as_bytes())
}

fn notification_text(plan: &Plan) -> String {
    // Только счётчики и ID плана: без имён файлов, путей и содержимого.
    let c = &plan.counts;
    format!(
        "glupi-core: получить {}, отправить {}, удалений {}, конфликтов {} (нерешённых {}), блокировок {}, разрешений {}. План {}",
        c.incoming, c.outgoing, c.deletions, c.conflicts, c.unresolved_conflicts, c.blocked,
        c.needs_permission, plan.plan_id
    )
}

fn notify_local(text: &str) {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("notify-send")
            .args(["glupi-core", text])
            .status();
    }
    #[cfg(windows)]
    {
        let _ = Command::new("msg").args(["*", text]).status();
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        println!("{text}");
    }
}

/// Фоновая проверка: только check; при недоступности системного хранилища
/// фраза не запрашивается и запуск пропускается.
pub fn run_bg_check(store: &Store, cfg: &Config) -> Result<i32> {
    if store.journal_path().exists() {
        println!("фоновый запуск пропущен: есть незавершённая операция (нужен sync recover)");
        return Ok(0);
    }
    let pass = match get_passphrase_background(&OsSecretStore, &cfg.group_id) {
        Ok(p) => p,
        Err(_) => {
            println!("фоновый запуск пропущен: фраза снимка не сохранена в системном хранилище ОС");
            return Ok(0);
        }
    };
    let (plan, _remote, _base) = run_check(store, cfg, &pass, false, None)?;
    let fp = plan_fingerprint(&plan);
    let mut st = load_bg_state(store);
    if st.last_fingerprint.as_deref() != Some(fp.as_str()) {
        let changed = !plan.is_empty();
        st.last_fingerprint = Some(fp);
        st.last_status = Some(
            if plan.hard_blocked() {
                "blocked"
            } else if plan.needs_owner() {
                "needs_decision"
            } else if plan.is_empty() {
                "up_to_date"
            } else {
                "changes"
            }
            .to_string(),
        );
        st.last_plan_id = Some(plan.plan_id.clone());
        if changed {
            st.last_notified_at_utc = Some(now_utc_rfc3339());
            notify_local(&notification_text(&plan));
        }
        save_bg_state(store, &st)?;
    } else {
        println!("состояние не изменилось; повторное уведомление не отправлялось");
    }
    Ok(plan.check_exit_code())
}

fn user_unit_dir() -> PathBuf {
    home_dir().join(".config/systemd/user")
}

pub fn timer_install(interval_min: u32) -> Result<String> {
    if interval_min == 0 || interval_min > 24 * 60 {
        return Err(AppError::data(
            "bad_interval",
            "интервал должен быть от 1 до 1440 минут",
        ));
    }
    let exe = std::env::current_exe().map_err(|e| {
        AppError::data(
            "exe_path",
            format!("не удалось определить путь программы: {e}"),
        )
    })?;
    let exe_str = exe.to_string_lossy().to_string();
    #[cfg(target_os = "linux")]
    {
        let dir = user_unit_dir();
        fs::create_dir_all(&dir)?;
        let service = format!(
            "[Unit]\nDescription=glupi-core background check\n\n[Service]\nType=oneshot\nExecStart=\"{}\" sync bg-check\n",
            exe_str.replace('"', "\\\"")
        );
        let timer = format!(
            "[Unit]\nDescription=glupi-core check every {interval_min} minutes\n\n[Timer]\nOnBootSec=5min\nOnUnitActiveSec={interval_min}min\nAccuracySec=1min\nPersistent=false\n\n[Install]\nWantedBy=timers.target\n"
        );
        write_atomic(
            &dir.join("glupi-core-sync-check.service"),
            service.as_bytes(),
            0o644,
        )?;
        write_atomic(
            &dir.join("glupi-core-sync-check.timer"),
            timer.as_bytes(),
            0o644,
        )?;
        let reload = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        let enable = Command::new("systemctl")
            .args(["--user", "enable", "--now", "glupi-core-sync-check.timer"])
            .status();
        if reload.map(|s| s.success()).unwrap_or(false)
            && enable.map(|s| s.success()).unwrap_or(false)
        {
            Ok(format!(
                "Таймер systemd --user установлен: glupi-core-sync-check.timer, интервал {interval_min} мин. Фоновый режим выполняет только check."
            ))
        } else {
            Ok(format!(
                "Файлы таймера записаны в {}. Автоматическое включение не удалось; выполните вручную: systemctl --user daemon-reload && systemctl --user enable --now glupi-core-sync-check.timer",
                dir.display()
            ))
        }
    }
    #[cfg(windows)]
    {
        let tr = format!("\"{}\" sync bg-check", exe_str);
        let st = Command::new("schtasks")
            .args([
                "/Create",
                "/SC",
                "MINUTE",
                "/MO",
                &interval_min.to_string(),
                "/TN",
                "glupi-core-sync-check",
                "/TR",
                &tr,
                "/F",
            ])
            .status();
        if st.map(|s| s.success()).unwrap_or(false) {
            Ok(format!(
                "Задание планировщика glupi-core-sync-check установлено, интервал {interval_min} мин (во время сеанса пользователя)."
            ))
        } else {
            Err(AppError::data(
                "timer_install",
                "не удалось создать задание планировщика Windows",
            ))
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (exe_str, interval_min);
        Err(AppError::data(
            "unsupported_os",
            "таймер не поддерживается на этой ОС",
        ))
    }
}

pub fn timer_uninstall() -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        let dir = user_unit_dir();
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", "glupi-core-sync-check.timer"])
            .status();
        let _ = fs::remove_file(dir.join("glupi-core-sync-check.timer"));
        let _ = fs::remove_file(dir.join("glupi-core-sync-check.service"));
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        Ok("Таймер systemd --user удалён; CLI по-прежнему доступен вручную.".into())
    }
    #[cfg(windows)]
    {
        let _ = Command::new("schtasks")
            .args(["/Delete", "/TN", "glupi-core-sync-check", "/F"])
            .status();
        Ok("Задание планировщика Windows удалено; CLI доступен вручную.".into())
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Err(AppError::data(
            "unsupported_os",
            "таймер не поддерживается на этой ОС",
        ))
    }
}

pub fn timer_status() -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        let dir = user_unit_dir();
        let installed = dir.join("glupi-core-sync-check.timer").is_file()
            && dir.join("glupi-core-sync-check.service").is_file();
        if installed {
            let active = Command::new("systemctl")
                .args(["--user", "is-active", "glupi-core-sync-check.timer"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_else(|_| "unknown".into());
            Ok(format!("Таймер установлен, состояние: {active}"))
        } else {
            Ok("Таймер не установлен".into())
        }
    }
    #[cfg(windows)]
    {
        let out = Command::new("schtasks")
            .args(["/Query", "/TN", "glupi-core-sync-check"])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                Ok("Задание планировщика glupi-core-sync-check установлено".into())
            }
            _ => Ok("Задание планировщика не установлено".into()),
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Err(AppError::data(
            "unsupported_os",
            "таймер не поддерживается на этой ОС",
        ))
    }
}
