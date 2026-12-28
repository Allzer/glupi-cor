//! Тестовая точка останова процесса для проверки recover (только debug-сборка).

#[cfg(debug_assertions)]
pub fn crash_point(name: &str) {
    if let Ok(v) = std::env::var("GLUPI_CORE_FAULT_CRASH_AFTER") {
        if v == name {
            eprintln!("[fault] аварийная остановка процесса на точке {name}");
            std::process::exit(99);
        }
    }
}

#[cfg(not(debug_assertions))]
pub fn crash_point(_name: &str) {}
