# glupi-core

Двусторонняя синхронизация выбранных данных профиля Hermes `glupi` между
Fedora и Windows через отдельный закрытый Git-репозиторий. Один проект Cargo,
нативные исполняемые файлы `glupi-core` (Linux/Windows), без сетевого сервиса
на компьютерах, без Python и LLM в основном процессе.

## Возможности

- Разрешительный список: выбранные пользовательские навыки (с поимённым
  разрешением скриптов), `identity/SOUL.md`, `memory/USER.md`,
  `memory/MEMORY.md` — только по отдельному согласию.
- Шифрование полного снимка парольной фразой через `age` (scrypt) до записи в
  Git; в коммите ровно один файл `snapshot.age`.
- Сравнение B/L/R по SHA-256 (без mtime), конфликты и удаления сохраняют обе
  версии до решения владельца; локальные копии не удаляются при снятии с обмена.
- Защита путей (Windows-правила, коллизии регистра/Unicode, ссылки и reparse
  points), проверка секретов до публикации и при импорте, лимиты 1 МиБ/файл,
  8 МиБ суммарно, 1000 файлов.
- Собственный служебный bare-репозиторий вне профиля и проектов; ветка
  `glupi-sync-v1`; fast-forward push без force; файлы пользователя меняются
  только владельцем в локальном CLI (`apply`), с резервной копией и журналом.
- Восстановление после сбоя (`recover`), история последних 20 успешных
  операций, `restore <snapshot-id>` как новый коммит поверх ветки.
- Опциональная фоновая проверка (только `check`) через systemd --user или
  планировщик Windows; фраза берётся только из системного хранилища ОС.

## Сборка и проверка

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

Бинарь: `target/release/glupi-core`. `Cargo.lock` хранится в репозитории.

## Быстрый старт

1. Прочитайте [docs/SETUP.md](docs/SETUP.md) — подключение первого и второго
   ПК, проверка Hermes, тестовый репозиторий.
2. Повседневные команды — [docs/USAGE.md](docs/USAGE.md).
3. Архитектура и границы — [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
4. Пример локальной конфигурации без секретов —
   [docs/CONFIG.example.json](docs/CONFIG.example.json).
5. Навык Hermes `/syncbrain` — [skills/syncbrain/SKILL.md](skills/syncbrain/SKILL.md).
6. Отчёт по приёмке и результатам тестов — [docs/REPORT.md](docs/REPORT.md).

## Основные команды

```text
glupi-core sync init
glupi-core sync scope
glupi-core sync doctor [--json]
glupi-core sync status [--json]
glupi-core sync check [--json]
glupi-core sync diff <plan-id>
glupi-core sync resolve <plan-id> <item-id> --take local|remote|--file <path>
glupi-core sync apply <plan-id> [--yes] [--confirm-deletions]
glupi-core sync
glupi-core sync history
glupi-core sync restore <snapshot-id>
glupi-core sync recover
glupi-core sync test [--json]
glupi-core sync timer install|uninstall|status [--interval 30]
```

Коды завершения: 0 — выполнено (для `check` смотреть `changes`), 2 — нужен
выбор владельца/конфликт/новое разрешение, 3 — нет связи или доступа к
репозиторию, 4 — ошибка проверки данных/конфигурации/совместимости, 5 — план
устарел или ветка изменилась, 6 — нужна проверка прерванной операции,
7 — локальный профиль занят или идёт другая синхронизация.

## Важные замечания

- Парольная фраза снимка вводится скрыто локально или хранится в системном
  хранилище ОС только с согласия владельца. В аргументах, конфигурации,
  переменных процесса, чате и журналах её нет.
- Автоматическая проверка секретов эвристическая и не гарантирует обнаружение
  всех секретов; не добавляйте в обмен рабочие материалы без права выноса.
- Общая фраза даёт обоим ПК одинаковые возможности и не доказывает авторство
  устройства. При потере устройства отзовите доступ к Git и создайте новую
  группу с новой фразой после проверки доверенной копии.
