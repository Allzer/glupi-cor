//! CLI glupi-core: синхронизация выбранных данных профиля Hermes glupi.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use glupi_core::apply::{apply_plan, load_journal, recover, ApplyOptions};
use glupi_core::config::Config;
use glupi_core::diffcmd::print_plan_diff;
use glupi_core::error::{AppError, Result};
use glupi_core::plan::{resolve_item, ResolveDecision};
use glupi_core::restore::run_restore;
use glupi_core::secrets::{get_passphrase, LineReader, OsSecretStore};
use glupi_core::selftest::run_self_test;
use glupi_core::store::Store;
use glupi_core::sync::ensure_no_journal;
use glupi_core::sync::{
    apply_scope_command, check_json, doctor_json, print_doctor, print_plan_summary, print_scope,
    print_status, run_check, run_doctor, run_init, status_json, InitOptions, ScopeCommand,
};
use glupi_core::timer::{run_bg_check, timer_install, timer_status, timer_uninstall};
use glupi_core::util::now_utc_rfc3339;

#[derive(Parser, Debug)]
#[command(
    name = "glupi-core",
    version,
    about = "Двусторонняя синхронизация профиля Hermes glupi через Git"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}
#[derive(Subcommand, Debug)]
enum Cmd {
    /// Двусторонняя синхронизация выбранных данных
    Sync(SyncArgs),
}

#[derive(Args, Debug)]
struct SyncArgs {
    #[command(subcommand)]
    cmd: Option<SyncSub>,
    /// Быстрый путь: применить план без интерактивного подтверждения (только локальный CLI владельца)
    #[arg(long)]
    yes: bool,
    /// Подтвердить удаления в быстром пути
    #[arg(long)]
    confirm_deletions: bool,
}

#[derive(Subcommand, Debug)]
enum SyncSub {
    /// Мастер создания группы или подключения к существующей
    Init(InitArgs),
    /// Показать и изменить список общих файлов
    Scope(ScopeArgs),
    /// Проверить Git, профиль, каталоги, дубли, секреты и доступность ветки
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Мгновенная локальная сводка с временем последней проверки сети
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Получить удалённый снимок и собрать план без публикации и изменений профиля
    Check {
        #[arg(long)]
        json: bool,
    },
    /// Показать точные изменения плана локально
    Diff { plan_id: String },
    /// Выбрать версию конфликта или подготовленный вручную текст
    Resolve(ResolveArgs),
    /// Выполнить заново проверенный и подтверждённый план
    Apply(ApplyArgs),
    /// Локальная история операций
    History,
    /// Составить план восстановления из снимка локальной истории
    Restore { snapshot_id: String },
    /// Разобрать незавершённую операцию по журналу
    Recover,
    /// Автономная самопроверка на временных каталогах
    Test {
        #[arg(long)]
        json: bool,
    },
    /// Фоновая проверка (только check; вызывается таймером)
    #[command(hide = true)]
    BgCheck,
    /// Установка/удаление/статус таймера фоновой проверки
    Timer(TimerArgs),
}

#[derive(Args, Debug)]
struct TimerArgs {
    /// install | uninstall | status
    action: String,
    #[arg(long, default_value_t = 30)]
    interval: u32,
}

#[derive(Args, Debug)]
struct InitArgs {
    #[arg(long)]
    profile: Option<String>,
    #[arg(long)]
    device_name: Option<String>,
    /// create | join
    #[arg(long)]
    mode: Option<String>,
    #[arg(long)]
    remote_url: Option<String>,
    /// Навык: `id` или `id:root_index` (можно несколько раз)
    #[arg(long = "skill", action = clap::ArgAction::Append)]
    skills: Vec<String>,
    /// Явный список файлов навыка: `id=file1,file2`
    #[arg(long = "skill-files", action = clap::ArgAction::Append)]
    skill_files: Vec<String>,
    /// Явно разрешённые скрипты: `id=script1,script2`
    #[arg(long = "skill-scripts", action = clap::ArgAction::Append)]
    skill_scripts: Vec<String>,
    #[arg(long)]
    soul: bool,
    #[arg(long)]
    user_memory: bool,
    #[arg(long)]
    agent_memory: bool,
    #[arg(long)]
    store_passphrase: bool,
    #[arg(long)]
    no_store_passphrase: bool,
    #[arg(long)]
    confirm_publish: bool,
}

#[derive(Args, Debug)]
struct ScopeArgs {
    #[arg(long)]
    add_skill: Option<String>,
    #[arg(long)]
    root: Option<usize>,
    #[arg(long)]
    files: Option<String>,
    #[arg(long)]
    scripts: Option<String>,
    #[arg(long)]
    remove_skill: Option<String>,
    #[arg(long)]
    exclude: Option<String>,
    #[arg(long)]
    allow_file: Option<String>,
    #[arg(long)]
    allow_script: Option<String>,
    #[arg(long)]
    enable_soul: bool,
    #[arg(long)]
    disable_soul: bool,
    #[arg(long)]
    enable_user_memory: bool,
    #[arg(long)]
    disable_user_memory: bool,
    #[arg(long)]
    enable_agent_memory: bool,
    #[arg(long)]
    disable_agent_memory: bool,
}

#[derive(Args, Debug)]
struct ResolveArgs {
    plan_id: String,
    item_id: String,
    #[arg(long)]
    take: Option<String>,
    #[arg(long)]
    file: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct ApplyArgs {
    plan_id: String,
    #[arg(long)]
    yes: bool,
    #[arg(long)]
    confirm_deletions: bool,
}

fn load_ctx() -> Result<(Store, Config)> {
    let store = Store::open_active()?;
    let cfg = store.load_config()?;
    Ok((store, cfg))
}

fn passphrase(cfg: &Config, reader: &mut LineReader) -> Result<String> {
    get_passphrase(&OsSecretStore, &cfg.group_id, true, reader)
}

fn parse_csv(s: Option<&String>) -> Option<Vec<String>> {
    s.map(|v| {
        v.split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()
    })
}

fn parse_skill_map(items: &[String], flag: &str) -> Result<BTreeMap<String, Vec<String>>> {
    let mut out = BTreeMap::new();
    for it in items {
        let Some((id, list)) = it.split_once('=') else {
            return Err(AppError::data(
                "bad_flag",
                format!("{flag}: ожидается id=file1,file2"),
            ));
        };
        let files: Vec<String> = list
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect();
        out.insert(id.trim().to_string(), files);
    }
    Ok(out)
}

fn scope_command(a: &ScopeArgs) -> Result<ScopeCommand> {
    let mut actions = 0;
    if a.add_skill.is_some() {
        actions += 1;
    }
    if a.remove_skill.is_some() {
        actions += 1;
    }
    if a.exclude.is_some() {
        actions += 1;
    }
    if a.allow_file.is_some() {
        actions += 1;
    }
    if a.allow_script.is_some() {
        actions += 1;
    }
    let consent_count = [
        a.enable_soul,
        a.disable_soul,
        a.enable_user_memory,
        a.disable_user_memory,
        a.enable_agent_memory,
        a.disable_agent_memory,
    ]
    .iter()
    .filter(|x| **x)
    .count();
    actions += consent_count;
    if actions > 1 {
        return Err(AppError::owner(
            "scope_multiple_actions",
            "выполняйте одно изменение scope за раз",
        ));
    }
    if (a.files.is_some() || a.scripts.is_some() || a.root.is_some()) && a.add_skill.is_none() {
        return Err(AppError::owner(
            "scope_flags",
            "--root/--files/--scripts применимы только с --add-skill",
        ));
    }
    if a.enable_soul || a.disable_soul {
        return Ok(ScopeCommand::SetConsent {
            which: "soul".into(),
            enabled: a.enable_soul,
        });
    }
    if a.enable_user_memory || a.disable_user_memory {
        return Ok(ScopeCommand::SetConsent {
            which: "user_memory".into(),
            enabled: a.enable_user_memory,
        });
    }
    if a.enable_agent_memory || a.disable_agent_memory {
        return Ok(ScopeCommand::SetConsent {
            which: "agent_memory".into(),
            enabled: a.enable_agent_memory,
        });
    }
    if let Some(id) = &a.add_skill {
        return Ok(ScopeCommand::AddSkill {
            id: id.clone(),
            root: a.root,
            files: parse_csv(a.files.as_ref()),
            scripts: parse_csv(a.scripts.as_ref()),
        });
    }
    if let Some(id) = &a.remove_skill {
        return Ok(ScopeCommand::RemoveSkill { id: id.clone() });
    }
    if let Some(p) = &a.exclude {
        return Ok(ScopeCommand::Exclude { logical: p.clone() });
    }
    if let Some(p) = &a.allow_file {
        return Ok(ScopeCommand::AllowFile { logical: p.clone() });
    }
    if let Some(p) = &a.allow_script {
        return Ok(ScopeCommand::AllowScript { logical: p.clone() });
    }
    Ok(ScopeCommand::Show)
}

fn run(cli: Cli) -> Result<i32> {
    match cli.cmd {
        Cmd::Sync(args) => {
            let SyncArgs {
                cmd,
                yes,
                confirm_deletions,
            } = args;
            match cmd {
                None => run_quick(yes, confirm_deletions),
                Some(SyncSub::Init(a)) => {
                    let mut reader = LineReader::new();
                    let skills: Vec<String> = a
                        .skills
                        .iter()
                        .flat_map(|s| s.split(',').map(|x| x.trim().to_string()))
                        .filter(|x| !x.is_empty())
                        .collect();
                    let store_pw = if a.store_passphrase && a.no_store_passphrase {
                        return Err(AppError::data(
                            "bad_flags",
                            "--store-passphrase и --no-store-passphrase несовместимы",
                        ));
                    } else if a.store_passphrase {
                        Some(true)
                    } else if a.no_store_passphrase {
                        Some(false)
                    } else {
                        None
                    };
                    let opts = InitOptions {
                        profile: a.profile,
                        device_name: a.device_name,
                        mode: a.mode,
                        remote_url: a.remote_url,
                        skills: if skills.is_empty() {
                            None
                        } else {
                            Some(skills)
                        },
                        skill_files: parse_skill_map(&a.skill_files, "--skill-files")?,
                        skill_scripts: parse_skill_map(&a.skill_scripts, "--skill-scripts")?,
                        soul: if a.soul { Some(true) } else { None },
                        user_memory: if a.user_memory { Some(true) } else { None },
                        agent_memory: if a.agent_memory { Some(true) } else { None },
                        store_passphrase: store_pw,
                        confirm_publish: if a.confirm_publish { Some(true) } else { None },
                    };
                    run_init(opts, &mut reader)
                }
                Some(SyncSub::Scope(a)) => {
                    let (store, mut cfg) = load_ctx()?;
                    ensure_no_journal(&store)?;
                    let cmd = scope_command(&a)?;
                    if matches!(cmd, ScopeCommand::Show) {
                        print_scope(&cfg);
                    } else {
                        let msg = apply_scope_command(&store, &mut cfg, cmd)?;
                        println!("{msg}");
                        println!("Новый состав вступит в силу через новый план (check/apply) на обеих машинах.");
                    }
                    Ok(0)
                }
                Some(SyncSub::Doctor { json }) => {
                    let (store, cfg) = load_ctx()?;
                    let report = run_doctor(&store, &cfg)?;
                    if json {
                        let v = doctor_json(&report, &now_utc_rfc3339());
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        print_doctor(&report);
                    }
                    Ok(report.exit_code)
                }
                Some(SyncSub::Status { json }) => {
                    let (store, cfg) = load_ctx()?;
                    let st = store.load_status()?;
                    if json {
                        let v = status_json(&cfg, &st, &now_utc_rfc3339());
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        print_status(&cfg, &st);
                    }
                    Ok(0)
                }
                Some(SyncSub::Check { json }) => {
                    let (store, cfg) = load_ctx()?;
                    ensure_no_journal(&store)?;
                    let mut reader = LineReader::new();
                    let pass = passphrase(&cfg, &mut reader)?;
                    let (plan, _remote, _base) = run_check(&store, &cfg, &pass, true, None)?;
                    if json {
                        let v = check_json(&plan, &now_utc_rfc3339());
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else {
                        print_plan_summary(&plan, &cfg);
                    }
                    Ok(plan.check_exit_code())
                }
                Some(SyncSub::Diff { plan_id }) => {
                    let (store, cfg) = load_ctx()?;
                    let mut reader = LineReader::new();
                    let pass = passphrase(&cfg, &mut reader)?;
                    print_plan_diff(&store, &cfg, &plan_id, &pass)?;
                    Ok(0)
                }
                Some(SyncSub::Resolve(a)) => {
                    let (store, cfg) = load_ctx()?;
                    ensure_no_journal(&store)?;
                    if a.take.is_some() == a.file.is_some() {
                        return Err(AppError::owner(
                            "resolve_choice",
                            "укажите ровно одно: --take local|remote или --file <путь>",
                        ));
                    }
                    let decision = if let Some(t) = a.take {
                        match t.as_str() {
                            "local" => ResolveDecision::Local,
                            "remote" => ResolveDecision::Remote,
                            _ => {
                                return Err(AppError::owner(
                                    "resolve_take",
                                    "--take принимает только local или remote",
                                ))
                            }
                        }
                    } else {
                        ResolveDecision::File(a.file.unwrap_or_default())
                    };
                    let mut reader = LineReader::new();
                    let pass = passphrase(&cfg, &mut reader)?;
                    let plan = resolve_item(&store, &a.plan_id, &a.item_id, decision, &pass)?;
                    if let Some(it) = plan.items.iter().find(|i| i.item_id == a.item_id) {
                        let choice = match plan.resolutions.get(&a.item_id) {
                            Some(glupi_core::plan::Resolution::Local) => "local",
                            Some(glupi_core::plan::Resolution::Remote) => "remote",
                            Some(glupi_core::plan::Resolution::Manual { .. }) => "ручная версия",
                            None => "не задано",
                        };
                        println!("Элемент {} ({}): выбрано: {}.", a.item_id, it.path, choice);
                    }
                    println!(
                        "Решение сохранено. Ничего не применено. Новый ID плана: {}",
                        plan.plan_id
                    );
                    println!("{}", plan.compact_summary());
                    println!("Применить: glupi-core sync apply {}", plan.plan_id);
                    Ok(0)
                }
                Some(SyncSub::Apply(a)) => {
                    let (store, cfg) = load_ctx()?;
                    ensure_no_journal(&store)?;
                    let mut reader = LineReader::new();
                    let pass = passphrase(&cfg, &mut reader)?;
                    let interactive = std::io::stdin().is_terminal();
                    let outcome = apply_plan(
                        &store,
                        &cfg,
                        &a.plan_id,
                        &pass,
                        &ApplyOptions {
                            interactive,
                            yes: a.yes,
                            confirm_deletions: a.confirm_deletions,
                        },
                        &mut reader,
                    )?;
                    println!("{}", outcome.message);
                    for p in &outcome.skipped_foreign {
                        println!(
                        "Внимание: {p} изменён посторонним образом — файл сохранён, база обновлена; новая правка появится в следующем плане."
                    );
                    }
                    Ok(outcome.exit_code)
                }
                Some(SyncSub::History) => {
                    let (store, _cfg) = load_ctx()?;
                    let h = store.load_history()?;
                    if h.entries.is_empty() {
                        println!("Локальная история пуста.");
                    } else {
                        for (i, e) in h.entries.iter().enumerate() {
                            println!(
                            "{:2}. {} {} · план {} · ревизия {} · коммит {} · получить {} отправить {} удалений {} конфликтов {} блокировок {}",
                            i + 1,
                            e.finished_at_utc,
                            e.description,
                            e.plan_id,
                            e.snapshot_id,
                            e.commit.as_deref().unwrap_or("-"),
                            e.incoming,
                            e.outgoing,
                            e.deletions,
                            e.conflicts,
                            e.blocked
                        );
                            println!(
                                "    восстановить: glupi-core sync restore {}",
                                e.snapshot_id
                            );
                        }
                    }
                    Ok(0)
                }
                Some(SyncSub::Restore { snapshot_id }) => {
                    let (store, cfg) = load_ctx()?;
                    ensure_no_journal(&store)?;
                    let mut reader = LineReader::new();
                    let pass = passphrase(&cfg, &mut reader)?;
                    let plan = run_restore(&store, &cfg, &snapshot_id, &pass)?;
                    print_plan_summary(&plan, &cfg);
                    println!(
                    "Восстановление ещё не применено. После проверки diff: glupi-core sync apply {}",
                    plan.plan_id
                );
                    Ok(plan.check_exit_code())
                }
                Some(SyncSub::Recover) => {
                    let (store, cfg) = load_ctx()?;
                    if load_journal(&store)?.is_none() {
                        println!("Незавершённых операций нет.");
                        return Ok(0);
                    }
                    let mut reader = LineReader::new();
                    let pass = passphrase(&cfg, &mut reader)?;
                    let interactive = std::io::stdin().is_terminal();
                    let outcome = recover(&store, &cfg, &pass, interactive)?;
                    println!("{}", outcome.message);
                    for p in &outcome.skipped_foreign {
                        println!("Сохранена новая сторонняя правка в {p}; она появится в следующем плане.");
                    }
                    Ok(outcome.exit_code)
                }
                Some(SyncSub::Test { json }) => {
                    let report = run_self_test();
                    if json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        println!("glupi-core sync test: {}", report.status);
                        for c in &report.details.checks {
                            println!(
                                "  [{}] {} — {}",
                                if c.ok { "ok" } else { "FAIL" },
                                c.name,
                                c.detail
                            );
                        }
                    }
                    Ok(if report.status == "ok" { 0 } else { 4 })
                }
                Some(SyncSub::BgCheck) => {
                    let (store, cfg) = load_ctx()?;
                    run_bg_check(&store, &cfg)
                }
                Some(SyncSub::Timer(t)) => {
                    let msg = match t.action.as_str() {
                        "install" => timer_install(t.interval)?,
                        "uninstall" => timer_uninstall()?,
                        "status" => timer_status()?,
                        _ => {
                            return Err(AppError::owner(
                                "timer_action",
                                "действие таймера: install | uninstall | status",
                            ))
                        }
                    };
                    println!("{msg}");
                    Ok(0)
                }
            }
        }
    }
}

fn run_quick(yes: bool, confirm_deletions: bool) -> Result<i32> {
    let (store, cfg) = load_ctx()?;
    ensure_no_journal(&store)?;
    let mut reader = LineReader::new();
    let pass = passphrase(&cfg, &mut reader)?;
    let (plan, _remote, _base) = run_check(&store, &cfg, &pass, true, None)?;
    print_plan_summary(&plan, &cfg);
    if plan.hard_blocked() {
        return Ok(plan.check_exit_code());
    }
    if plan.needs_owner() {
        println!("Есть конфликты или новые разрешения: сначала разрешите их и повторите check.");
        return Ok(plan.check_exit_code());
    }
    if plan.is_empty() {
        println!("Изменений нет: коммит не создаётся, файлы не изменяются.");
        return Ok(0);
    }
    let interactive = std::io::stdin().is_terminal();
    if interactive && !yes {
        let ans = reader.next_line("Открыть diff? [y/N]: ")?;
        if ans.trim().eq_ignore_ascii_case("y") || ans.trim().eq_ignore_ascii_case("да") {
            print_plan_diff(&store, &cfg, &plan.plan_id, &pass)?;
        }
    }
    let outcome = apply_plan(
        &store,
        &cfg,
        &plan.plan_id,
        &pass,
        &ApplyOptions {
            interactive,
            yes,
            confirm_deletions,
        },
        &mut reader,
    )?;
    println!("{}", outcome.message);
    for p in &outcome.skipped_foreign {
        println!("Внимание: {p} сохранён с посторонней правкой; она появится в следующем плане.");
    }
    Ok(outcome.exit_code)
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = e.exit_code();
            let _ = e.print();
            return ExitCode::from(code as u8);
        }
    };
    match run(cli) {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("ошибка: {} [{}]", e.message, e.reason);
            ExitCode::from(e.exit as u8)
        }
    }
}
