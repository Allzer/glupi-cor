use std::collections::{BTreeMap, BTreeSet};

use glupi_core::compare::{compare, CompareInput, ItemKind};
use glupi_core::store::FileMeta;
use glupi_core::validate::LocalObs;

fn meta(path: &str, tag: &str) -> FileMeta {
    FileMeta {
        path: path.to_string(),
        sha256: format!("{tag:0>64}"),
        size: tag.len() as u64,
    }
}

fn obs(tag: &str) -> LocalObs {
    LocalObs::Present {
        sha256: format!("{tag:0>64}"),
        size: tag.len() as u64,
    }
}

struct Case {
    base: BTreeMap<String, FileMeta>,
    base_detached: BTreeSet<String>,
    local_scope: BTreeSet<String>,
    local: BTreeMap<String, LocalObs>,
    remote: BTreeMap<String, FileMeta>,
    remote_detached: BTreeSet<String>,
    pending: BTreeSet<String>,
}

impl Case {
    fn new(path: &str, in_scope: bool) -> Self {
        let mut local_scope = BTreeSet::new();
        if in_scope {
            local_scope.insert(path.to_string());
        }
        Self {
            base: BTreeMap::new(),
            base_detached: BTreeSet::new(),
            local_scope,
            local: BTreeMap::new(),
            remote: BTreeMap::new(),
            remote_detached: BTreeSet::new(),
            pending: BTreeSet::new(),
        }
    }
    fn with_base(mut self, path: &str, tag: &str) -> Self {
        self.base.insert(path.to_string(), meta(path, tag));
        self
    }
    fn with_local(mut self, path: &str, tag: &str) -> Self {
        self.local.insert(path.to_string(), obs(tag));
        self
    }
    fn with_remote(mut self, path: &str, tag: &str) -> Self {
        self.remote.insert(path.to_string(), meta(path, tag));
        self
    }
    fn run(&self) -> Vec<(ItemKind, String)> {
        let input = CompareInput {
            base_files: self.base.clone(),
            base_detached: self.base_detached.clone(),
            local_scope: self.local_scope.clone(),
            local: self.local.clone(),
            remote_files: self.remote.clone(),
            remote_detached: self.remote_detached.clone(),
            pending_detach: self.pending.clone(),
        };
        compare(&input)
            .into_iter()
            .map(|i| (i.kind, i.path))
            .collect()
    }
}

const P: &str = "skills/demo/SKILL.md";

#[test]
fn first_contact_rules() {
    // L = R: принять без перезаписи.
    let r = Case::new(P, true)
        .with_local(P, "a")
        .with_remote(P, "a")
        .run();
    assert_eq!(r, vec![(ItemKind::Adopt, P.into())]);
    // Разные тексты без базы: конфликт.
    let r = Case::new(P, true)
        .with_local(P, "a")
        .with_remote(P, "b")
        .run();
    assert_eq!(r, vec![(ItemKind::Conflict, P.into())]);
    // Только локально: отправить.
    let r = Case::new(P, true).with_local(P, "a").run();
    assert_eq!(r, vec![(ItemKind::Outgoing, P.into())]);
    // Только удалённо: получить.
    let r = Case::new(P, true).with_remote(P, "a").run();
    assert_eq!(r, vec![(ItemKind::Incoming, P.into())]);
    // Обе стороны пусты: ничего.
    assert!(Case::new(P, true).run().is_empty());
    // Только удалённо и путь не в scope: требуется разрешение, а не автоматическое получение.
    let r = Case::new(P, false).with_remote(P, "a").run();
    assert_eq!(r, vec![(ItemKind::ScopeRequired, P.into())]);
}

#[test]
fn three_way_rules_in_order() {
    // L = R != B: сохранить общее значение без перезаписи (Adopt, base advance).
    let r = Case::new(P, true)
        .with_base(P, "b")
        .with_local(P, "r")
        .with_remote(P, "r")
        .run();
    assert_eq!(r, vec![(ItemKind::Adopt, P.into())]);
    // L = B, R отличается: получить.
    let r = Case::new(P, true)
        .with_base(P, "b")
        .with_local(P, "b")
        .with_remote(P, "r")
        .run();
    assert_eq!(r, vec![(ItemKind::Incoming, P.into())]);
    // R = B, L отличается: отправить.
    let r = Case::new(P, true)
        .with_base(P, "b")
        .with_local(P, "l")
        .with_remote(P, "b")
        .run();
    assert_eq!(r, vec![(ItemKind::Outgoing, P.into())]);
    // Все различаются: конфликт.
    let r = Case::new(P, true)
        .with_base(P, "b")
        .with_local(P, "l")
        .with_remote(P, "r")
        .run();
    assert_eq!(r, vec![(ItemKind::Conflict, P.into())]);
    // Без изменений: пусто.
    let r = Case::new(P, true)
        .with_base(P, "b")
        .with_local(P, "b")
        .with_remote(P, "b")
        .run();
    assert!(r.is_empty());
}

#[test]
fn deletion_and_edit_rules() {
    // Локально удалено, удалённо без изменений: удалить в обмене, требует подтверждения.
    let r = Case::new(P, true)
        .with_base(P, "b")
        .with_remote(P, "b")
        .run();
    assert_eq!(r, vec![(ItemKind::DeleteRemote, P.into())]);
    // Удалённо удалено, локально без изменений: удалить локально, требует подтверждения.
    let r = Case::new(P, true)
        .with_base(P, "b")
        .with_local(P, "b")
        .run();
    assert_eq!(r, vec![(ItemKind::DeleteLocal, P.into())]);
    // Локальное удаление против удалённой правки: конфликт.
    let r = Case::new(P, true)
        .with_base(P, "b")
        .with_remote(P, "r")
        .run();
    assert_eq!(r, vec![(ItemKind::Conflict, P.into())]);
    // Удалённое удаление против локальной правки: конфликт.
    let r = Case::new(P, true)
        .with_base(P, "b")
        .with_local(P, "l")
        .run();
    assert_eq!(r, vec![(ItemKind::Conflict, P.into())]);
    // Обе стороны удалили: продвинуть базу (Adopt), без удаления и записи.
    let r = Case::new(P, true).with_base(P, "b").run();
    assert_eq!(r, vec![(ItemKind::Adopt, P.into())]);
}

#[test]
fn read_error_and_root_missing_never_delete() {
    let mut c = Case::new(P, true).with_base(P, "b").with_remote(P, "r");
    c.local.insert(
        P.into(),
        LocalObs::Failed {
            code: "root_missing".into(),
        },
    );
    let items = compare(&CompareInput {
        base_files: c.base.clone(),
        base_detached: c.base_detached.clone(),
        local_scope: c.local_scope.clone(),
        local: c.local.clone(),
        remote_files: c.remote.clone(),
        remote_detached: c.remote_detached.clone(),
        pending_detach: c.pending.clone(),
    });
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].kind, ItemKind::Blocked);
    assert_eq!(items[0].blocked_code.as_deref(), Some("root_missing"));
    assert!(!items
        .iter()
        .any(|i| matches!(i.kind, ItemKind::DeleteLocal | ItemKind::DeleteRemote)));
}

#[test]
fn detached_rules() {
    // Удалённая сторона сняла путь с обмена; локальный scope содержит путь и базу → нужно решение владельца (код 2), файлы не удаляются.
    let mut c = Case::new(P, true).with_base(P, "b").with_local(P, "b");
    c.remote_detached.insert(P.into());
    let r = c.run();
    assert_eq!(r, vec![(ItemKind::ScopeRequired, P.into())]);

    // Локально путь уже не в scope и был в базе: принять снятие, локальную копию не трогать.
    let mut c = Case::new(P, false).with_base(P, "b").with_local(P, "b");
    c.remote_detached.insert(P.into());
    let items = compare(&CompareInput {
        base_files: c.base.clone(),
        base_detached: c.base_detached.clone(),
        local_scope: c.local_scope.clone(),
        local: c.local.clone(),
        remote_files: c.remote.clone(),
        remote_detached: c.remote_detached.clone(),
        pending_detach: c.pending.clone(),
    });
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].kind, ItemKind::Detached);
    assert_eq!(items[0].detach_direction.as_deref(), Some("accept"));

    // Повторное подключение: путь снова в scope, базы нет (сброшена), удалённо detached → первичное добавление.
    let mut c = Case::new(P, true).with_local(P, "l");
    c.remote_detached.insert(P.into());
    assert_eq!(c.run(), vec![(ItemKind::Outgoing, P.into())]);

    // Локальное исключение: путь не в scope, pending_detach, удалённо ещё есть → опубликовать снятие, не удаляя файл.
    let mut c = Case::new(P, false)
        .with_base(P, "b")
        .with_local(P, "b")
        .with_remote(P, "b");
    c.pending.insert(P.into());
    let items = compare(&CompareInput {
        base_files: c.base.clone(),
        base_detached: c.base_detached.clone(),
        local_scope: c.local_scope.clone(),
        local: c.local.clone(),
        remote_files: c.remote.clone(),
        remote_detached: c.remote_detached.clone(),
        pending_detach: c.pending.clone(),
    });
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].kind, ItemKind::Detached);
    assert_eq!(items[0].detach_direction.as_deref(), Some("publish"));
}
