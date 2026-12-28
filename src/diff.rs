//! Локальный diff: точные изменения содержимого для владельца в терминале.
//! Содержимое не отправляется в чат и не печатается в ошибках.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffOp {
    Equal(String),
    Remove(String),
    Add(String),
}

fn split_lines(s: &str) -> Vec<String> {
    // Сохраняем окончания строк, чтобы различать CRLF и LF.
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        cur.push(ch);
        if ch == '\n' {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn render(line: &str) -> String {
    let mut s = String::new();
    for c in line.chars() {
        match c {
            '\r' => s.push('␍'),
            '\n' => s.push_str("⏎\n"),
            '\t' => s.push('\t'),
            c => s.push(c),
        }
    }
    if !s.ends_with('\n') && line.ends_with('\n') {
        s.push('\n');
    }
    s
}

fn lcs_ops(a: &[String], b: &[String]) -> Vec<DiffOp> {
    let n = a.len();
    let m = b.len();
    // Ограничение на таблицу динамического программирования.
    if n * m > 4_000_000 {
        let mut out = Vec::new();
        for l in a {
            out.push(DiffOp::Remove(l.clone()));
        }
        for l in b {
            out.push(DiffOp::Add(l.clone()));
        }
        return out;
    }
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut ops = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if a[i] == b[j] {
            ops.push(DiffOp::Equal(a[i].clone()));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(DiffOp::Remove(a[i].clone()));
            i += 1;
        } else {
            ops.push(DiffOp::Add(b[j].clone()));
            j += 1;
        }
    }
    while i < n {
        ops.push(DiffOp::Remove(a[i].clone()));
        i += 1;
    }
    while j < m {
        ops.push(DiffOp::Add(b[j].clone()));
        j += 1;
    }
    ops
}

/// Текстовый diff. Для двоичных данных возвращает описание с размерами и SHA-256.
pub fn unified_diff(
    old: Option<&[u8]>,
    new: Option<&[u8]>,
    old_label: &str,
    new_label: &str,
) -> String {
    let is_text = |b: &[u8]| !b.contains(&0) && std::str::from_utf8(b).is_ok();
    let binary = |b: Option<&[u8]>| match b {
        None => "отсутствует".to_string(),
        Some(x) if is_text(x) => String::new(),
        Some(x) => format!(
            "двоичные данные, {} байт, sha256 {}",
            x.len(),
            crate::util::sha256_hex(x)
        ),
    };
    let old_bin = old.map(|b| !is_text(b)).unwrap_or(false);
    let new_bin = new.map(|b| !is_text(b)).unwrap_or(false);
    if old_bin || new_bin {
        return format!(
            "{}: {}\n{}: {}\n",
            old_label,
            binary(old),
            new_label,
            binary(new)
        );
    }
    let a = old
        .map(|b| split_lines(std::str::from_utf8(b).unwrap_or("")))
        .unwrap_or_default();
    let b = new
        .map(|b| split_lines(std::str::from_utf8(b).unwrap_or("")))
        .unwrap_or_default();
    let ops = lcs_ops(&a, &b);
    let mut out = String::new();
    out.push_str(&format!("--- {old_label}\n+++ {new_label}\n"));
    for op in ops {
        match op {
            DiffOp::Equal(l) => {
                out.push(' ');
                out.push_str(&render(&l));
            }
            DiffOp::Remove(l) => {
                out.push('-');
                out.push_str(&render(&l));
            }
            DiffOp::Add(l) => {
                out.push('+');
                out.push_str(&render(&l));
            }
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shows_crlf_difference() {
        let d = unified_diff(Some(b"a\nb\n"), Some(b"a\r\nb\n"), "base", "local");
        assert!(d.contains("␍"));
    }

    #[test]
    fn binary_summary() {
        let d = unified_diff(Some(&[0, 1, 2]), Some(&[0, 1, 3]), "base", "remote");
        assert!(d.contains("двоичные данные"));
    }
}
