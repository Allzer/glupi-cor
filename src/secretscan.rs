//! Эвристическая проверка текстов на явные секреты до публикации и при импорте.
//!
//! Сообщаем только путь и тип совпадения; значение секрета никогда не
//! возвращается и не логируется. Проверка не гарантирует обнаружение всех
//! секретов.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFinding {
    pub path: String,
    pub kind: &'static str,
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

fn contains_prefixed_token(
    hay: &[u8],
    prefix: &[u8],
    min_tail: usize,
    char_class: fn(u8) -> bool,
) -> bool {
    let mut i = 0usize;
    while i + prefix.len() <= hay.len() {
        if &hay[i..i + prefix.len()] == prefix {
            let mut j = i + prefix.len();
            let mut n = 0usize;
            while j < hay.len() && char_class(hay[j]) {
                j += 1;
                n += 1;
            }
            if n >= min_tail {
                return true;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    false
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn scan_bytes(bytes: &[u8], passphrase: Option<&str>) -> Vec<&'static str> {
    let mut found = Vec::new();
    if contains_bytes(bytes, b"-----BEGIN ") && contains_bytes(bytes, b"PRIVATE KEY-----") {
        found.push("private_key");
    }
    if contains_prefixed_token(bytes, b"sk-", 20, is_token_char) {
        found.push("api_key_sk");
    }
    for p in [
        b"ghp_".as_slice(),
        b"gho_",
        b"ghu_",
        b"ghs_",
        b"ghr_",
        b"github_pat_",
    ] {
        if contains_prefixed_token(bytes, p, 20, is_token_char) {
            found.push("github_token");
            break;
        }
    }
    if contains_prefixed_token(bytes, b"AKIA", 16, |b| {
        b.is_ascii_uppercase() || b.is_ascii_digit()
    }) {
        found.push("aws_access_key");
    }
    if contains_prefixed_token(bytes, b"AIza", 30, is_token_char) {
        found.push("google_api_key");
    }
    if contains_prefixed_token(bytes, b"xox", 15, |b| {
        b.is_ascii_alphanumeric() || b == b'-'
    }) {
        // xoxb-, xoxp-, xoxa-, xoxr-, xoxs-
        let ok = bytes.windows(5).any(|w| {
            w.starts_with(b"xox")
                && (w[3] == b'b' || w[3] == b'p' || w[3] == b'a' || w[3] == b'r' || w[3] == b's')
        });
        if ok {
            found.push("slack_token");
        }
    }
    // Telegram bot token: 8-10 цифр, двоеточие, 35 символов.
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let ndigits = i - start;
            if (8..=10).contains(&ndigits) && i + 36 <= bytes.len() && bytes[i] == b':' {
                let tail = &bytes[i + 1..i + 36];
                if tail
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                {
                    found.push("telegram_bot_token");
                    break;
                }
            }
        } else {
            i += 1;
        }
    }
    // JWT: три Base64URL-сегмента, начинающиеся с eyJ.
    if contains_prefixed_token(bytes, b"eyJ", 10, |b| {
        b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
    }) && contains_bytes(bytes, b"eyJ")
    {
        let mut dots = 0;
        let mut count = 0;
        for b in bytes.windows(3) {
            if b == b"eyJ" {
                count += 1;
            }
        }
        if count > 0 {
            let mut seg_len = 0;
            for b in bytes {
                if *b == b'.' {
                    dots += 1;
                    seg_len = 0;
                } else if is_token_char(*b) {
                    seg_len += 1;
                } else {
                    if dots >= 2 && seg_len >= 8 {
                        found.push("jwt");
                        break;
                    }
                    dots = 0;
                    seg_len = 0;
                }
            }
        }
    }
    // Присваивания паролей/секретов в строках.
    for line in bytes.split(|b| *b == b'\n') {
        if let Some(kind) = scan_assignment_line(line) {
            found.push(kind);
            break;
        }
    }
    if let Some(p) = passphrase {
        if !p.is_empty() && contains_bytes(bytes, p.as_bytes()) {
            found.push("group_passphrase");
        }
    }
    found
}

fn scan_assignment_line(line: &[u8]) -> Option<&'static str> {
    // Ищем ключевые слова и знак присваивания, затем достаточно длинное значение.
    let lower: Vec<u8> = line.iter().map(|b| b.to_ascii_lowercase()).collect();
    let keys: &[(&[u8], &'static str)] = &[
        (b"password", "password_assignment"),
        (b"passwd", "password_assignment"),
        (b"secret", "secret_assignment"),
        (b"token", "token_assignment"),
        (b"api_key", "api_key_assignment"),
        (b"api-key", "api_key_assignment"),
        (b"apikey", "api_key_assignment"),
    ];
    for (k, kind) in keys {
        let mut pos = 0usize;
        while pos + k.len() <= lower.len() {
            if &lower[pos..pos + k.len()] == *k {
                let mut j = pos + k.len();
                while j < lower.len()
                    && (lower[j] == b' '
                        || lower[j] == b'\t'
                        || lower[j] == b'"'
                        || lower[j] == b'\'')
                {
                    j += 1;
                }
                if j < lower.len() && (lower[j] == b':' || lower[j] == b'=') {
                    let mut v = j + 1;
                    while v < lower.len()
                        && (lower[v] == b' '
                            || lower[v] == b'\t'
                            || lower[v] == b'"'
                            || lower[v] == b'\'')
                    {
                        v += 1;
                    }
                    let mut end = v;
                    while end < lower.len() && is_token_char(lower[end]) {
                        end += 1;
                    }
                    if end - v >= 8 {
                        return Some(kind);
                    }
                }
                pos = j;
            } else {
                pos += 1;
            }
        }
    }
    None
}

/// Проверка байтов файла. Возвращает находки без значений секретов.
pub fn scan_file(path: &str, bytes: &[u8], passphrase: Option<&str>) -> Vec<SecretFinding> {
    scan_bytes(bytes, passphrase)
        .into_iter()
        .map(|kind| SecretFinding {
            path: path.to_string(),
            kind,
        })
        .collect()
}

/// Описание находок без содержимого: путь и тип.
pub fn describe_findings(path: &str, findings: &[SecretFinding]) -> String {
    let kinds: Vec<&str> = findings.iter().map(|f| f.kind).collect();
    format!("{}: {}", path, kinds.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_common_patterns_without_value() {
        let f = scan_file(
            "skills/x/SKILL.md",
            b"token = ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            None,
        );
        assert!(f.iter().any(|x| x.kind == "github_token"));
        let f = scan_file("memory/USER.md", b"my secret: supersecretvalue123", None);
        assert!(f.iter().any(|x| x.kind == "secret_assignment"));
        let f = scan_file("m.md", b"nothing here", None);
        assert!(f.is_empty());
        let f = scan_file("m.md", b"some passphrase-here", Some("passphrase-here"));
        assert!(f.iter().any(|x| x.kind == "group_passphrase"));
        let d = describe_findings("a", &f);
        assert!(!d.contains("passphrase-here"));
    }
}
