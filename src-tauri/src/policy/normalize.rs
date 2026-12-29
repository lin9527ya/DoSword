//! 参数规范化与摘要：策略求值前的确定性预处理。
//!
//! - 路径：百分号解码、反斜杠归一、消解 `.` / `..`、合并重复分隔符；
//! - SQL：多语句一律按写处理，`SELECT/SHOW/EXPLAIN/DESCRIBE/DESC/PRAGMA` 视为只读；
//! - 目标主机：从 url / target_host 提取并小写化，CIDR 用 ipnet 判定；
//! - 摘要：canonical JSON（对象键排序）后 SHA-256，审批票据与账本都绑定它。

use serde_json::Value;
use sha2::{Digest, Sha256};

/// 规范化请求得到的事实集合。
#[derive(Debug, Clone)]
pub struct NormalizedFacts {
    /// 路径 / SQL 已规范化的参数（用于摘要与以后传给原语层）。
    pub params: Value,
    /// sha256(canonical_json(params))。
    pub params_digest: String,
    /// 所有路径字段的规范化结果（已小写，供前缀匹配）。
    pub paths: Vec<String>,
    /// SQL 是否为写操作（无 SQL 字段时为 None）。
    pub sql_write: Option<bool>,
    /// 首个目标主机（小写，无方括号；兼容既有规则）。
    pub target_host: Option<String>,
    /// 所有目标主机（url / target_host / targets[].host），供规则逐项匹配。
    pub target_hosts: Vec<String>,
}

/// 十六进制 SHA-256。
pub fn sha256_hex(input: &str) -> String {
    sha256_hex_bytes(input.as_bytes())
}

/// 字节流十六进制 SHA-256（文件内容 / 请求体摘要）。
pub fn sha256_hex_bytes(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let bytes = hasher.finalize();
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// 键排序的紧凑 JSON（摘要与审批绑定用）。
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|key| {
                    let encoded_key = serde_json::to_string(key).unwrap_or_default();
                    format!("{encoded_key}:{}", canonical_json(&map[key]))
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// 百分号解码（只解码 `%XX`，其余字节原样保留）。
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            out.push(high * 16 + low);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 规范化远端路径：百分号解码、反斜杠转 `/`、消解 `.` 与 `..`。
pub fn normalize_path(raw: &str) -> String {
    let decoded = percent_decode(raw.trim());
    let replaced = decoded.replace('\\', "/");
    let absolute = replaced.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for segment in replaced.split('/') {
        match segment {
            "" | "." => {}
            ".." => match stack.last().copied() {
                Some(last) if last != ".." => {
                    stack.pop();
                }
                Some(_) => {
                    if !absolute {
                        stack.push("..");
                    }
                }
                None => {
                    if !absolute {
                        stack.push("..");
                    }
                }
            },
            other => stack.push(other),
        }
    }
    let joined = stack.join("/");
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}

/// SQL 读写分类（多语句一律按写处理）。
pub fn sql_is_write(sql: &str) -> bool {
    let trimmed = sql.trim_start();
    let lowered = trimmed.to_ascii_lowercase();
    let without_trailing = lowered.trim_end().trim_end_matches(';');
    if without_trailing.contains(';') {
        return true;
    }
    const READ_PREFIXES: [&str; 6] = ["select", "show", "explain", "describe", "desc", "pragma"];
    !READ_PREFIXES
        .iter()
        .any(|prefix| without_trailing.starts_with(prefix))
}

/// 目标主机是否落在任一无类别 CIDR 内（仅对字面 IP 生效）。
pub fn host_in_cidrs(host: &str, cidrs: &[String]) -> bool {
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        return false;
    };
    cidrs
        .iter()
        .filter_map(|cidr| cidr.parse::<ipnet::IpNet>().ok())
        .any(|network| network.contains(&ip))
}

fn is_path_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "path"
            | "from"
            | "to"
            | "remote_path"
            | "remotepath"
            | "install_dir"
            | "installdir"
            | "script_filename"
            | "scriptfilename"
            | "root"
    )
}

fn normalize_value(value: &Value, paths: &mut Vec<String>, sql_write: &mut Option<bool>) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, item) in map {
                if let Some(raw) = item.as_str() {
                    if is_path_key(key) {
                        let normalized = normalize_path(raw);
                        paths.push(normalized.to_ascii_lowercase());
                        out.insert(key.clone(), Value::String(normalized));
                        continue;
                    }
                    if key.eq_ignore_ascii_case("sql") {
                        *sql_write = Some(sql_is_write(raw));
                        out.insert(key.clone(), Value::String(raw.trim().to_string()));
                        continue;
                    }
                }
                out.insert(key.clone(), normalize_value(item, paths, sql_write));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| normalize_value(item, paths, sql_write))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn push_host(out: &mut Vec<String>, host: &str) {
    let normalized = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if !normalized.is_empty() && !out.contains(&normalized) {
        out.push(normalized);
    }
}

fn extract_target_hosts(params: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(url) = params.get("url").and_then(Value::as_str)
        && let Ok(parsed) = url::Url::parse(url)
        && let Some(host) = parsed.host_str()
    {
        push_host(&mut out, host);
    }
    if let Some(host) = params.get("target_host").and_then(Value::as_str) {
        push_host(&mut out, host);
    }
    if let Some(targets) = params.get("targets").and_then(Value::as_array) {
        for item in targets {
            if let Some(host) = item.get("host").and_then(Value::as_str) {
                push_host(&mut out, host);
            } else if let Some(url) = item.get("url").and_then(Value::as_str)
                && let Ok(parsed) = url::Url::parse(url)
                && let Some(host) = parsed.host_str()
            {
                push_host(&mut out, host);
            }
        }
    }
    out
}

/// 规范化整份参数并计算摘要。
pub fn normalize_request(params: &Value) -> NormalizedFacts {
    let mut paths = Vec::new();
    let mut sql_write = None;
    let normalized = normalize_value(params, &mut paths, &mut sql_write);
    let target_hosts = extract_target_hosts(&normalized);
    let target_host = target_hosts.first().cloned();
    let params_digest = sha256_hex(&canonical_json(&normalized));
    NormalizedFacts {
        params: normalized,
        params_digest,
        paths,
        sql_write,
        target_host,
        target_hosts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn path_normalization_handles_dotdot_and_encoding() {
        assert_eq!(
            normalize_path("/etc/./%73hadow"),
            "/etc/shadow",
            "百分号解码 + 消解 ."
        );
        assert_eq!(normalize_path("/var/log/../etc//shadow"), "/var/etc/shadow");
        assert_eq!(
            normalize_path("C:\\Windows\\..\\System32\\drivers\\etc\\hosts"),
            "C:/System32/drivers/etc/hosts"
        );
        assert_eq!(normalize_path("/../../etc/passwd"), "/etc/passwd");
        assert_eq!(normalize_path("a/../../b"), "../b");
    }

    #[test]
    fn sql_classifier_matches_existing_mcp_semantics() {
        for sql in [
            "SELECT * FROM users",
            "  select 1",
            "SHOW TABLES",
            "EXPLAIN SELECT 1",
            "DESCRIBE users",
            "PRAGMA table_info(x);",
        ] {
            assert!(!sql_is_write(sql), "{sql} 应为只读");
        }
        for sql in [
            "DELETE FROM users",
            "UPDATE users SET a=1",
            "SELECT 1; DROP TABLE users",
            "WITH x AS (SELECT 1) SELECT * FROM x",
            "INSERT INTO t VALUES (1)",
        ] {
            assert!(sql_is_write(sql), "{sql} 应为写");
        }
    }

    #[test]
    fn digest_is_key_order_independent_and_path_normalized() {
        let a = normalize_request(&json!({"path": "/etc/./shadow", "b": 1, "a": 2}));
        let b = normalize_request(&json!({"a": 2, "b": 1, "path": "/etc/shadow"}));
        assert_eq!(a.params_digest, b.params_digest);
        assert_eq!(a.paths, vec!["/etc/shadow".to_string()]);
        assert_eq!(a.paths, b.paths);
    }

    #[test]
    fn digest_changes_when_params_change() {
        let a = normalize_request(&json!({"path": "/tmp/a", "size": 1}));
        let b = normalize_request(&json!({"path": "/tmp/a", "size": 2}));
        assert_ne!(a.params_digest, b.params_digest);
    }

    #[test]
    fn sql_write_fact_and_target_host_are_extracted() {
        let facts = normalize_request(&json!({
            "sql": "DELETE FROM users",
            "url": "http://169.254.169.254/latest/meta-data/"
        }));
        assert_eq!(facts.sql_write, Some(true));
        assert_eq!(facts.target_host.as_deref(), Some("169.254.169.254"));
        assert!(host_in_cidrs(
            "169.254.169.254",
            &["169.254.0.0/16".to_string()]
        ));
        assert!(!host_in_cidrs("10.0.0.1", &["169.254.0.0/16".to_string()]));
    }
}
