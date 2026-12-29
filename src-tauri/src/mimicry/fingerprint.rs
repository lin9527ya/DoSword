//! 传输层指纹基线（Chrome）与当前栈能力报告。
//!
//! P4 是可行性 spike：先把「要对齐什么」写成可序列化的基线规格，并把当前
//! `reqwest + rustls` 栈的真实能力如实标注（不能控制 TLS ClientHello 扩展序 /
//! GREASE 与 HTTP/2 SETTINGS 帧序）。候选指纹栈需要外部 C 构建链才能评估，
//! 这里只记录 spike 结论，不伪造「已通过 JA3/JA4 校验」。

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsClientHelloSpec {
    pub tls_versions: Vec<&'static str>,
    pub alpn: Vec<&'static str>,
    pub groups: Vec<&'static str>,
    pub grease: bool,
    pub notes: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Http2Fingerprint {
    /// (SETTINGS 名称, 值)，顺序即发送顺序。
    pub settings: Vec<(&'static str, u32)>,
    pub initial_window_update: u32,
    pub pseudo_header_order: Vec<&'static str>,
    pub header_order: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserFingerprint {
    pub name: &'static str,
    pub tls_client_hello: TlsClientHelloSpec,
    pub http2: Http2Fingerprint,
    pub notes: &'static str,
}

/// Chrome 基线规格（用于后续指纹对照测试的期望值；版本差异需按目标版本更新）。
pub fn chrome_baseline() -> BrowserFingerprint {
    BrowserFingerprint {
        name: "chrome-baseline",
        tls_client_hello: TlsClientHelloSpec {
            tls_versions: vec!["TLS 1.3", "TLS 1.2"],
            alpn: vec!["h2", "http/1.1"],
            groups: vec!["GREASE", "X25519", "P-256", "P-384"],
            grease: true,
            notes: "Cipher Suite 顺序、扩展顺序/乱序与 GREASE 值需按目标 Chrome 版本对齐；\
                    当前 reqwest+rustls 栈不能控制这些字段。",
        },
        http2: Http2Fingerprint {
            settings: vec![
                ("HEADER_TABLE_SIZE", 65_536),
                ("ENABLE_PUSH", 0),
                ("INITIAL_WINDOW_SIZE", 6_291_456),
                ("MAX_HEADER_LIST_SIZE", 262_144),
            ],
            initial_window_update: 15_663_105,
            pseudo_header_order: vec![":method", ":authority", ":scheme", ":path"],
            header_order: vec![
                "sec-ch-ua",
                "sec-ch-ua-mobile",
                "sec-ch-ua-platform",
                "upgrade-insecure-requests",
                "user-agent",
                "accept",
                "sec-fetch-site",
                "sec-fetch-mode",
                "sec-fetch-user",
                "sec-fetch-dest",
                "referer",
                "accept-encoding",
                "accept-language",
            ],
        },
        notes: "基线值来自公开的 Chrome HTTP/2 行为；验收时需用抓包工具对同一版本做 JA3/JA4 与帧序比对。",
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateStack {
    pub name: &'static str,
    pub crate_name: &'static str,
    pub build_requirements: Vec<&'static str>,
    /// current / candidate_needs_build_chain / unavailable
    pub status: &'static str,
    pub notes: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FingerprintStatus {
    pub current_transport: &'static str,
    pub ja3_ja4_control: bool,
    pub http2_settings_control: bool,
    pub http3: bool,
    pub parity_verified: bool,
    pub baseline: BrowserFingerprint,
    pub candidates: Vec<CandidateStack>,
    pub verdict: &'static str,
}

/// 当前传输栈的指纹能力报告（P4 spike 结论）。
pub fn status() -> FingerprintStatus {
    FingerprintStatus {
        current_transport: "reqwest 0.12 + rustls-tls (blocking)",
        ja3_ja4_control: false,
        http2_settings_control: false,
        http3: false,
        parity_verified: false,
        baseline: chrome_baseline(),
        candidates: vec![
            CandidateStack {
                name: "wreq",
                crate_name: "wreq 6.0.0-rc.31",
                build_requirements: vec!["BoringSSL (btls)", "cmake", "ninja", "C/C++ 工具链"],
                status: "candidate_needs_build_chain",
                notes: "提供 TLS/HTTP2 指纹仿真；本轮验证环境缺 cmake/ninja，尚未编译验证，\
                        引入前需确认三平台交叉编译与产物体积。",
            },
            CandidateStack {
                name: "impit",
                crate_name: "impit 0.1.0",
                build_requirements: vec![],
                status: "unavailable",
                notes: "crates.io 上当前为 0.1.0 占位包（Parking space），无可用实现。",
            },
            CandidateStack {
                name: "boring + h2 + quinn",
                crate_name: "boring / h2 / quinn",
                build_requirements: vec!["BoringSSL", "cmake", "ninja"],
                status: "candidate_needs_build_chain",
                notes: "手工控制 ClientHello 与 HTTP/2 帧序；HTTP/3 由 quinn 提供。",
            },
            CandidateStack {
                name: "reqwest + rustls",
                crate_name: "reqwest 0.12 / rustls",
                build_requirements: vec![],
                status: "current",
                notes: "无法控制 ClientHello 扩展顺序/GREASE 与 HTTP/2 SETTINGS/伪头部顺序。",
            },
        ],
        verdict: "P4 spike 结论：当前 reqwest+rustls 栈不满足 Chrome JA3/JA4 与 HTTP/2 帧序验收；\
                  纯 Rust 可行路线需要 BoringSSL 构建链（wreq 或 boring+h2+quinn）。\
                  补齐 cmake/ninja 并跑通指纹对照测试前，不按 docs/13 §1.1 触发 Go 复评。",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_baseline_has_expected_h2_order_and_settings() {
        let baseline = chrome_baseline();
        assert_eq!(
            baseline.http2.pseudo_header_order,
            vec![":method", ":authority", ":scheme", ":path"]
        );
        assert!(
            baseline
                .http2
                .settings
                .contains(&("HEADER_TABLE_SIZE", 65_536))
        );
        assert!(
            baseline
                .http2
                .settings
                .contains(&("INITIAL_WINDOW_SIZE", 6_291_456))
        );
        assert!(baseline.http2.header_order.contains(&"user-agent"));
        assert!(baseline.tls_client_hello.grease);
    }

    #[test]
    fn capability_report_never_claims_unverified_parity() {
        let status = status();
        assert!(!status.parity_verified);
        assert!(!status.ja3_ja4_control);
        assert!(!status.http2_settings_control);
        assert!(status.candidates.iter().any(|c| c.name == "wreq"));
        assert!(status.verdict.contains("复评"));
    }
}
