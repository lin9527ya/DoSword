//! 信道节拍与分片计划：抖动、加权路由轮转、按目标体积分布自适应分片。
//!
//! 全部为确定性函数（显式 `seed` 的 xorshift64*），便于复现实验与测试。

use serde::{Deserialize, Serialize};

use super::{RouteProfile, TrafficProfile};

pub const DEFAULT_JITTER_MIN_MS: u64 = 50;
pub const DEFAULT_JITTER_MAX_MS: u64 = 750;
pub const MIN_CHUNK_BYTES: usize = 512;
pub const MAX_CHUNK_BYTES: usize = 64 * 1024;
pub const DEFAULT_CHUNK_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JitterMode {
    Uniform,
    Poisson,
}

#[derive(Debug, Clone)]
pub struct ShapeConfig {
    pub seed: u64,
    pub jitter_min_ms: u64,
    pub jitter_max_ms: u64,
    pub jitter_mode: JitterMode,
}

impl ShapeConfig {
    /// 从画像的 HAR 耗时分布派生抖动区间（缺失时用保守默认值）。
    pub fn for_profile(profile: &TrafficProfile, seed: u64) -> Self {
        let (min, max) = match &profile.timing_ms {
            Some(timing) => {
                let min = timing.p50.clamp(10, 5_000);
                let max = timing.p95.clamp(min, 30_000);
                (min, max)
            }
            None => (DEFAULT_JITTER_MIN_MS, DEFAULT_JITTER_MAX_MS),
        };
        Self {
            seed,
            jitter_min_ms: min,
            jitter_max_ms: max,
            jitter_mode: JitterMode::Poisson,
        }
    }
}

pub struct Rng64 {
    state: u64,
}

impl Rng64 {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut value = self.state;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.state = value;
        value
    }

    fn next_unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChunkSpan {
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybackPlan {
    pub route: Option<RouteProfile>,
    pub delay_ms: u64,
    pub chunk_size: usize,
    pub chunks: Vec<ChunkSpan>,
    pub total_bytes: u64,
}

/// 下一次请求前的抖动延迟（毫秒），落在 `[jitter_min_ms, jitter_max_ms]` 内。
pub fn next_delay_ms(rng: &mut Rng64, config: &ShapeConfig) -> u64 {
    let min = config.jitter_min_ms.min(config.jitter_max_ms);
    let max = config.jitter_max_ms.max(config.jitter_min_ms);
    if max == min {
        return min;
    }
    match config.jitter_mode {
        JitterMode::Uniform => {
            let span = max - min + 1;
            let step = (rng.next_unit() * span as f64).floor() as u64;
            min + step.min(span - 1)
        }
        JitterMode::Poisson => {
            let mean = ((min + max) as f64 / 2.0).max(1.0);
            let unit = rng.next_unit().clamp(1e-9, 1.0 - 1e-9);
            let sample = -mean * (1.0 - unit).ln();
            (sample.round() as u64).clamp(min, max)
        }
    }
}

/// 按权重随机选一条合法路由（同一 seed 下可复现）。
pub fn pick_route<'a>(rng: &mut Rng64, routes: &'a [RouteProfile]) -> Option<&'a RouteProfile> {
    if routes.is_empty() {
        return None;
    }
    let total: u64 = routes.iter().map(|route| route.weight.max(1) as u64).sum();
    if total == 0 {
        return routes.first();
    }
    let mut point = (rng.next_unit() * total as f64).floor() as u64;
    for route in routes {
        let weight = route.weight.max(1) as u64;
        if point < weight {
            return Some(route);
        }
        point -= weight;
    }
    routes.last()
}

/// 从画像体积分布推导单包上限（clamp 到 512 B ～ 64 KiB）。
pub fn adaptive_chunk_size(profile: &TrafficProfile) -> usize {
    let p95 = profile
        .request_sizes
        .as_ref()
        .map(|dist| dist.p95)
        .filter(|value| *value > 0)
        .or_else(|| {
            profile
                .response_sizes
                .as_ref()
                .map(|dist| dist.p95)
                .filter(|value| *value > 0)
        });
    match p95 {
        Some(value) => (value as usize).clamp(MIN_CHUNK_BYTES, MAX_CHUNK_BYTES),
        None => DEFAULT_CHUNK_BYTES,
    }
}

/// 把 `total_bytes` 切成不超过 `chunk_size` 的有序分片（空载荷返回空列表）。
pub fn chunk_plan(total_bytes: u64, chunk_size: usize) -> Vec<ChunkSpan> {
    let size = chunk_size.max(1) as u64;
    let mut chunks = Vec::new();
    let mut offset = 0u64;
    while offset < total_bytes {
        let length = (total_bytes - offset).min(size);
        chunks.push(ChunkSpan { offset, length });
        offset += length;
    }
    chunks
}

/// 生成一次拟态发送计划：路由、抖动延迟、分片。
pub fn plan_for_profile(
    profile: &TrafficProfile,
    body_size: u64,
    config: &ShapeConfig,
) -> PlaybackPlan {
    let mut rng = Rng64::new(config.seed);
    let delay_ms = next_delay_ms(&mut rng, config);
    let route = pick_route(&mut rng, &profile.routes).cloned();
    let chunk_size = adaptive_chunk_size(profile);
    let chunks = chunk_plan(body_size, chunk_size);
    PlaybackPlan {
        route,
        delay_ms,
        chunk_size,
        chunks,
        total_bytes: body_size,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mimicry::{PROFILE_SCHEMA_VERSION, SizeDistribution};

    fn route(method: &str, path: &str, weight: u32) -> RouteProfile {
        RouteProfile {
            method: method.to_string(),
            path: path.to_string(),
            weight,
            request_content_types: vec![],
            response_content_types: vec![],
            avg_request_bytes: 0,
            avg_response_bytes: 0,
        }
    }

    fn profile_with(
        sizes: Option<SizeDistribution>,
        timing: Option<SizeDistribution>,
    ) -> TrafficProfile {
        TrafficProfile {
            schema_version: PROFILE_SCHEMA_VERSION,
            source: "har".into(),
            host: None,
            http_versions: vec![],
            user_agent: None,
            header_order: vec![],
            default_headers: vec![],
            request_content_types: vec![],
            response_content_types: vec![],
            request_sizes: sizes,
            response_sizes: None,
            timing_ms: timing,
            routes: vec![route("GET", "/api/a", 3), route("POST", "/api/b", 1)],
            notes: vec![],
        }
    }

    #[test]
    fn jitter_is_bounded_and_deterministic() {
        let mut first = Rng64::new(42);
        let mut second = Rng64::new(42);
        let config = ShapeConfig {
            seed: 42,
            jitter_min_ms: 100,
            jitter_max_ms: 200,
            jitter_mode: JitterMode::Uniform,
        };
        for _ in 0..1000 {
            let a = next_delay_ms(&mut first, &config);
            let b = next_delay_ms(&mut second, &config);
            assert_eq!(a, b, "同 seed 应可复现");
            assert!((100..=200).contains(&a), "延迟越界：{a}");
        }
    }

    #[test]
    fn poisson_jitter_stays_in_bounds() {
        let config = ShapeConfig {
            seed: 7,
            jitter_min_ms: 50,
            jitter_max_ms: 750,
            jitter_mode: JitterMode::Poisson,
        };
        let mut rng = Rng64::new(7);
        let mut sum = 0u64;
        for _ in 0..2000 {
            let delay = next_delay_ms(&mut rng, &config);
            assert!((50..=750).contains(&delay), "延迟越界：{delay}");
            sum += delay;
        }
        let mean = sum / 2000;
        assert!((200..=650).contains(&mean), "泊松均值异常：{mean}");
    }

    #[test]
    fn weighted_route_rotation_respects_weights() {
        let routes = vec![route("GET", "/api/a", 3), route("POST", "/api/b", 1)];
        let mut rng = Rng64::new(99);
        let mut a = 0u32;
        let mut b = 0u32;
        for _ in 0..4000 {
            match pick_route(&mut rng, &routes).unwrap().path.as_str() {
                "/api/a" => a += 1,
                _ => b += 1,
            }
        }
        assert!(a > b, "高权重路由应更常被选中");
        let ratio = a as f64 / b as f64;
        assert!((2.2..=4.0).contains(&ratio), "权重比例异常：{ratio}");
    }

    #[test]
    fn chunk_plan_covers_every_byte_exactly() {
        assert!(chunk_plan(0, 512).is_empty());
        let single = chunk_plan(100, 512);
        assert_eq!(
            single,
            vec![ChunkSpan {
                offset: 0,
                length: 100
            }]
        );
        let exact = chunk_plan(1024, 512);
        assert_eq!(exact.len(), 2);
        assert_eq!(exact.iter().map(|c| c.length).sum::<u64>(), 1024);
        let odd = chunk_plan(1025, 512);
        assert_eq!(odd.len(), 3);
        assert_eq!(odd.last().unwrap().length, 1);
        let mut offset = 0;
        for chunk in &odd {
            assert_eq!(chunk.offset, offset);
            offset += chunk.length;
        }
        assert_eq!(offset, 1025);
    }

    #[test]
    fn chunk_plan_randomized_round_trip_loses_nothing() {
        let mut rng = Rng64::new(2024);
        for _ in 0..300 {
            let total = rng.next_u64() % 200_000;
            let chunk_size = (rng.next_u64() % 65_536) as usize + 1;
            let plan = chunk_plan(total, chunk_size);
            assert_eq!(
                plan.iter().map(|chunk| chunk.length).sum::<u64>(),
                total,
                "分片总长度必须等于载荷长度"
            );
            let mut offset = 0u64;
            for chunk in &plan {
                assert_eq!(chunk.offset, offset, "分片必须连续无空洞");
                assert!(chunk.length > 0);
                assert!(chunk.length as usize <= chunk_size);
                offset += chunk.length;
            }
            assert_eq!(offset, total);
        }
    }

    #[test]
    fn adaptive_chunk_size_uses_profile_p95_with_clamps() {
        let small = profile_with(
            Some(SizeDistribution {
                count: 10,
                min: 10,
                p50: 100,
                p95: 300,
                max: 400,
                mean: 150,
            }),
            None,
        );
        assert_eq!(adaptive_chunk_size(&small), MIN_CHUNK_BYTES);
        let medium = profile_with(
            Some(SizeDistribution {
                count: 10,
                min: 10,
                p50: 100,
                p95: 4096,
                max: 8192,
                mean: 2000,
            }),
            None,
        );
        assert_eq!(adaptive_chunk_size(&medium), 4096);
        let huge = profile_with(
            Some(SizeDistribution {
                count: 10,
                min: 10,
                p50: 100,
                p95: 10 * 1024 * 1024,
                max: 20 * 1024 * 1024,
                mean: 1024,
            }),
            None,
        );
        assert_eq!(adaptive_chunk_size(&huge), MAX_CHUNK_BYTES);
    }

    #[test]
    fn plan_for_profile_combines_jitter_route_and_chunks() {
        let profile = profile_with(
            Some(SizeDistribution {
                count: 3,
                min: 0,
                p50: 100,
                p95: 1024,
                max: 2048,
                mean: 800,
            }),
            Some(SizeDistribution {
                count: 3,
                min: 50,
                p50: 80,
                p95: 200,
                max: 300,
                mean: 120,
            }),
        );
        let config = ShapeConfig::for_profile(&profile, 1234);
        assert_eq!(config.jitter_min_ms, 80);
        assert_eq!(config.jitter_max_ms, 200);
        let plan = plan_for_profile(&profile, 3000, &config);
        assert!(plan.route.is_some());
        assert!((80..=200).contains(&plan.delay_ms));
        assert_eq!(plan.chunk_size, 1024);
        assert_eq!(plan.chunks.len(), 3);
        assert_eq!(
            plan.chunks.iter().map(|chunk| chunk.length).sum::<u64>(),
            3000
        );
    }
}
