//! 多模型配额熔断器（docs/9 第 5 节）。
//!
//! 按模型维护 60 秒滑动窗口（RPM / TPM / 每分钟费用）与任务累计费用预算；
//! 首选模型超限时按顺序降级到备用模型，全部超限返回最后一个拒绝原因。
//! 所有时间点由调用方传入，便于确定性测试。

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

pub const QUOTA_WINDOW_SECS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelLimits {
    pub rpm: u32,
    pub tpm: u64,
    #[serde(default)]
    pub max_cost_micros_per_min: Option<u64>,
    #[serde(default)]
    pub max_cost_micros_total: Option<u64>,
}

impl ModelLimits {
    pub fn permissive() -> Self {
        Self {
            rpm: u32::MAX,
            tpm: u64::MAX / 2,
            max_cost_micros_per_min: None,
            max_cost_micros_total: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuotaDenied {
    RateLimited,
    TokensExceeded,
    CostBudgetExceeded,
}

struct UsageEvent {
    at: Instant,
    tokens: u64,
    cost_micros: u64,
}

pub struct ModelQuota {
    limits: ModelLimits,
    window: VecDeque<UsageEvent>,
    total_cost_micros: u64,
}

impl ModelQuota {
    pub fn new(limits: ModelLimits) -> Self {
        Self {
            limits,
            window: VecDeque::new(),
            total_cost_micros: 0,
        }
    }

    fn prune(&mut self, now: Instant) {
        let window = Duration::from_secs(QUOTA_WINDOW_SECS);
        while let Some(front) = self.window.front() {
            if now.saturating_duration_since(front.at) >= window {
                self.window.pop_front();
            } else {
                break;
            }
        }
    }

    /// 尝试为一次模型调用扣配额；失败时不消耗配额。
    pub fn try_acquire(
        &mut self,
        tokens: u64,
        cost_micros: u64,
        now: Instant,
    ) -> Result<(), QuotaDenied> {
        self.prune(now);
        if self.window.len() as u64 >= self.limits.rpm as u64 {
            return Err(QuotaDenied::RateLimited);
        }
        let used_tokens: u64 = self.window.iter().map(|event| event.tokens).sum();
        if used_tokens.saturating_add(tokens) > self.limits.tpm {
            return Err(QuotaDenied::TokensExceeded);
        }
        let used_cost: u64 = self.window.iter().map(|event| event.cost_micros).sum();
        if let Some(limit) = self.limits.max_cost_micros_per_min
            && used_cost.saturating_add(cost_micros) > limit
        {
            return Err(QuotaDenied::CostBudgetExceeded);
        }
        if let Some(limit) = self.limits.max_cost_micros_total
            && self.total_cost_micros.saturating_add(cost_micros) > limit
        {
            return Err(QuotaDenied::CostBudgetExceeded);
        }
        self.window.push_back(UsageEvent {
            at: now,
            tokens,
            cost_micros,
        });
        self.total_cost_micros = self.total_cost_micros.saturating_add(cost_micros);
        Ok(())
    }

    /// 当前窗口 (请求数, tokens, 费用) 与累计费用。
    pub fn snapshot(&mut self, now: Instant) -> (usize, u64, u64, u64) {
        self.prune(now);
        let requests = self.window.len();
        let tokens: u64 = self.window.iter().map(|event| event.tokens).sum();
        let cost: u64 = self.window.iter().map(|event| event.cost_micros).sum();
        (requests, tokens, cost, self.total_cost_micros)
    }
}

/// 按顺序尝试多个模型，实现配额超限时的降级路由。
pub struct ModelRouter {
    models: Vec<(String, ModelQuota)>,
}

impl ModelRouter {
    pub fn new(configs: impl IntoIterator<Item = (String, ModelLimits)>) -> Self {
        Self {
            models: configs
                .into_iter()
                .map(|(name, limits)| (name, ModelQuota::new(limits)))
                .collect(),
        }
    }

    pub fn model_names(&self) -> Vec<&str> {
        self.models.iter().map(|(name, _)| name.as_str()).collect()
    }

    /// 依次尝试模型；成功返回模型名，全部超限返回最后一个拒绝原因。
    pub fn try_acquire(
        &mut self,
        tokens: u64,
        cost_micros: u64,
        now: Instant,
    ) -> Result<String, QuotaDenied> {
        let mut last_error = QuotaDenied::RateLimited;
        for (name, quota) in &mut self.models {
            match quota.try_acquire(tokens, cost_micros, now) {
                Ok(()) => return Ok(name.clone()),
                Err(denied) => last_error = denied,
            }
        }
        Err(last_error)
    }

    pub fn snapshot(&mut self, name: &str, now: Instant) -> Option<(usize, u64, u64, u64)> {
        self.models
            .iter_mut()
            .find(|(model, _)| model == name)
            .map(|(_, quota)| quota.snapshot(now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(rpm: u32, tpm: u64) -> ModelLimits {
        ModelLimits {
            rpm,
            tpm,
            max_cost_micros_per_min: None,
            max_cost_micros_total: None,
        }
    }

    #[test]
    fn rpm_window_limits_and_rolls_over() {
        let start = Instant::now();
        let mut quota = ModelQuota::new(limits(2, 1_000_000));
        assert!(quota.try_acquire(10, 0, start).is_ok());
        assert!(quota.try_acquire(10, 0, start).is_ok());
        assert_eq!(
            quota.try_acquire(10, 0, start),
            Err(QuotaDenied::RateLimited)
        );
        let later = start + Duration::from_secs(QUOTA_WINDOW_SECS + 1);
        assert!(quota.try_acquire(10, 0, later).is_ok(), "窗口滚动后恢复");
    }

    #[test]
    fn token_budget_is_enforced() {
        let start = Instant::now();
        let mut quota = ModelQuota::new(limits(100, 1000));
        assert!(quota.try_acquire(700, 0, start).is_ok());
        assert_eq!(
            quota.try_acquire(400, 0, start),
            Err(QuotaDenied::TokensExceeded)
        );
        assert!(quota.try_acquire(300, 0, start).is_ok());
    }

    #[test]
    fn cost_budgets_per_minute_and_total() {
        let start = Instant::now();
        let mut quota = ModelQuota::new(ModelLimits {
            rpm: 100,
            tpm: 1_000_000,
            max_cost_micros_per_min: Some(100),
            max_cost_micros_total: Some(150),
        });
        assert!(quota.try_acquire(1, 80, start).is_ok());
        assert_eq!(
            quota.try_acquire(1, 30, start),
            Err(QuotaDenied::CostBudgetExceeded)
        );
        let later = start + Duration::from_secs(QUOTA_WINDOW_SECS + 1);
        assert!(quota.try_acquire(1, 30, later).is_ok());
        assert_eq!(
            quota.try_acquire(1, 50, later),
            Err(QuotaDenied::CostBudgetExceeded),
            "累计费用预算触顶"
        );
    }

    #[test]
    fn router_falls_back_to_next_model() {
        let start = Instant::now();
        let mut router = ModelRouter::new(vec![
            ("primary".to_string(), limits(1, 1_000_000)),
            ("backup".to_string(), limits(2, 1_000_000)),
        ]);
        assert_eq!(router.try_acquire(10, 0, start).unwrap(), "primary");
        assert_eq!(router.try_acquire(10, 0, start).unwrap(), "backup");
        assert_eq!(router.try_acquire(10, 0, start).unwrap(), "backup");
        assert_eq!(
            router.try_acquire(10, 0, start),
            Err(QuotaDenied::RateLimited)
        );
        assert_eq!(router.model_names(), vec!["primary", "backup"]);
        assert_eq!(router.snapshot("backup", start).unwrap().0, 2);
    }
}
