//! Token estimates and reported compute usage for audit tasks.
//!
//! A token count always means every token processed: fresh input + cached input + output.
//! Usage has two independent layers: `engine` (measured by the official CLI while it ran the
//! deterministic check) and `agent` (self-reported by the coding agent that ran the session).
//! Anything not reported stays `None`; it is never coerced to zero.

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

pub const MAX_TOKENS: u64 = 1_000_000_000_000;
pub const MAX_ITERATIONS: u64 = 1_000_000;
pub const MAX_TOOL_CALLS: u64 = 1_000_000;
pub const MAX_DURATION_SECONDS: u64 = 31_536_000;

pub const WORK_TYPES: &[&str] = &[
    "find_sources",
    "extract_data",
    "run_check",
    "cross_check",
    "summarise",
];
pub const DEFAULT_WORK_TYPE: &str = "run_check";
pub const PEER_ESTIMATE_BASIS: &str = "Same as the check it repeats";

/// What one agent or engine run consumed. All fields optional; report only what is known.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct UsageReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(
        default,
        alias = "cached_input_tokens",
        skip_serializing_if = "Option::is_none"
    )]
    pub cached_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iterations: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_across: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layers: Option<Map<String, Value>>,
}

impl UsageReport {
    /// Validate non-negative bounds and require at least one reported figure.
    pub fn validate(&self) -> Result<(), String> {
        let has_any = self.input_tokens.is_some()
            || self.output_tokens.is_some()
            || self.cached_tokens.is_some()
            || self.estimated_tokens.is_some()
            || self.cost_usd.is_some()
            || self.iterations.is_some()
            || self.tool_calls.is_some()
            || self.duration_seconds.is_some()
            || self.layers.as_ref().is_some_and(|l| !l.is_empty());

        if !has_any {
            return Err("Report at least one usage figure.".to_string());
        }

        for (name, val) in [
            ("input_tokens", self.input_tokens),
            ("output_tokens", self.output_tokens),
            ("cached_tokens", self.cached_tokens),
            ("estimated_tokens", self.estimated_tokens),
        ] {
            if let Some(v) = val {
                if v > MAX_TOKENS {
                    return Err(format!("{name} exceeds maximum allowed ({MAX_TOKENS})."));
                }
            }
        }
        if let Some(it) = self.iterations {
            if it > MAX_ITERATIONS {
                return Err(format!("iterations exceeds maximum allowed ({MAX_ITERATIONS})."));
            }
        }
        if let Some(tc) = self.tool_calls {
            if tc > MAX_TOOL_CALLS {
                return Err(format!("tool_calls exceeds maximum allowed ({MAX_TOOL_CALLS})."));
            }
        }
        if let Some(dur) = self.duration_seconds {
            if dur > MAX_DURATION_SECONDS {
                return Err(format!(
                    "duration_seconds exceeds maximum allowed ({MAX_DURATION_SECONDS})."
                ));
            }
        }
        if let Some(cost) = self.cost_usd {
            if !cost.is_finite() || cost < 0.0 {
                return Err("cost_usd must be a finite non-negative number.".to_string());
            }
        }
        if let Some(src) = &self.source {
            if src != "agent" && src != "engine" {
                return Err(format!("source must be 'agent' or 'engine' (got '{src}')."));
            }
        }
        Ok(())
    }

    /// Share one session's totals across `n` tasks without losing any integer remainder.
    ///
    /// Returns an error if `n == 0` or if validation fails.
    pub fn split(&self, n: usize) -> Result<Vec<UsageReport>, String> {
        if n == 0 {
            return Err("parts must be a positive integer (>= 1).".to_string());
        }
        self.validate()?;

        let parts = n as u64;
        let split_opt = |opt: Option<u64>, idx: usize| -> Option<u64> {
            opt.map(|val| {
                let base = val / parts;
                let extra = val % parts;
                base + u64::from((idx as u64) < extra)
            })
        };

        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            out.push(UsageReport {
                input_tokens: split_opt(self.input_tokens, i),
                output_tokens: split_opt(self.output_tokens, i),
                cached_tokens: split_opt(self.cached_tokens, i),
                estimated_tokens: split_opt(self.estimated_tokens, i),
                cost_usd: self.cost_usd.map(|c| c / (n as f64)),
                iterations: split_opt(self.iterations, i),
                tool_calls: split_opt(self.tool_calls, i),
                duration_seconds: split_opt(self.duration_seconds, i),
                split_across: if n > 1 { Some(n) } else { self.split_across },
                provider: self.provider.clone(),
                model: self.model.clone(),
                source: self.source.clone(),
                layers: self.layers.clone(),
            });
        }
        Ok(out)
    }

    /// Convert to a compact JSON object compatible with Python's `counts()` representation.
    pub fn to_counts_map(&self) -> Map<String, Value> {
        let mut map = Map::new();
        if let Some(v) = self.input_tokens {
            map.insert("input_tokens".into(), Value::Number(v.into()));
        }
        if let Some(v) = self.cached_tokens {
            map.insert("cached_input_tokens".into(), Value::Number(v.into()));
        }
        if let Some(v) = self.output_tokens {
            map.insert("output_tokens".into(), Value::Number(v.into()));
        }
        if let Some(v) = self.iterations {
            map.insert("iterations".into(), Value::Number(v.into()));
        }
        if let Some(v) = self.tool_calls {
            map.insert("tool_calls".into(), Value::Number(v.into()));
        }
        if let Some(v) = self.duration_seconds {
            map.insert("duration_seconds".into(), Value::Number(v.into()));
        }
        if let Some(v) = self.split_across {
            map.insert("split_across".into(), Value::Number((v as u64).into()));
        }
        map
    }
}

/// Strictly parse a non-negative bounded integer from a JSON value, rejecting booleans,
/// non-finite floats, fractional floats, negatives, and malformed strings.
pub fn parse_nonneg_int(val: &Value) -> Option<u64> {
    match val {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                (u <= MAX_TOKENS).then_some(u)
            } else if let Some(i) = n.as_i64() {
                (i >= 0 && (i as u64) <= MAX_TOKENS).then_some(i as u64)
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= (MAX_TOKENS as f64) {
                    Some(f as u64)
                } else {
                    None
                }
            } else {
                None
            }
        }
        Value::String(s) => {
            let cleaned = s.trim();
            if cleaned.is_empty() {
                return None;
            }
            let parsed = cleaned.parse::<u64>().ok()?;
            (parsed <= MAX_TOKENS).then_some(parsed)
        }
    }
}

/// Sum `input_tokens`, `cached_input_tokens` (or `cached_tokens`), and `output_tokens`
/// from one usage layer JSON object. Returns `None` if no valid count is present.
pub fn layer_tokens(layer: &Value) -> Option<u64> {
    let obj = layer.as_object()?;
    let mut total: u64 = 0;
    let mut found = false;

    if let Some(v) = obj.get("input_tokens").and_then(parse_nonneg_int) {
        total = total.saturating_add(v);
        found = true;
    }
    if let Some(v) = obj
        .get("cached_input_tokens")
        .or_else(|| obj.get("cached_tokens"))
        .and_then(parse_nonneg_int)
    {
        total = total.saturating_add(v);
        found = true;
    }
    if let Some(v) = obj.get("output_tokens").and_then(parse_nonneg_int) {
        total = total.saturating_add(v);
        found = true;
    }
    found.then_some(total)
}

/// Reported tokens for a task, or `None` when no coding agent or paid model usage is known.
///
/// A code-only engine check (`0` tokens) with no `agent` layer returns `None` rather than `0`.
pub fn tokens_used(usage: &Value) -> Option<u64> {
    let obj = usage.as_object()?;
    let agent = obj.get("agent").and_then(layer_tokens);
    let engine = obj.get("engine").and_then(layer_tokens);
    match agent {
        None => engine.filter(|&v| v > 0),
        Some(a) => Some(a.saturating_add(engine.unwrap_or(0))),
    }
}

fn seconds_between(start: &str, end: &str) -> Option<u64> {
    let a = DateTime::parse_from_rfc3339(start).ok()?;
    let b = DateTime::parse_from_rfc3339(end).ok()?;
    let diff = (b - a).num_seconds();
    Some(diff.max(0) as u64)
}

/// Build the public usage block for a completed task (or `None` when not completed).
pub fn public_usage(
    usage: &Value,
    started_at: Option<&str>,
    completed_at: Option<&str>,
    attempts: u32,
) -> Option<Value> {
    let completed = completed_at.filter(|s| !s.trim().is_empty())?;
    let empty_obj = Value::Object(Map::new());
    let data = if usage.is_object() { usage } else { &empty_obj };
    let agent = data
        .get("agent")
        .filter(|v| v.is_object())
        .unwrap_or(&empty_obj);
    let engine = data.get("engine").unwrap_or(&empty_obj);

    let hub_seconds = started_at
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| seconds_between(s, completed));

    Some(json!({
        "tokens_used": tokens_used(data),
        "agent_tokens": layer_tokens(agent),
        "check_tokens": layer_tokens(engine),
        "input_tokens": agent.get("input_tokens").cloned().unwrap_or(Value::Null),
        "cached_input_tokens": agent
            .get("cached_input_tokens")
            .or_else(|| agent.get("cached_tokens"))
            .cloned()
            .unwrap_or(Value::Null),
        "output_tokens": agent.get("output_tokens").cloned().unwrap_or(Value::Null),
        "iterations": agent.get("iterations").cloned().unwrap_or(Value::Null),
        "tool_calls": agent.get("tool_calls").cloned().unwrap_or(Value::Null),
        "agent_seconds": agent.get("duration_seconds").cloned().unwrap_or(Value::Null),
        "split_across": agent.get("split_across").cloned().unwrap_or(Value::Null),
        "hub_seconds": hub_seconds,
        "attempts": attempts,
    }))
}

/// Input row for [`summarise_tokens`].
#[derive(Debug, Clone)]
pub struct TaskTokenRow {
    pub status: String,
    pub estimated_tokens: Option<u64>,
    pub usage: Value,
}

/// Aggregated token summary preserving `None` whenever no estimate or usage was reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TokenSummary {
    pub estimated_tokens: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub tokens_used: Option<u64>,
    pub reported_tasks: usize,
    pub completed_tasks: usize,
}

/// Project totals from task rows plus planned task manifests.
///
/// Missing estimates or usage stay `None` — never coerced to `0`.
pub fn summarise_tokens(tasks: &[TaskTokenRow], planned: &[Value]) -> TokenSummary {
    let mut total: u64 = 0;
    let mut remaining: u64 = 0;
    let mut used: u64 = 0;
    let mut estimated: usize = 0;
    let mut done: usize = 0;
    let mut reported: usize = 0;

    for row in tasks {
        let completed = row.status == "completed";
        if let Some(est) = row.estimated_tokens.filter(|&v| v <= MAX_TOKENS) {
            estimated += 1;
            total = total.saturating_add(est);
            if !completed {
                remaining = remaining.saturating_add(est);
            }
        }
        if completed {
            done += 1;
            if let Some(spent) = tokens_used(&row.usage) {
                reported += 1;
                used = used.saturating_add(spent);
            }
        }
    }

    for item in planned {
        if let Some(est) = item.get("estimated_tokens").and_then(parse_nonneg_int) {
            estimated += 1;
            total = total.saturating_add(est);
            remaining = remaining.saturating_add(est);
        }
    }

    TokenSummary {
        estimated_tokens: (estimated > 0).then_some(total),
        remaining_tokens: (estimated > 0).then_some(remaining),
        tokens_used: (reported > 0).then_some(used),
        reported_tasks: reported,
        completed_tasks: done,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_zero_errors_and_remainder_is_preserved() {
        let report = UsageReport {
            input_tokens: Some(10),
            output_tokens: Some(5),
            iterations: Some(2),
            ..Default::default()
        };
        assert!(report.split(0).is_err());

        let parts = report.split(3).expect("splits into 3");
        assert_eq!(parts.len(), 3);
        let sum_in: u64 = parts.iter().filter_map(|p| p.input_tokens).sum();
        let sum_out: u64 = parts.iter().filter_map(|p| p.output_tokens).sum();
        let sum_it: u64 = parts.iter().filter_map(|p| p.iterations).sum();
        assert_eq!(sum_in, 10);
        assert_eq!(sum_out, 5);
        assert_eq!(sum_it, 2);
        assert_eq!(parts[0].input_tokens, Some(4));
        assert_eq!(parts[1].input_tokens, Some(3));
        assert_eq!(parts[2].input_tokens, Some(3));
        assert_eq!(parts[0].split_across, Some(3));
    }

    #[test]
    fn empty_and_overbound_usage_rejected() {
        let empty = UsageReport::default();
        assert!(empty.validate().is_err());

        let too_large = UsageReport {
            input_tokens: Some(MAX_TOKENS + 1),
            ..Default::default()
        };
        assert!(too_large.validate().is_err());

        let bad_cost = UsageReport {
            cost_usd: Some(-1.0),
            ..Default::default()
        };
        assert!(bad_cost.validate().is_err());
    }

    #[test]
    fn layer_tokens_rejects_bool_negative_and_malformed() {
        assert_eq!(layer_tokens(&json!({"input_tokens": true})), None);
        assert_eq!(layer_tokens(&json!({"input_tokens": false})), None);
        assert_eq!(layer_tokens(&json!({"input_tokens": "not-a-number"})), None);
        assert_eq!(layer_tokens(&json!({"input_tokens": -5})), None);
        assert_eq!(
            layer_tokens(&json!({"input_tokens": "120", "output_tokens": 30})),
            Some(150)
        );
    }

    #[test]
    fn summarise_tokens_preserves_none() {
        let summary = summarise_tokens(&[], &[json!({"estimated_tokens": null}), json!({})]);
        assert_eq!(summary.estimated_tokens, None);
        assert_eq!(summary.remaining_tokens, None);
        assert_eq!(summary.tokens_used, None);
        assert_eq!(summary.reported_tasks, 0);
        assert_eq!(summary.completed_tasks, 0);

        let summary2 = summarise_tokens(
            &[TaskTokenRow {
                status: "completed".into(),
                estimated_tokens: Some(500),
                usage: json!({"engine": {"input_tokens": 0}}),
            }],
            &[json!({"estimated_tokens": 300})],
        );
        assert_eq!(summary2.estimated_tokens, Some(800));
        assert_eq!(summary2.remaining_tokens, Some(300));
        // Code-only engine check (0 tokens) with no agent layer must stay None!
        assert_eq!(summary2.tokens_used, None);
        assert_eq!(summary2.completed_tasks, 1);
        assert_eq!(summary2.reported_tasks, 0);
    }
}
