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
pub const MAX_COST_USD: f64 = 1_000_000.0;

const ALLOWED_LAYER_FIELDS: &[&str] = &[
    "input_tokens",
    "output_tokens",
    "cached_tokens",
    "cached_input_tokens",
    "cache_read_tokens",
    "cache_write_tokens",
    "estimated_tokens",
    "cost_usd",
    "iterations",
    "tool_calls",
    "duration_seconds",
    "split_across",
    "provider",
    "model",
    "source",
    "work_type",
];

fn effective_cached_tokens(
    explicit: Option<u64>,
    read: Option<u64>,
    write: Option<u64>,
) -> Option<u64> {
    let split_sum = match (read, write) {
        (None, None) => None,
        (r, w) => Some(r.unwrap_or(0).saturating_add(w.unwrap_or(0))),
    };
    match (explicit, split_sum) {
        (Some(0), Some(s)) if s > 0 => Some(s),
        (Some(e), _) => Some(e),
        (None, s) => s,
    }
}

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
    pub cache_read_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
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
    pub work_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layers: Option<Map<String, Value>>,
}

impl UsageReport {
    /// Normalize `source` (`"coding_agent"` -> `"agent"`, `"engine"` -> `"engine"`).
    pub fn normalized_layer_name(&self) -> &'static str {
        match self.source.as_deref().map(str::trim) {
            Some("engine") => "engine",
            _ => "agent",
        }
    }

    /// Validate non-negative bounds and require at least one reported figure.
    pub fn validate(&self) -> Result<(), String> {
        let mut has_any = self.input_tokens.is_some()
            || self.output_tokens.is_some()
            || self.cached_tokens.is_some()
            || self.cache_read_tokens.is_some()
            || self.cache_write_tokens.is_some()
            || self.estimated_tokens.is_some()
            || self.cost_usd.is_some()
            || self.iterations.is_some()
            || self.tool_calls.is_some()
            || self.duration_seconds.is_some();

        for (name, val) in [
            ("input_tokens", self.input_tokens),
            ("output_tokens", self.output_tokens),
            ("cached_tokens", self.cached_tokens),
            ("cache_read_tokens", self.cache_read_tokens),
            ("cache_write_tokens", self.cache_write_tokens),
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
                return Err(format!(
                    "iterations exceeds maximum allowed ({MAX_ITERATIONS})."
                ));
            }
        }
        if let Some(tc) = self.tool_calls {
            if tc > MAX_TOOL_CALLS {
                return Err(format!(
                    "tool_calls exceeds maximum allowed ({MAX_TOOL_CALLS})."
                ));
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
            if !cost.is_finite() || cost < 0.0 || cost > MAX_COST_USD {
                return Err(format!(
                    "cost_usd must be a finite non-negative number <= {MAX_COST_USD}."
                ));
            }
        }
        if self.split_across == Some(0) {
            return Err("split_across must be a positive integer (>= 1).".to_string());
        }
        if let Some(src) = &self.source {
            let clean = src.trim();
            if clean != "agent" && clean != "coding_agent" && clean != "engine" {
                return Err(format!(
                    "source must be 'agent', 'coding_agent', or 'engine' (got '{src}')."
                ));
            }
        }
        if let Some(wt) = &self.work_type {
            let clean = wt.trim();
            if !clean.is_empty() && !WORK_TYPES.contains(&clean) {
                return Err(format!("Unsupported work_type '{wt}'."));
            }
        }

        if let Some(ref layers) = self.layers {
            for (layer_key, layer_val) in layers {
                let norm_layer = layer_key.trim();
                if norm_layer != "agent" && norm_layer != "coding_agent" && norm_layer != "engine" {
                    return Err(format!(
                        "Unsupported usage layer '{layer_key}'; expected 'agent', 'coding_agent', or 'engine'."
                    ));
                }
                let Some(sub) = layer_val.as_object() else {
                    return Err(format!("Usage layer '{layer_key}' must be a JSON object."));
                };
                for k in sub.keys() {
                    if !ALLOWED_LAYER_FIELDS.contains(&k.as_str()) {
                        return Err(format!("Unknown field '{k}' in usage layer '{layer_key}'."));
                    }
                }
                for (field, max_bound) in [
                    ("input_tokens", MAX_TOKENS),
                    ("output_tokens", MAX_TOKENS),
                    ("cached_tokens", MAX_TOKENS),
                    ("cached_input_tokens", MAX_TOKENS),
                    ("cache_read_tokens", MAX_TOKENS),
                    ("cache_write_tokens", MAX_TOKENS),
                    ("estimated_tokens", MAX_TOKENS),
                    ("iterations", MAX_ITERATIONS),
                    ("tool_calls", MAX_TOOL_CALLS),
                    ("duration_seconds", MAX_DURATION_SECONDS),
                ] {
                    if let Some(v) = sub.get(field) {
                        if v.is_null() {
                            continue;
                        }
                        let Some(parsed) = parse_nonneg_int(v) else {
                            return Err(format!(
                                "layers.{layer_key}.{field} must be a non-negative integer <= {max_bound}."
                            ));
                        };
                        if parsed > max_bound {
                            return Err(format!(
                                "layers.{layer_key}.{field} exceeds maximum allowed ({max_bound})."
                            ));
                        }
                        has_any = true;
                    }
                }
                if let Some(v) = sub.get("cost_usd") {
                    if !v.is_null() {
                        let cost = if v.is_boolean() { None } else { v.as_f64() };
                        let Some(c) =
                            cost.filter(|c| c.is_finite() && *c >= 0.0 && *c <= MAX_COST_USD)
                        else {
                            return Err(format!(
                                "layers.{layer_key}.cost_usd must be a finite non-negative number <= {MAX_COST_USD}."
                            ));
                        };
                        let _ = c;
                        has_any = true;
                    }
                }
                for str_field in ["provider", "model"] {
                    if let Some(v) = sub.get(str_field) {
                        if !v.is_null() && !v.is_string() {
                            return Err(format!(
                                "layers.{layer_key}.{str_field} must be a string."
                            ));
                        }
                    }
                }
                if let Some(v) = sub.get("source") {
                    if !v.is_null() {
                        let Some(src) = v.as_str().map(str::trim) else {
                            return Err(format!("layers.{layer_key}.source must be a string."));
                        };
                        if !src.is_empty()
                            && src != "agent"
                            && src != "coding_agent"
                            && src != "engine"
                        {
                            return Err(format!(
                                "layers.{layer_key}.source must be 'agent', 'coding_agent', or 'engine' (got '{src}')."
                            ));
                        }
                    }
                }
                if let Some(v) = sub.get("split_across") {
                    if !v.is_null() {
                        match parse_nonneg_int(v) {
                            Some(n) if n >= 1 => {}
                            _ => {
                                return Err(format!(
                                    "layers.{layer_key}.split_across must be a positive integer (>= 1)."
                                ));
                            }
                        }
                    }
                }
                if let Some(v) = sub.get("work_type") {
                    if !v.is_null() {
                        let Some(wt) = v.as_str().map(str::trim) else {
                            return Err(format!("layers.{layer_key}.work_type must be a string."));
                        };
                        if !wt.is_empty() && !WORK_TYPES.contains(&wt) {
                            return Err(format!(
                                "Unsupported layers.{layer_key}.work_type '{wt}'."
                            ));
                        }
                    }
                }
            }
        }

        if !has_any {
            return Err("Report at least one usage figure.".to_string());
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
        let split_u64 = |val: u64, idx: usize| -> u64 {
            let base = val / parts;
            let extra = val % parts;
            base + u64::from((idx as u64) < extra)
        };
        let split_opt =
            |opt: Option<u64>, idx: usize| -> Option<u64> { opt.map(|val| split_u64(val, idx)) };

        const LAYER_INT_KEYS: &[&str] = &[
            "input_tokens",
            "output_tokens",
            "cached_tokens",
            "cached_input_tokens",
            "cache_read_tokens",
            "cache_write_tokens",
            "estimated_tokens",
            "iterations",
            "tool_calls",
            "duration_seconds",
        ];

        let split_layers = |idx: usize| -> Option<Map<String, Value>> {
            let layers = self.layers.as_ref()?;
            let mut next_layers = Map::with_capacity(layers.len());
            for (layer_key, layer_val) in layers {
                if let Some(sub) = layer_val.as_object() {
                    let mut next_sub = sub.clone();
                    for &k in LAYER_INT_KEYS {
                        if let Some(v) = sub.get(k) {
                            if let Some(num_val) = parse_nonneg_int(v) {
                                next_sub.insert(
                                    k.to_string(),
                                    Value::Number(split_u64(num_val, idx).into()),
                                );
                            }
                        }
                    }
                    if let Some(cost) = sub.get("cost_usd").and_then(Value::as_f64) {
                        if cost.is_finite() && cost >= 0.0 {
                            if let Some(num) = serde_json::Number::from_f64(cost / (n as f64)) {
                                next_sub.insert("cost_usd".into(), Value::Number(num));
                            }
                        }
                    }
                    if n > 1 {
                        next_sub.insert("split_across".into(), Value::Number((n as u64).into()));
                    }
                    next_layers.insert(layer_key.clone(), Value::Object(next_sub));
                } else {
                    next_layers.insert(layer_key.clone(), layer_val.clone());
                }
            }
            Some(next_layers)
        };

        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            out.push(UsageReport {
                input_tokens: split_opt(self.input_tokens, i),
                output_tokens: split_opt(self.output_tokens, i),
                cached_tokens: split_opt(self.cached_tokens, i),
                cache_read_tokens: split_opt(self.cache_read_tokens, i),
                cache_write_tokens: split_opt(self.cache_write_tokens, i),
                estimated_tokens: split_opt(self.estimated_tokens, i),
                cost_usd: self.cost_usd.map(|c| c / (n as f64)),
                iterations: split_opt(self.iterations, i),
                tool_calls: split_opt(self.tool_calls, i),
                duration_seconds: split_opt(self.duration_seconds, i),
                split_across: if n > 1 { Some(n) } else { self.split_across },
                provider: self.provider.clone(),
                model: self.model.clone(),
                source: self.source.clone(),
                work_type: self.work_type.clone(),
                layers: split_layers(i),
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
        let eff_cached = effective_cached_tokens(
            self.cached_tokens,
            self.cache_read_tokens,
            self.cache_write_tokens,
        );
        if let Some(v) = eff_cached {
            map.insert("cached_input_tokens".into(), Value::Number(v.into()));
        }
        if let Some(v) = self.cache_read_tokens {
            map.insert("cache_read_tokens".into(), Value::Number(v.into()));
        }
        if let Some(v) = self.cache_write_tokens {
            map.insert("cache_write_tokens".into(), Value::Number(v.into()));
        }
        if let Some(v) = self.output_tokens {
            map.insert("output_tokens".into(), Value::Number(v.into()));
        }
        if let Some(v) = self.estimated_tokens {
            map.insert("estimated_tokens".into(), Value::Number(v.into()));
        }
        if let Some(v) = self.cost_usd {
            if let Some(n) = serde_json::Number::from_f64(v) {
                map.insert("cost_usd".into(), Value::Number(n));
            }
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
        if let Some(ref v) = self.provider {
            map.insert("provider".into(), Value::String(v.clone()));
        }
        if let Some(ref v) = self.model {
            map.insert("model".into(), Value::String(v.clone()));
        }
        if let Some(ref v) = self.work_type {
            map.insert("work_type".into(), Value::String(v.clone()));
        }
        map
    }

    /// Serialize into canonical layered JSON (`{"agent": {...}}` or `{"engine": {...}}`) while
    /// preserving and merging any explicit nested `layers` (explicit `layers` take precedence
    /// over flat fallback fields, matching [`normalize_usage_layers`]).
    pub fn to_layered_value(&self) -> Value {
        let mut root = Map::new();
        let counts = self.to_counts_map();
        if !counts.is_empty() {
            let layer_key = self.normalized_layer_name().to_string();
            let entry = root
                .entry(layer_key)
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(obj) = entry.as_object_mut() {
                merge_layer_fields(obj, &counts);
            }
        }
        if let Some(ref layers) = self.layers {
            // Merge `coding_agent` first, then `agent` so explicit `agent` keys take precedence
            // without discarding disjoint fields from `coding_agent`, and explicit `layers`
            // take precedence over top-level flat fallback fields.
            for pass in 0..2 {
                for (k, v) in layers {
                    let trimmed_k = k.trim();
                    let is_coding_agent = trimmed_k == "coding_agent";
                    if (pass == 0 && !is_coding_agent) || (pass == 1 && is_coding_agent) {
                        continue;
                    }
                    if let Some(vobj) = v.as_object() {
                        let norm_k = if is_coding_agent { "agent" } else { trimmed_k };
                        if norm_k.is_empty() {
                            continue;
                        }
                        let entry = root
                            .entry(norm_k.to_string())
                            .or_insert_with(|| Value::Object(Map::new()));
                        if let Some(dst) = entry.as_object_mut() {
                            merge_layer_fields(dst, vobj);
                        }
                    }
                }
            }
        }
        Value::Object(root)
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

/// Sum `input_tokens`, cached token fields (`cached_input_tokens`/`cached_tokens` or
/// `cache_read_tokens` + `cache_write_tokens`), and `output_tokens` from one usage layer JSON
/// object. Returns `None` if no valid count is present.
pub fn layer_tokens(layer: &Value) -> Option<u64> {
    let obj = layer.as_object()?;
    let mut total: u64 = 0;
    let mut found = false;

    if let Some(v) = obj.get("input_tokens").and_then(parse_nonneg_int) {
        total = total.saturating_add(v);
        found = true;
    }
    let explicit_cached = obj
        .get("cached_input_tokens")
        .and_then(parse_nonneg_int)
        .or_else(|| obj.get("cached_tokens").and_then(parse_nonneg_int));
    let cache_read = obj.get("cache_read_tokens").and_then(parse_nonneg_int);
    let cache_write = obj.get("cache_write_tokens").and_then(parse_nonneg_int);
    if let Some(v) = effective_cached_tokens(explicit_cached, cache_read, cache_write) {
        total = total.saturating_add(v);
        found = true;
    }
    if let Some(v) = obj.get("output_tokens").and_then(parse_nonneg_int) {
        total = total.saturating_add(v);
        found = true;
    }
    found.then_some(total)
}

/// Copy non-null fields from `src` into `dst`, canonicalizing `"cached_tokens"` into
/// `"cached_input_tokens"` (preferring a valid `"cached_input_tokens"` over `"cached_tokens"`
/// when both exist in `src`, and removing any stale `"cached_tokens"` alias).
fn merge_layer_fields(dst: &mut Map<String, Value>, src: &Map<String, Value>) {
    for (ik, iv) in src {
        if ik == "cached_input_tokens" || ik == "cached_tokens" || iv.is_null() {
            continue;
        }
        dst.insert(ik.clone(), iv.clone());
    }
    let explicit_cached = src
        .get("cached_input_tokens")
        .and_then(parse_nonneg_int)
        .or_else(|| src.get("cached_tokens").and_then(parse_nonneg_int));
    if let Some(v) = explicit_cached {
        let src_read = src.get("cache_read_tokens").and_then(parse_nonneg_int);
        let src_write = src.get("cache_write_tokens").and_then(parse_nonneg_int);
        let eff = effective_cached_tokens(Some(v), src_read, src_write).unwrap_or(v);
        dst.insert("cached_input_tokens".into(), Value::Number(eff.into()));
        dst.remove("cached_tokens");
    }
}

/// Normalize an arbitrary usage JSON payload (either layered `{"agent":..,"engine":..}` or flat
/// `UsageReport` fields) into canonical layered JSON (`{"agent": {...}, "engine": {...}}`).
pub fn normalize_usage_layers(usage: &Value) -> Value {
    let Some(obj) = usage.as_object() else {
        return json!({});
    };
    let mut out = Map::new();

    let merge_obj_into =
        |out_map: &mut Map<String, Value>, layer_key: &str, src: &Map<String, Value>| {
            let target = out_map
                .entry(layer_key.to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(tobj) = target.as_object_mut() {
                merge_layer_fields(tobj, src);
            }
        };

    // Merge `coding_agent` first, then `agent` / `engine` (trimming layer keys), filtering out
    // `Value::Null` so `"agent": null` never shadows a valid `"coding_agent"` object and
    // disjoint keys from both are preserved.
    for pass in 0..2 {
        for (k, v) in obj {
            let trimmed_k = k.trim();
            if pass == 0 {
                if trimmed_k == "coding_agent" {
                    if let Some(ca) = v.as_object() {
                        merge_obj_into(&mut out, "agent", ca);
                    }
                }
            } else if trimmed_k == "agent" || trimmed_k == "engine" {
                if let Some(vobj) = v.as_object() {
                    merge_obj_into(&mut out, trimmed_k, vobj);
                }
            }
        }
    }
    if let Some(nested) = obj.get("layers").and_then(Value::as_object) {
        for pass in 0..2 {
            for (k, v) in nested {
                let trimmed_k = k.trim();
                let is_coding_agent = trimmed_k == "coding_agent";
                if (pass == 0 && !is_coding_agent) || (pass == 1 && is_coding_agent) {
                    continue;
                }
                if let Some(vobj) = v.as_object() {
                    let norm_k = if is_coding_agent { "agent" } else { trimmed_k };
                    if !norm_k.is_empty() {
                        merge_obj_into(&mut out, norm_k, vobj);
                    }
                }
            }
        }
    }

    // Always inspect flat top-level fields even when another explicit layer (e.g. `"engine"`)
    // is present, preserving any explicit keys already in the target layer.
    let mut flat = Map::new();
    for key in [
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
        "estimated_tokens",
        "cost_usd",
        "iterations",
        "tool_calls",
        "duration_seconds",
        "split_across",
        "provider",
        "model",
        "work_type",
    ] {
        if let Some(v) = obj.get(key) {
            if !v.is_null() {
                flat.insert(key.to_string(), v.clone());
            }
        }
    }
    if let Some(v) = obj
        .get("cached_input_tokens")
        .and_then(parse_nonneg_int)
        .or_else(|| obj.get("cached_tokens").and_then(parse_nonneg_int))
    {
        flat.insert("cached_input_tokens".to_string(), Value::Number(v.into()));
    }
    if !flat.is_empty() {
        let layer_key = match obj.get("source").and_then(Value::as_str).map(str::trim) {
            Some("engine") => "engine",
            _ => "agent",
        };
        let target = out
            .entry(layer_key.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(tobj) = target.as_object_mut() {
            for (k, v) in flat {
                if k == "cached_input_tokens" {
                    if tobj
                        .get("cached_input_tokens")
                        .and_then(parse_nonneg_int)
                        .is_none()
                    {
                        tobj.insert(k, v);
                        tobj.remove("cached_tokens");
                    }
                } else {
                    tobj.entry(k).or_insert(v);
                }
            }
        }
    }
    Value::Object(out)
}

/// Merge an incoming usage JSON payload into an existing persisted usage JSON object without
/// overwriting previously recorded measurements from other layers or omitted fields.
pub fn merge_usage_layers(existing: &Value, incoming: &Value) -> Value {
    let mut base = match normalize_usage_layers(existing) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    let inc = match normalize_usage_layers(incoming) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    for (layer_key, layer_val) in inc {
        if let Some(inc_obj) = layer_val.as_object() {
            let entry = base
                .entry(layer_key)
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(dst_obj) = entry.as_object_mut() {
                let prev_cached = dst_obj
                    .get("cached_input_tokens")
                    .and_then(parse_nonneg_int)
                    .or_else(|| dst_obj.get("cached_tokens").and_then(parse_nonneg_int));
                let inc_explicit_cached = inc_obj
                    .get("cached_input_tokens")
                    .and_then(parse_nonneg_int)
                    .or_else(|| inc_obj.get("cached_tokens").and_then(parse_nonneg_int));
                let inc_split_cache = inc_obj
                    .get("cache_read_tokens")
                    .and_then(parse_nonneg_int)
                    .is_some()
                    || inc_obj
                        .get("cache_write_tokens")
                        .and_then(parse_nonneg_int)
                        .is_some();

                merge_layer_fields(dst_obj, inc_obj);

                // If incoming updated split cache counters without a non-zero explicit total,
                // keep the maximum of prior explicit cached tokens and `cache_read + cache_write`
                // so partial split updates never clobber a larger previously recorded cached total.
                if inc_split_cache && inc_explicit_cached.is_none_or(|v| v == 0) {
                    let read = dst_obj
                        .get("cache_read_tokens")
                        .and_then(parse_nonneg_int)
                        .unwrap_or(0);
                    let write = dst_obj
                        .get("cache_write_tokens")
                        .and_then(parse_nonneg_int)
                        .unwrap_or(0);
                    let split_sum = read.saturating_add(write);
                    let merged_cached = prev_cached.unwrap_or(0).max(split_sum);
                    dst_obj.insert(
                        "cached_input_tokens".into(),
                        Value::Number(merged_cached.into()),
                    );
                    dst_obj.remove("cached_tokens");
                }
            }
        }
    }
    Value::Object(base)
}

/// Reported tokens for a task, or `None` when no coding agent or paid model usage is known.
///
/// Accepts both canonical layered usage (`{"agent": {...}, "engine": {...}}`) and flat
/// `UsageReport` payloads (`{"input_tokens": ..., "output_tokens": ...}`).
/// A code-only engine check (`0` tokens) with no `agent` layer returns `None` rather than `0`.
pub fn tokens_used(usage: &Value) -> Option<u64> {
    let norm = normalize_usage_layers(usage);
    let obj = norm.as_object()?;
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
    if diff < 0 {
        return None;
    }
    Some(diff as u64)
}

/// Build the public usage block for a completed task (or `None` when not completed).
pub fn public_usage(
    usage: &Value,
    started_at: Option<&str>,
    completed_at: Option<&str>,
    attempts: u32,
) -> Option<Value> {
    let completed = completed_at.filter(|s| !s.trim().is_empty())?;
    let norm = normalize_usage_layers(usage);
    let empty_obj = Value::Object(Map::new());
    let data = if norm.is_object() { &norm } else { &empty_obj };
    let agent = data
        .get("agent")
        .filter(|v| v.is_object())
        .unwrap_or(&empty_obj);
    let engine = data.get("engine").unwrap_or(&empty_obj);

    let hub_seconds = started_at
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| seconds_between(s, completed))
        .map(|sec| sec.min(MAX_DURATION_SECONDS));

    let bounded_nonneg = |obj: &Value, key: &str, max_bound: u64| -> Option<u64> {
        obj.get(key)
            .and_then(parse_nonneg_int)
            .filter(|&v| v <= max_bound)
    };

    let explicit_cached = bounded_nonneg(agent, "cached_input_tokens", MAX_TOKENS)
        .or_else(|| bounded_nonneg(agent, "cached_tokens", MAX_TOKENS));
    let cache_read = bounded_nonneg(agent, "cache_read_tokens", MAX_TOKENS);
    let cache_write = bounded_nonneg(agent, "cache_write_tokens", MAX_TOKENS);
    let cached_input_val = effective_cached_tokens(explicit_cached, cache_read, cache_write);

    let split_across_val = agent
        .get("split_across")
        .and_then(parse_nonneg_int)
        .filter(|&v| v >= 1);

    Some(json!({
        "tokens_used": tokens_used(data),
        "agent_tokens": layer_tokens(agent),
        "check_tokens": layer_tokens(engine),
        "input_tokens": bounded_nonneg(agent, "input_tokens", MAX_TOKENS),
        "cached_input_tokens": cached_input_val,
        "output_tokens": bounded_nonneg(agent, "output_tokens", MAX_TOKENS),
        "iterations": bounded_nonneg(agent, "iterations", MAX_ITERATIONS),
        "tool_calls": bounded_nonneg(agent, "tool_calls", MAX_TOOL_CALLS),
        "agent_seconds": bounded_nonneg(agent, "duration_seconds", MAX_DURATION_SECONDS),
        "split_across": split_across_val,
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
        let status_low = row.status.trim().to_ascii_lowercase();
        let completed = status_low == "completed";
        let terminal = matches!(
            status_low.as_str(),
            "completed"
                | "cancelled"
                | "canceled"
                | "quarantined"
                | "retired"
                | "failed"
                | "archived"
                | "abandoned"
                | "superseded"
        );
        if let Some(est) = row.estimated_tokens.filter(|&v| v <= MAX_TOKENS) {
            estimated += 1;
            total = total.saturating_add(est);
            if !terminal {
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
    fn split_proportionally_divides_nested_layers_without_nx_inflation() {
        let raw = json!({
            "layers": {
                "agent": {
                    "input_tokens": 1000,
                    "output_tokens": 251,
                    "cached_tokens": 300,
                    "cached_input_tokens": 300,
                    "cache_read_tokens": 200,
                    "cache_write_tokens": 100,
                    "estimated_tokens": 1500,
                    "iterations": 7,
                    "tool_calls": 11,
                    "duration_seconds": 40,
                    "cost_usd": 1.2,
                    "provider": "openai",
                    "model": "gpt-5"
                },
                "engine": {
                    "input_tokens": 10,
                    "output_tokens": 5,
                    "duration_seconds": 4
                }
            }
        });
        let report: UsageReport = serde_json::from_value(raw).expect("parse layered report");
        let parts = report.split(4).expect("split into 4");
        assert_eq!(parts.len(), 4);

        let mut total_tokens = 0u64;
        let mut total_agent_in = 0u64;
        let mut total_agent_out = 0u64;
        let mut total_agent_cached = 0u64;
        let mut total_agent_iter = 0u64;
        let mut total_agent_tools = 0u64;
        let mut total_agent_dur = 0u64;
        let mut total_engine_in = 0u64;
        let mut total_engine_out = 0u64;
        let mut total_cost = 0.0f64;

        for p in &parts {
            let layered = p.to_layered_value();
            total_tokens += tokens_used(&layered).expect("tokens_used");
            total_agent_in += layered["agent"]["input_tokens"].as_u64().unwrap();
            total_agent_out += layered["agent"]["output_tokens"].as_u64().unwrap();
            total_agent_cached += layered["agent"]["cached_input_tokens"].as_u64().unwrap();
            total_agent_iter += layered["agent"]["iterations"].as_u64().unwrap();
            total_agent_tools += layered["agent"]["tool_calls"].as_u64().unwrap();
            total_agent_dur += layered["agent"]["duration_seconds"].as_u64().unwrap();
            total_engine_in += layered["engine"]["input_tokens"].as_u64().unwrap();
            total_engine_out += layered["engine"]["output_tokens"].as_u64().unwrap();
            total_cost += layered["agent"]["cost_usd"].as_f64().unwrap();
            assert_eq!(layered["agent"]["split_across"], json!(4));
            assert_eq!(layered["agent"]["provider"], json!("openai"));
            assert_eq!(layered["agent"]["model"], json!("gpt-5"));
        }

        assert_eq!(total_agent_in, 1000);
        assert_eq!(total_agent_out, 251);
        assert_eq!(total_agent_cached, 300);
        assert_eq!(total_agent_iter, 7);
        assert_eq!(total_agent_tools, 11);
        assert_eq!(total_agent_dur, 40);
        assert_eq!(total_engine_in, 10);
        assert_eq!(total_engine_out, 5);
        assert_eq!(total_tokens, 1000 + 251 + 300 + 10 + 5);
        assert!((total_cost - 1.2).abs() < 1e-9);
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

    #[test]
    fn d72_d73_b_bug_17_cli_fields_flat_tokens_merge_and_inverted_clock() {
        // D-72: Accept work_type, cache_read_tokens, cache_write_tokens, and source = "coding_agent"
        let raw = json!({
            "source": "coding_agent",
            "work_type": "extract_data",
            "input_tokens": 1200,
            "output_tokens": 300,
            "cache_read_tokens": 500,
            "cache_write_tokens": 100,
            "iterations": 3,
            "tool_calls": 4,
            "duration_seconds": 12
        });
        let report: UsageReport = serde_json::from_value(raw).expect("parse CLI usage payload");
        let layered = report.to_layered_value();
        assert!(
            layered.get("agent").is_some(),
            "coding_agent must normalize to agent layer"
        );
        assert_eq!(layered["agent"]["cached_input_tokens"], json!(600));
        assert_eq!(tokens_used(&layered), Some(2100));

        // D-73: tokens_used handles BOTH flat and layered usage payloads
        let flat = json!({"input_tokens": 400, "output_tokens": 100});
        assert_eq!(tokens_used(&flat), Some(500));
        let engine_layer = json!({"engine": {"input_tokens": 50, "output_tokens": 25}});
        let merged = merge_usage_layers(&engine_layer, &layered);
        assert_eq!(tokens_used(&merged), Some(2175));
        assert!(merged.get("agent").is_some() && merged.get("engine").is_some());

        // B-BUG-17: Inverted timestamps (end < start) must return None, never 0!
        let pub_inv = public_usage(
            &layered,
            Some("2026-12-03T12:00:00Z"),
            Some("2026-12-03T11:55:00Z"),
            1,
        )
        .expect("public_usage");
        assert!(
            pub_inv["hub_seconds"].is_null(),
            "inverted lease_started_at > completed_at must set hub_seconds to null (not 0): {pub_inv}"
        );
        let pub_ok = public_usage(
            &layered,
            Some("2026-12-03T11:55:00Z"),
            Some("2026-12-03T12:00:00Z"),
            1,
        )
        .expect("public_usage ok");
        assert_eq!(pub_ok["hub_seconds"], json!(300));
    }

    #[test]
    fn co11_co14_usage_layer_validation_null_fallback_and_cache_merge() {
        // CO-11: validate nested layers, split_across == 0, and work_type
        for bad_json in [
            json!({"layers": {"agent": {}}}),
            json!({"layers": {"unknown_layer": {"input_tokens": 10}}}),
            json!({"layers": {"agent": "not-an-object"}}),
            json!({"layers": {"agent": {"input_tokens": MAX_TOKENS + 1}}}),
            json!({"layers": {"agent": {"iterations": MAX_ITERATIONS + 1}}}),
            json!({"layers": {"agent": {"cost_usd": -1.5}}}),
            json!({"input_tokens": 100, "split_across": 0}),
            json!({"input_tokens": 100, "work_type": "invalid_work_type"}),
        ] {
            let rep: UsageReport = serde_json::from_value(bad_json.clone()).expect("deserialize");
            assert!(
                rep.validate().is_err(),
                "CO-11 expected validation error for {bad_json}"
            );
            assert!(
                rep.split(2).is_err(),
                "CO-11 expected split error for {bad_json}"
            );
        }

        // CO-14: null cached_input_tokens must not shadow cached_tokens
        let null_cached = json!({
            "agent": {
                "input_tokens": 100,
                "cached_input_tokens": null,
                "cached_tokens": 500,
                "output_tokens": 50
            }
        });
        assert_eq!(layer_tokens(&null_cached["agent"]), Some(650));
        let pub_null = public_usage(&null_cached, None, Some("2026-12-04T00:00:00Z"), 1).unwrap();
        assert_eq!(pub_null["cached_input_tokens"], json!(500));

        // CO-14: mixed explicit engine layer + flat agent fields preserves BOTH
        let mixed = json!({
            "engine": {"input_tokens": 80, "output_tokens": 20},
            "input_tokens": 400,
            "output_tokens": 100
        });
        let norm_mixed = normalize_usage_layers(&mixed);
        assert_eq!(tokens_used(&norm_mixed), Some(600));
        assert_eq!(norm_mixed["agent"]["input_tokens"], json!(400));
        assert_eq!(norm_mixed["engine"]["input_tokens"], json!(80));

        // CO-14: to_layered_value merges coding_agent + agent instead of clobbering
        let rep_both: UsageReport = serde_json::from_value(json!({
            "layers": {
                "coding_agent": {"input_tokens": 300, "provider": "anthropic"},
                "agent": {"output_tokens": 120}
            }
        }))
        .expect("parse both");
        let layered_both = rep_both.to_layered_value();
        assert_eq!(layered_both["agent"]["input_tokens"], json!(300));
        assert_eq!(layered_both["agent"]["output_tokens"], json!(120));
        assert_eq!(layered_both["agent"]["provider"], json!("anthropic"));

        // CO-14: merge_usage_layers recomputes cached_input_tokens when incoming updates split cache
        let existing = json!({
            "agent": {
                "input_tokens": 200,
                "cached_input_tokens": 100,
                "cache_read_tokens": 100
            }
        });
        let incoming = json!({
            "agent": {
                "cache_write_tokens": 50
            }
        });
        let merged = merge_usage_layers(&existing, &incoming);
        assert_eq!(merged["agent"]["cached_input_tokens"], json!(150));
        assert_eq!(tokens_used(&merged), Some(350));

        // CO-14: public_usage derives cached_input_tokens from cache_read + cache_write
        let split_only = json!({
            "agent": {
                "input_tokens": 100,
                "cache_read_tokens": 40,
                "cache_write_tokens": 10
            }
        });
        let pub_split = public_usage(&split_only, None, Some("2026-12-04T00:00:00Z"), 1).unwrap();
        assert_eq!(pub_split["cached_input_tokens"], json!(50));
    }

    #[test]
    fn audit07_18_19_cached_tokens_canonicalization_trimmed_layers_and_public_usage_validation() {
        // #7: incoming cached_tokens must overwrite existing cached_input_tokens in merge_usage_layers
        let existing = json!({"agent": {"input_tokens": 200, "cached_input_tokens": 100}});
        let incoming = json!({"agent": {"cached_tokens": 500}});
        let merged = merge_usage_layers(&existing, &incoming);
        assert_eq!(tokens_used(&merged), Some(700));
        assert_eq!(merged["agent"]["cached_input_tokens"], json!(500));
        assert!(merged["agent"].get("cached_tokens").is_none());
        let pub_m = public_usage(&merged, None, Some("2026-12-05T00:00:00Z"), 1).unwrap();
        assert_eq!(pub_m["cached_input_tokens"], json!(500));
        assert_eq!(pub_m["tokens_used"], json!(700));

        // #7: agent.cached_tokens must take precedence over coding_agent.cached_input_tokens
        let shadowed = json!({
            "coding_agent": {"input_tokens": 100, "cached_input_tokens": 50},
            "agent": {"cached_tokens": 400}
        });
        let norm_shadow = normalize_usage_layers(&shadowed);
        assert_eq!(norm_shadow["agent"]["cached_input_tokens"], json!(400));
        assert!(norm_shadow["agent"].get("cached_tokens").is_none());
        assert_eq!(tokens_used(&norm_shadow), Some(500));

        // #18: whitespace-padded layer keys validated by UsageReport::validate() must not drop tokens
        let padded: UsageReport = serde_json::from_value(json!({
            "layers": {
                " agent ": {"input_tokens": 500},
                " coding_agent ": {"output_tokens": 100},
                " engine ": {"input_tokens": 25}
            }
        }))
        .expect("parse padded layers");
        assert!(padded.validate().is_ok());
        let layered = padded.to_layered_value();
        assert_eq!(tokens_used(&layered), Some(625));
        assert_eq!(layered["agent"]["input_tokens"], json!(500));
        assert_eq!(layered["agent"]["output_tokens"], json!(100));
        assert_eq!(layered["engine"]["input_tokens"], json!(25));
        assert_eq!(
            tokens_used(&json!({"layers": {" agent ": {"input_tokens": 500}}})),
            Some(500)
        );

        // #19: public_usage validates raw fields and falls through invalid cached_input_tokens
        let malformed = json!({
            "agent": {
                "input_tokens": 100,
                "cached_input_tokens": -5,
                "cached_tokens": 500,
                "output_tokens": -10,
                "iterations": "bad",
                "tool_calls": true,
                "duration_seconds": -3,
                "split_across": 0
            }
        });
        let pub_bad = public_usage(&malformed, None, Some("2026-12-05T00:00:00Z"), 1).unwrap();
        assert_eq!(pub_bad["tokens_used"], json!(600));
        assert_eq!(pub_bad["agent_tokens"], json!(600));
        assert_eq!(pub_bad["input_tokens"], json!(100));
        assert_eq!(pub_bad["cached_input_tokens"], json!(500));
        assert!(pub_bad["output_tokens"].is_null());
        assert!(pub_bad["iterations"].is_null());
        assert!(pub_bad["tool_calls"].is_null());
        assert!(pub_bad["agent_seconds"].is_null());
        assert!(pub_bad["split_across"].is_null());
    }

    #[test]
    fn stack01_vb_m57_precedence_zero_cache_validation_merge_and_terminal_remaining() {
        // 1. Precedence alignment: explicit layers win over flat fields in both to_layered_value and normalize_usage_layers
        let raw = json!({
            "input_tokens": 100,
            "output_tokens": 50,
            "layers": {
                "agent": {
                    "input_tokens": 999
                }
            }
        });
        let rep: UsageReport = serde_json::from_value(raw.clone()).expect("parse");
        let layered = rep.to_layered_value();
        let normed = normalize_usage_layers(&raw);
        assert_eq!(layered["agent"]["input_tokens"], json!(999));
        assert_eq!(normed["agent"]["input_tokens"], json!(999));
        assert_eq!(layered["agent"]["output_tokens"], json!(50));
        assert_eq!(normed["agent"]["output_tokens"], json!(50));

        // 2. cached_tokens: Some(0) does not shadow non-zero cache_read + cache_write
        let zero_cached = UsageReport {
            input_tokens: Some(100),
            cached_tokens: Some(0),
            cache_read_tokens: Some(400),
            cache_write_tokens: Some(200),
            ..Default::default()
        };
        assert_eq!(
            zero_cached.to_counts_map()["cached_input_tokens"],
            json!(600)
        );
        assert_eq!(
            layer_tokens(&json!({
                "input_tokens": 100,
                "cached_tokens": 0,
                "cache_read_tokens": 400,
                "cache_write_tokens": 200
            })),
            Some(700)
        );

        // 3. Unvalidated nested layers rejected (unknown key, non-string provider/model, huge cost_usd)
        for bad in [
            json!({"layers": {"agent": {"input_tokens": 10, "bogus": 1}}}),
            json!({"layers": {"agent": {"input_tokens": 10, "provider": 123}}}),
            json!({"layers": {"agent": {"input_tokens": 10, "model": ["gpt"]}}}),
            json!({"layers": {"agent": {"cost_usd": 1e12}}}),
            json!({"cost_usd": 1e12}),
        ] {
            let r: UsageReport = serde_json::from_value(bad.clone()).expect("deser");
            assert!(r.validate().is_err(), "VB-M57 expected error for {bad}");
        }

        // 4. Merge does not clobber larger explicit cached_input_tokens on partial split update
        let existing = json!({"agent": {"input_tokens": 200, "cached_input_tokens": 500}});
        let incoming = json!({"agent": {"cache_write_tokens": 50}});
        let merged = merge_usage_layers(&existing, &incoming);
        assert_eq!(merged["agent"]["cached_input_tokens"], json!(500));

        // 5. summarise_tokens excludes terminal cancelled/quarantined/retired/failed tasks from remaining_tokens
        let sum = summarise_tokens(
            &[
                TaskTokenRow {
                    status: "queued".into(),
                    estimated_tokens: Some(100),
                    usage: json!({}),
                },
                TaskTokenRow {
                    status: "cancelled".into(),
                    estimated_tokens: Some(200),
                    usage: json!({}),
                },
                TaskTokenRow {
                    status: "quarantined".into(),
                    estimated_tokens: Some(300),
                    usage: json!({}),
                },
                TaskTokenRow {
                    status: "retired".into(),
                    estimated_tokens: Some(400),
                    usage: json!({}),
                },
                TaskTokenRow {
                    status: "failed".into(),
                    estimated_tokens: Some(500),
                    usage: json!({}),
                },
            ],
            &[],
        );
        assert_eq!(sum.estimated_tokens, Some(1500));
        assert_eq!(sum.remaining_tokens, Some(100));

        // 6. public_usage caps hub_seconds at MAX_DURATION_SECONDS
        let pub_capped = public_usage(
            &json!({"agent": {"input_tokens": 10}}),
            Some("2020-01-01T00:00:00Z"),
            Some("2026-01-01T00:00:00Z"),
            1,
        )
        .expect("public_usage");
        assert_eq!(pub_capped["hub_seconds"], json!(MAX_DURATION_SECONDS));
    }
}
