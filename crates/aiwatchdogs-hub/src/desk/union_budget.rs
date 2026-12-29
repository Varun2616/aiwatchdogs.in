//! Resolve the UB1 comparison before using any derived amounts. An actuals
//! report can include a revised cut for context, even when the two differ.
use super::{round2, Value};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Comparison {
    Actual,
    Revised,
    Unknown,
}

pub(super) struct Shortfall {
    pub basis: Comparison,
    pub budget: Option<f64>,
    pub revised: Option<f64>,
    pub actual: Option<f64>,
    pub amount: Option<f64>,
    pub pct: Option<f64>,
}

impl Shortfall {
    pub fn from_metrics(m: &Value, rule: &str, stored_inr: f64) -> Self {
        use Comparison::*;
        // A canonical null is a withdrawal, even if a legacy alias survives.
        let value = |key: &str| m.get(key).or_else(|| m.get(format!("{key}_crore")));
        let number = |key: &str| {
            value(key)
                .and_then(Value::as_f64)
                .filter(|n| *n >= 0.0 && (n * 1e7).is_finite())
        };
        let comparison = m
            .get("compare")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let basis = match comparison.as_str() {
            "actual_vs_budget_estimate" | "actual" => Actual,
            "revised_vs_budget_estimate" | "revised" | "re_only" => Revised,
            _ if rule.starts_with("UB1-RE-") => Revised,
            _ if rule.starts_with("UB1-ACTUAL-") => Actual,
            _ if value("actual").is_some() || value("unspent").is_some() => Actual,
            _ if value("revised_estimate").is_some() || value("revised_cut").is_some() => Revised,
            _ => Unknown,
        };
        let budget = number("budget_estimate").filter(|v| *v > 0.0);
        let revised = number("revised_estimate");
        let actual = if basis == Actual {
            number("actual")
        } else {
            None
        };
        let comparison_amount = |measure: &str, gap: &str, observed: Option<f64>| {
            if (value("budget_estimate").is_some() && budget.is_none())
                || (value(measure).is_some() && observed.is_none())
                || (value(gap).is_some() && number(gap).is_none())
            {
                None
            } else if let (Some(be), Some(observed)) = (budget, observed) {
                // Keep the raw unrounded difference for bounds, percentage, and exposure checks
                // so 100%-unspent lines with 3rd-decimal budget estimates (e.g. 10.005 cr) do not
                // round up past `budget_estimate` and get silently discarded (HUB-10).
                Some(be - observed)
            } else {
                number(gap)
            }
        };
        let has_figures = [
            "budget_estimate",
            "revised_estimate",
            "actual",
            "unspent",
            "revised_cut",
        ]
        .iter()
        .any(|key| value(key).is_some());
        let amount = match basis {
            _ if !has_figures => Some(stored_inr / 1e7),
            Actual => comparison_amount("actual", "unspent", actual),
            Revised => comparison_amount("revised_estimate", "revised_cut", revised),
            Unknown => None,
        }
        .filter(|n| n.is_finite() && *n > 0.0 && budget.is_none_or(|be| *n <= be));
        let pct = amount
            .and_then(|n| match (budget, basis) {
                (Some(be), _) => Some(round2(100.0 * n / be).min(100.0)),
                (_, Actual) => number("unspent_pct"),
                (_, Revised) => number("revised_cut_pct"),
                _ => None,
            })
            .filter(|v| *v <= 100.0);
        Self {
            basis,
            budget,
            revised,
            actual,
            amount,
            pct,
        }
    }
}

fn normalize_amounts(metrics: &mut serde_json::Map<String, Value>) {
    for key in [
        "budget_estimate",
        "actual",
        "revised_estimate",
        "unspent",
        "revised_cut",
    ] {
        if let Some(value) = metrics.remove(&format!("{key}_crore")) {
            metrics.entry(key).or_insert(value);
        }
    }
}

/// Merge corrected figures before recalculating their dependent amounts. An
/// explicit null removes evidence and must win over an older alias or result.
pub(super) fn merge_correction(
    current: &Value,
    update: &Value,
    rule: &str,
) -> (Value, Option<f64>) {
    let mut merged = current.as_object().cloned().unwrap_or_default();
    let mut patch = update.as_object().cloned().unwrap_or_default();
    normalize_amounts(&mut patch);
    let changed = |key: &str| patch.contains_key(key);
    let figures = [
        "budget_estimate",
        "revised_estimate",
        "actual",
        "unspent",
        "revised_cut",
    ];
    let changed_amount = figures.iter().any(|key| changed(key));
    if changed_amount {
        normalize_amounts(&mut merged);
        if !changed("rows_added") {
            merged.remove("rows_added");
        }
    }
    if changed("actual") && !changed("actual_printed") {
        merged.remove("actual_printed");
    }
    if changed("revised_estimate") && !changed("revised_printed") {
        merged.remove("revised_printed");
    }
    merged.extend(patch.clone());
    let budget = merged
        .get("budget_estimate")
        .and_then(Value::as_f64)
        .filter(|be| *be > 0.0 && (*be * 1e7).is_finite());
    for (measure, gap, ratio, printed_flag) in [
        ("actual", "unspent", "unspent_pct", "actual_printed"),
        (
            "revised_estimate",
            "revised_cut",
            "revised_cut_pct",
            "revised_printed",
        ),
    ] {
        let inputs = changed("budget_estimate") || changed(measure);
        let raw_input_diff = budget
            .zip(
                merged
                    .get(measure)
                    .and_then(Value::as_f64)
                    .filter(|obs| *obs >= 0.0 && (*obs * 1e7).is_finite()),
            )
            .map(|(be, observed)| be - observed)
            .filter(|diff| (*diff * 1e7).is_finite());

        // HUB-10: When an editor revises ONLY `unspent`/`revised_cut` without touching
        // `budget_estimate` or `actual`/`revised_estimate`, remove the contradicted
        // `measure` component so `Shortfall::from_metrics` and stored JSON cannot diverge.
        if !inputs && changed(gap) {
            if let (Some(edited_gap), Some(existing_diff)) = (
                merged
                    .get(gap)
                    .and_then(Value::as_f64)
                    .filter(|g| *g >= 0.0 && (*g * 1e7).is_finite()),
                raw_input_diff,
            ) {
                if (existing_diff - edited_gap).abs() > 0.01 {
                    merged.remove(measure);
                    if !changed(printed_flag) {
                        merged.remove(printed_flag);
                    }
                }
            }
        }

        if inputs && !changed(gap) {
            // HUB-10: Never persist negative shortfall values when observed spending exceeds
            // `budget_estimate` (overspend).
            if let Some(amount) = raw_input_diff.filter(|diff| *diff >= 0.0) {
                merged.insert(gap.to_string(), Value::from(round2(amount)));
            } else {
                merged.remove(gap);
            }
        }
        if (inputs || changed(gap)) && !changed(ratio) {
            let diff_for_pct = if inputs && !changed(gap) {
                raw_input_diff.filter(|diff| *diff >= 0.0)
            } else {
                merged
                    .get(gap)
                    .and_then(Value::as_f64)
                    .filter(|diff| *diff >= 0.0 && (*diff * 1e7).is_finite())
            };
            let pct = budget
                .zip(diff_for_pct)
                .filter(|(be, diff)| *diff <= *be)
                .map(|(be, diff)| round2(100.0 * (diff / be)).min(100.0))
                .filter(|pct| pct.is_finite() && *pct >= 0.0 && *pct <= 100.0);
            if let Some(pct) = pct {
                merged.insert(ratio.to_string(), Value::from(pct));
            } else {
                merged.remove(ratio);
            }
        }
    }
    let result = Value::Object(merged);
    let gap = Shortfall::from_metrics(&result, rule, 0.0);
    let affected = changed("budget_estimate")
        || changed("compare")
        || match gap.basis {
            Comparison::Actual => changed("actual") || changed("unspent"),
            Comparison::Revised => changed("revised_estimate") || changed("revised_cut"),
            Comparison::Unknown => false,
        };
    let exposure = affected.then(|| round2(gap.amount.unwrap_or_default() * 1e7));
    (result, exposure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn merge_correction_clears_stale_printed_flags_when_figures_change() {
        let current = json!({
            "compare": "actual_vs_budget_estimate",
            "budget_estimate": 100.0,
            "revised_estimate": 0.0,
            "revised_printed": false,
            "actual": 0.0,
            "actual_printed": false,
            "unspent": 100.0,
            "unspent_pct": 100.0
        });
        let (merged, exposure) = merge_correction(
            &current,
            &json!({"actual": 60.0, "revised_estimate": 80.0}),
            "UB1",
        );
        assert_eq!(merged["actual"], json!(60.0));
        assert_eq!(merged["revised_estimate"], json!(80.0));
        assert!(merged.get("actual_printed").is_none());
        assert!(merged.get("revised_printed").is_none());
        assert_eq!(merged["unspent"], json!(40.0));
        assert_eq!(exposure, Some(40.0 * 1e7));

        let (explicit, _) = merge_correction(
            &current,
            &json!({"actual": 0.0, "actual_printed": true}),
            "UB1",
        );
        assert_eq!(explicit["actual_printed"], json!(true));
    }

    #[test]
    fn hub10_shortfall_preserves_third_decimal_full_unspent_and_reconciles_corrections() {
        // 1) 10.005 cr BE with 0.0 actual (100% unspent) must NOT be zeroed by premature round2.
        let m = json!({
            "compare": "actual_vs_budget_estimate",
            "budget_estimate": 10.005,
            "actual": 0.0
        });
        let sf = Shortfall::from_metrics(&m, "UB1-ACTUAL-ZERO", 0.0);
        assert_eq!(sf.amount, Some(10.005));
        assert_eq!(sf.pct, Some(100.0));

        // Editorial correction on 10.005 cr BE / 0.0 actual preserves exact ₹10,00,50,000 exposure
        // and clamps unspent_pct to 100.0 (not 100.05).
        let (merged_full, exp_full) = merge_correction(
            &json!({"compare": "actual_vs_budget_estimate", "budget_estimate": 10.005, "actual": 1.0}),
            &json!({"actual": 0.0}),
            "UB1",
        );
        assert_eq!(merged_full["unspent"], json!(10.01));
        assert_eq!(merged_full["unspent_pct"], json!(100.0));
        assert_eq!(exp_full, Some(100_050_000.0));

        // 2) Overspend (actual > budget_estimate) removes unspent/unspent_pct instead of storing negatives.
        let (merged_over, exp_over) = merge_correction(
            &json!({
                "compare": "actual_vs_budget_estimate",
                "budget_estimate": 100.0,
                "actual": 40.0,
                "unspent": 60.0,
                "unspent_pct": 60.0
            }),
            &json!({"actual": 120.0}),
            "UB1",
        );
        assert!(merged_over.get("unspent").is_none());
        assert!(merged_over.get("unspent_pct").is_none());
        assert_eq!(exp_over, Some(0.0));

        // 3) Isolated `unspent` edit reconciles stale `actual` so stored metrics and exposure match.
        let (merged_iso, exp_iso) = merge_correction(
            &json!({
                "compare": "actual_vs_budget_estimate",
                "budget_estimate": 100.0,
                "actual": 40.0,
                "actual_printed": true,
                "unspent": 60.0,
                "unspent_pct": 60.0
            }),
            &json!({"unspent": 25.0}),
            "UB1",
        );
        assert!(merged_iso.get("actual").is_none());
        assert!(merged_iso.get("actual_printed").is_none());
        assert_eq!(merged_iso["unspent"], json!(25.0));
        assert_eq!(merged_iso["unspent_pct"], json!(25.0));
        assert_eq!(exp_iso, Some(250_000_000.0));
    }
}
