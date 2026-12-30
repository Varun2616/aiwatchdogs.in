//! Plain-language headlines and briefs for cleared audit records (`status == "cleared"` or
//! `rule_triggered == "cleared_within_threshold"`).
//!
//! Cleared records often store machine-formatted engine summaries containing SHA-256 hashes,
//! CSV row indices, `Some(N)` Rust Debug output, or snake_case reason tokens. This writer turns
//! them into short, scannable plain English while leaving the raw fields intact for provenance.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::plain::common::{
    cap_first, clean_str, clean_val, clip, first_sentence, fmt_num_f64, metrics, num,
    sanitize_reader_text, BRIEF_MAX, HEADLINE_MAX,
};
use crate::safety::scan_forbidden_terms;

fn cleared_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\Acleared\s+audit\s*[:—-]\s*").expect("valid cleared_prefix_re")
    })
}

fn trailing_code_paren_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\s*\((?:[0-9]{4}_[A-Za-z0-9_/-]+|tsk-[A-Za-z0-9_-]+)\)\s*\z")
            .expect("valid trailing_code_paren_re")
    })
}

fn fy_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bFY(\d{4}-\d{2,4})\b").expect("valid fy_token_re"))
}

fn p7_cleared_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\AP7\s+cleared\s*\([^,)]+,\s*([a-z0-9_]+)\)\s*:\s*(.+)\z")
            .expect("valid p7_cleared_re")
    })
}

fn p7_competitive_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\A(\S+)\s+drew\s+(?:Some\((\d+)\)|None|(\d+))\s+effective\s+bid(?:\(s\)|s)?\s+and\s+winner\s+wins=(\d+)",
        )
        .expect("valid p7_competitive_re")
    })
}

fn p7_sha_check_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)executed\s+P7\s+([a-z0-9 -]+?)\s+check\s+on\s+([A-Za-z0-9_./-]+)(?:\s*\(([^)]*)\))?",
        )
        .expect("valid p7_sha_check_re")
    })
}

fn or1_scanned_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\AOR1\s+scanned\s+(\d+)\s+window(?:\(s\)|s)?\s+in\s+(.+?):\s*(\d+)\s+duplicate-billing/dual-claim\s+lead(?:\(s\)|s)?,\s*(\d+)\s+cleared\s*\((\d+)\s+legitimate\s+co-funding\s+excluded\),\s*(\d+)\s+unevaluable",
        )
        .expect("valid or1_scanned_re")
    })
}

fn engine_cleared_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\A(?:P\d+|UB1|OR1|M\d+|W1|R1|S1|X1)\s+cleared\s*\([^)]*\)\s*:\s*")
            .expect("valid engine_cleared_prefix_re")
    })
}

fn det_completed_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\ADeterministic\s+check\s+completed\s+for\s+'([^']+)'\s+with\s+(\d+)\s+cleared\s+record(?:\(s\)|s)?\s+and\s+zero\s+leads\s+exceeding\s+threshold",
        )
        .expect("valid det_completed_re")
    })
}

fn report_dup_year_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(Report\s+No\.?\s*\d+\s+of\s+(\d{4}))\s*\(\s*(\d{4})\s*\)")
            .expect("valid report_dup_year_re")
    })
}

fn report_page_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(Report\s+No\.?\s*\d+\s+of\s+(\d{4}))\s*\(\s*(\d{4})\s*,\s*p\.?\s*(\d+)\s*\)",
        )
        .expect("valid report_page_re")
    })
}

fn plural(n: u64, singular: &str, plural_word: &str) -> String {
    let fmt = fmt_num_f64(n as f64, 0);
    if n == 1 {
        format!("{fmt} {singular}")
    } else {
        format!("{fmt} {plural_word}")
    }
}

pub fn is_cleared_record(finding: &Value) -> bool {
    let st = clean_val(finding.get("status")).to_ascii_lowercase();
    if matches!(st.as_str(), "cleared" | "resolved_explained") {
        return true;
    }
    let rule = clean_val(finding.get("rule_triggered")).to_ascii_lowercase();
    if rule == "cleared_within_threshold" {
        return true;
    }
    let title = clean_val(finding.get("title"));
    cleared_prefix_re().is_match(&title)
}

fn clean_report_label(text: &str) -> String {
    let with_page = report_page_re().replace_all(text, |caps: &regex::Captures| {
        if caps.get(2).map(|m| m.as_str()) == caps.get(3).map(|m| m.as_str()) {
            format!("{} (p. {})", &caps[1], &caps[4])
        } else {
            caps[0].to_string()
        }
    });
    report_dup_year_re()
        .replace_all(&with_page, |caps: &regex::Captures| {
            if caps.get(2).map(|m| m.as_str()) == caps.get(3).map(|m| m.as_str()) {
                caps[1].to_string()
            } else {
                caps[0].to_string()
            }
        })
        .into_owned()
}

fn format_cleared_headline(finding: &Value) -> String {
    let raw = clean_val(finding.get("title"));
    let stripped = cleared_prefix_re().replace(&raw, "").into_owned();
    let base = if stripped.is_empty() { raw } else { stripped };
    let base = clean_report_label(&base);
    let base = fy_token_re().replace_all(&base, "$1").into_owned();

    // Common cleared task title shape: "Authority, State · 2023-24 · Subject (TENDER_ID)"
    let parts: Vec<String> = base
        .split('·')
        .map(clean_str)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() >= 3 {
        let authority = &parts[0];
        let middle = &parts[1];
        let raw_subject = parts[2..].join(" — ");
        let subject_clean = trailing_code_paren_re()
            .replace(&raw_subject, "")
            .trim()
            .to_string();
        let subject = if subject_clean.is_empty() {
            raw_subject
        } else {
            subject_clean
        };
        let looks_like_year = middle
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == '–');
        let candidate = if looks_like_year {
            format!("{subject} — {authority} ({middle})")
        } else {
            format!("{subject} — {authority}")
        };
        return clip(&sanitize_reader_text(&candidate), HEADLINE_MAX);
    }

    let cleaned = trailing_code_paren_re()
        .replace(&base, "")
        .trim()
        .to_string();
    let cleaned = if cleaned.is_empty() { base } else { cleaned };
    let cleaned = sanitize_reader_text(&cleaned);
    if cleaned.is_empty() {
        "Checked record — nothing flagged".to_string()
    } else {
        clip(&cleaned, HEADLINE_MAX)
    }
}

fn render_p7_cleared(finding: &Value, raw_summary: &str) -> Option<String> {
    if let Some(caps) = p7_cleared_re().captures(raw_summary) {
        let reason = caps[1].to_ascii_lowercase();
        let rest = caps[2].trim();
        let m = metrics(finding);
        let metric_ref = m
            .and_then(|mm| mm.get("tender_id").or_else(|| mm.get("tender_ref")))
            .and_then(Value::as_str)
            .map(clean_str)
            .filter(|s| !s.is_empty());

        if reason == "cleared_competitive" {
            if let Some(c) = p7_competitive_re().captures(rest) {
                let tref = metric_ref.as_deref().unwrap_or(&c[1]);
                let bids = c
                    .get(2)
                    .or_else(|| c.get(3))
                    .and_then(|m| m.as_str().parse::<u64>().ok())
                    .or_else(|| {
                        m.and_then(|mm| num(mm.get("effective_bids")))
                            .filter(|&v| v >= 0.0)
                            .map(|v| v.round() as u64)
                    });
                let wins = c[4].parse::<u64>().ok().or_else(|| {
                    m.and_then(|mm| num(mm.get("winner_total_wins")))
                        .filter(|&v| v >= 0.0)
                        .map(|v| v.round() as u64)
                });
                return Some(match (bids, wins) {
                    (Some(b), Some(w)) if w > 0 => format!(
                        "Checked tender {tref}: {} recorded and the winner's {} stayed within normal thresholds.",
                        plural(b, "bid", "bids"),
                        plural(w, "award", "awards"),
                    ),
                    (Some(b), _) => format!(
                        "Checked tender {tref}: {} recorded and nothing exceeded audit thresholds.",
                        plural(b, "bid", "bids"),
                    ),
                    (None, Some(w)) if w > 0 => format!(
                        "Checked tender {tref}: the winner's {} stayed within normal thresholds and nothing was flagged.",
                        plural(w, "award", "awards"),
                    ),
                    _ => format!(
                        "Checked tender {tref}: the official record stayed within normal thresholds and nothing was flagged."
                    ),
                });
            }
        }
        if reason == "cleared_cancelled_or_retendered" {
            let tref = metric_ref
                .as_deref()
                .or_else(|| rest.split_whitespace().next())
                .unwrap_or("record");
            return Some(format!(
                "Checked tender {tref}: no active award was recorded (cancelled or retendered), so nothing was flagged."
            ));
        }
        if reason == "cleared_exempt" {
            let tref = metric_ref
                .as_deref()
                .or_else(|| rest.split_whitespace().next())
                .unwrap_or("record");
            return Some(format!(
                "Checked tender {tref}: a recorded statutory or proprietary exemption applies, so nothing was flagged."
            ));
        }
        if reason == "cleared_de_minimis" {
            let tref = metric_ref.as_deref().unwrap_or("this tender");
            return Some(format!(
                "Checked tender {tref}: the contract value is below the ₹5 lakh threshold with no repeat-winner streak."
            ));
        }
        let cleaned = sanitize_reader_text(rest);
        if !cleaned.is_empty() {
            return Some(cap_first(&cleaned));
        }
    }

    if let Some(caps) = p7_sha_check_re().captures(raw_summary) {
        let check_kind = clean_str(&caps[1]).to_ascii_lowercase();
        let tref = clean_str(&caps[2]);
        let paren = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        // Drop CSV row numbers / 0-indexed hints from parenthetical notes, keeping useful place/year context.
        let kept_parts: Vec<String> = paren
            .split(';')
            .map(clean_str)
            .filter(|part| {
                let low = part.to_ascii_lowercase();
                !part.is_empty()
                    && !low.contains("data row")
                    && !low.contains("0-indexed")
                    && !low.contains("row ")
            })
            .map(|part| fy_token_re().replace_all(&part, "$1").into_owned())
            .collect();
        let rule_phrase = if check_kind.contains("repeat") {
            "repeat-winner rules"
        } else if check_kind.contains("single") {
            "single-bidder rules"
        } else {
            "procurement rules"
        };
        let context = if kept_parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", clip(&kept_parts.join("; "), 80))
        };
        return Some(format!(
            "Checked tender {tref}{context} against {rule_phrase}. The official record stayed within normal thresholds and nothing was flagged."
        ));
    }

    None
}

fn render_or1_cleared(raw_summary: &str) -> Option<String> {
    let caps = or1_scanned_re().captures(raw_summary)?;
    let windows = caps[1].parse::<u64>().ok()?;
    let report = clean_report_label(clean_str(&caps[2]).as_str());
    let cleared = caps[4].parse::<u64>().ok()?;
    let cofunding = caps[5].parse::<u64>().ok().unwrap_or(0);
    let report_label = if report.to_ascii_lowercase().starts_with("cag ") {
        report
    } else {
        format!("CAG {report}")
    };
    let mut sentence = format!(
        "Checked {} in {report_label}: nothing flagged for duplicate billing or dual claims ({} cleared",
        plural(windows, "passage", "passages"),
        plural(cleared, "passage", "passages"),
    );
    if cofunding > 0 {
        sentence.push_str(&format!(
            "; {} of legitimate co-funding excluded",
            plural(cofunding, "case", "cases")
        ));
    }
    sentence.push_str(").");
    Some(sentence)
}

/// Render `(headline, brief)` for a cleared finding record.
pub fn render(finding: &Value) -> (String, String) {
    let headline = format_cleared_headline(finding);
    let raw_summary = clean_val(finding.get("summary"));

    let brief = render_p7_cleared(finding, &raw_summary)
        .or_else(|| render_or1_cleared(&raw_summary))
        .or_else(|| {
            det_completed_re().captures(&raw_summary).map(|caps| {
                let n = caps[2].parse::<u64>().unwrap_or(0);
                if n > 0 {
                    format!(
                        "Checked {} in the official record; nothing exceeded audit thresholds.",
                        plural(n, "entry", "entries")
                    )
                } else {
                    "Checked the official record; nothing exceeded audit thresholds.".to_string()
                }
            })
        })
        .unwrap_or_else(|| {
            let stripped = engine_cleared_prefix_re()
                .replace(&raw_summary, "")
                .into_owned();
            let cleaned = sanitize_reader_text(&stripped);
            let sentence = first_sentence(&cleaned);
            if sentence.is_empty() {
                "Checked the official record; nothing exceeded audit thresholds.".to_string()
            } else {
                cap_first(&clip(&sentence, BRIEF_MAX))
            }
        });

    if !scan_forbidden_terms(&format!("{headline} {brief}")).is_empty() {
        return (
            "Checked record — nothing flagged".to_string(),
            "Checked the official record; nothing exceeded audit thresholds.".to_string(),
        );
    }
    (headline, brief)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cleans_p7_competitive_cleared_and_strips_rust_debug_some() {
        let f = json!({
            "status": "cleared",
            "rule_triggered": "cleared_within_threshold",
            "methodology_code": "P7",
            "title": "Cleared audit: Food Civil Supplies and Consumer Affairs Department, Assam · FY2022-23 · Appointment of Mandi Handling Agent",
            "summary": "P7 cleared (p7-rw-2022-15127, cleared_competitive): 2022_FCS_27644_37 drew Some(5) effective bid(s) and winner wins=3 stayed within norms.",
            "anomaly_metrics": {"effective_bids": 5, "winner_total_wins": 3}
        });
        let (hl, br) = render(&f);
        assert!(
            !hl.to_ascii_lowercase().starts_with("cleared audit:"),
            "{hl}"
        );
        assert!(hl.contains("Appointment of Mandi Handling Agent"), "{hl}");
        assert!(!br.contains("Some("), "{br}");
        assert!(!br.contains("cleared_competitive"), "{br}");
        assert!(!br.contains("p7-rw-2022-15127"), "{br}");
        assert!(br.contains("5 bids"), "{br}");
        assert!(br.contains("3 awards"), "{br}");
    }

    #[test]
    fn cleans_p7_sha256_and_csv_row_cleared_notes() {
        let f = json!({
            "status": "cleared",
            "rule_triggered": "cleared_within_threshold",
            "methodology_code": "P7",
            "title": "Cleared audit: HPSEBL, Himachal Pradesh · FY2023-24 · PED-17-2023-24 (2023_HPSEB_74823_1)",
            "summary": "Verified primary-source SHA-256 (d4a0846bbe9179f7e1c9df7e7cf275785c9a99ef1b1e573fa3104a4c9a170383) and executed P7 repeat-winner check on 2023_HPSEB_74823_1 (CSV data row 14798; HPSEBL, CE(OP) South, SE(OP) Solan, Parwanoo, FY2023-24)."
        });
        let (hl, br) = render(&f);
        assert!(!hl.contains("Cleared audit:"), "{hl}");
        assert!(!hl.contains("2023_HPSEB_74823_1"), "{hl}");
        assert!(!br.contains("d4a0846bbe9179f7"), "{br}");
        assert!(!br.contains("CSV data row"), "{br}");
        assert!(!br.contains("0-indexed"), "{br}");
        assert!(br.contains("Checked tender 2023_HPSEB_74823_1"), "{br}");
        assert!(br.contains("nothing was flagged"), "{br}");
    }

    #[test]
    fn cleans_or1_scanned_cleared_summary() {
        let f = json!({
            "status": "cleared",
            "rule_triggered": "cleared_within_threshold",
            "methodology_code": "OR1",
            "title": "Cleared audit: Report No. 19 of 2025 (2025, p.64): duplicate billing check",
            "summary": "OR1 scanned 2 window(s) in Report No. 19 of 2025 (2025): 0 duplicate-billing/dual-claim lead(s), 2 cleared (0 legitimate co-funding excluded), 0 unevaluable."
        });
        let (hl, br) = render(&f);
        assert!(!hl.contains("Cleared audit:"), "{hl}");
        assert!(hl.contains("Report No. 19 of 2025 (p. 64)"), "{hl}");
        assert!(!br.contains("window(s)"), "{br}");
        assert!(!br.contains("lead(s)"), "{br}");
        assert!(
            br.contains("Checked 2 passages in CAG Report No. 19 of 2025"),
            "{br}"
        );
    }
}
