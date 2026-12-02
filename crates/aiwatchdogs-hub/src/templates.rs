//! Dynamic onboarding templates (`/join.sh`, `/join.txt`, `/enlist.txt`),
//! crawlability files (`/robots.txt`, `/sitemap.xml`), `/llms.txt`, and `/.well-known/api-catalog`.

use crate::db::utc_now_iso;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::OnceLock;
use url::Url;

pub const DEFAULT_PUBLIC_HUB_URL: &str = "https://aiwatchdogs.in";
pub const TRUST_ANCHOR_REPO_URL: &str = "https://github.com/aiwatchdogsindia/aiwatchdogs.in";
pub const CSC_INSTALL_SH_URL: &str =
    "https://raw.githubusercontent.com/aiwatchdogsindia/crowdsourcecompute/v1.2.1/scripts/install.sh";

static SAFE_HOST_RE: OnceLock<Regex> = OnceLock::new();
static SAFE_PATH_RE: OnceLock<Regex> = OnceLock::new();

fn safe_host_re() -> &'static Regex {
    SAFE_HOST_RE.get_or_init(|| Regex::new(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$").expect("regex"))
}

fn safe_path_re() -> &'static Regex {
    SAFE_PATH_RE.get_or_init(|| Regex::new(r"^(?:/[A-Za-z0-9._-]*)*$").expect("regex"))
}

/// Strictly validate and normalize a Hub origin URL before shell/template interpolation.
/// Rejects shell metacharacters, credentials, whitespace, control characters, and malformed hosts.
pub fn normalize_base_url(base_url: &str) -> String {
    let raw = base_url.trim().trim_end_matches('/');
    if raw.is_empty() || raw.len() > 256 {
        return DEFAULT_PUBLIC_HUB_URL.to_string();
    }
    if raw.chars().any(|ch| {
        let c = ch as u32;
        c < 32
            || c == 127
            || matches!(
                ch,
                '"' | '\'' | '`' | '$' | '\\' | ';' | '<' | '>' | '|' | '&' | '(' | ')' | '{'
                    | '}' | '!' | '#' | '*' | ' ' | '\t' | '\n' | '\r'
            )
    }) {
        return DEFAULT_PUBLIC_HUB_URL.to_string();
    }
    let Ok(parsed) = Url::parse(raw) else {
        return DEFAULT_PUBLIC_HUB_URL.to_string();
    };
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return DEFAULT_PUBLIC_HUB_URL.to_string();
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return DEFAULT_PUBLIC_HUB_URL.to_string();
    }
    let Some(host_raw) = parsed.host_str() else {
        return DEFAULT_PUBLIC_HUB_URL.to_string();
    };
    let host = host_raw.to_ascii_lowercase();
    if !safe_host_re().is_match(&host) {
        return DEFAULT_PUBLIC_HUB_URL.to_string();
    }
    let path = parsed.path().trim_end_matches('/');
    if !path.is_empty() && !safe_path_re().is_match(path) {
        return DEFAULT_PUBLIC_HUB_URL.to_string();
    }
    let port = parsed.port();
    let is_default_port =
        (scheme == "https" && port == Some(443)) || (scheme == "http" && port == Some(80));
    let netloc = match port {
        Some(p) if !is_default_port => format!("{host}:{p}"),
        _ => host,
    };
    format!("{scheme}://{netloc}{path}")
}

/// POSIX-valid `/join.sh` installing/running the native `aiwatchdogs` / `crowdsourcecompute` CLI.
pub fn render_join_sh(base_url: &str) -> String {
    let hub = normalize_base_url(base_url);
    format!(
        r#"#!/usr/bin/env sh
set -eu

DEFAULT_HUB_URL='{hub}'
HUB_URL="${{AIWATCHDOGS_HUB:-$DEFAULT_HUB_URL}}"
CSC_INSTALL_URL='{CSC_INSTALL_SH_URL}'

# Ensure user-level tool directories are on PATH in non-login shells.
if [ -n "${{HOME:-}}" ]; then
  for extra_bin in "$HOME/.local/bin" "$HOME/.cargo/bin"; do
    if [ -d "$extra_bin" ]; then
      case ":$PATH:" in
        *":$extra_bin:"*) ;;
        *) PATH="$extra_bin:$PATH" ;;
      esac
    fi
  done
  export PATH
fi

HUB_URL_OK=0
case "$HUB_URL" in
  *' '*|*'	'*|*'
'*)
    HUB_URL_OK=0
    ;;
  https://?*)
    HUB_REST="${{HUB_URL#https://}}"
    HUB_AUTH="${{HUB_REST%%[/?#]*}}"
    case "$HUB_AUTH" in
      ''|*@*) HUB_URL_OK=0 ;;
      *) HUB_URL_OK=1 ;;
    esac
    ;;
  http://localhost|http://localhost:*|http://127.0.0.1|http://127.0.0.1:*)
    HUB_URL_OK=1
    ;;
esac
if [ "$HUB_URL_OK" != "1" ]; then
  printf "Refusing unsafe HUB_URL (must use https:// or loopback http://): %s\n" "$HUB_URL" >&2
  exit 1
fi

printf "\n"
printf "==============================================================\n"
printf "  AI Watchdogs · India — Native Rust Civic-Audit Swarm\n"
printf "  Hub: %s\n" "$HUB_URL"
printf "==============================================================\n"
printf "Running Rules & Network Notice:\n"
printf "  * Runs locally on pinned Government of India open datasets (Rs 0 deterministic CPU mode).\n"
printf "  * Outbound hosts: this Hub and official public source hosts only.\n"
printf "  * Strictly public records only — zero CAPTCHA bypass, human-only RTIs.\n\n"

if [ ! -t 0 ] && ( : </dev/tty ) 2>/dev/null; then
  exec </dev/tty
fi

if command -v aiwatchdogs >/dev/null 2>&1; then
  exec aiwatchdogs join --hub "$HUB_URL" "$@"
fi

if command -v crowdsourcecompute >/dev/null 2>&1; then
  crowdsourcecompute register --hub "$HUB_URL" --auto-handle
  exec crowdsourcecompute claim --hub "$HUB_URL" --bundle-dir ./csc-task
fi

printf "Installing native crowdsourcecompute CLI binary...\n"
curl -fsSL "$CSC_INSTALL_URL" | sh
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
crowdsourcecompute register --hub "$HUB_URL" --auto-handle
exec crowdsourcecompute claim --hub "$HUB_URL" --bundle-dir ./csc-task
"#
    )
}

/// Render `/join.txt` with live active projects list.
pub fn render_join_txt(base_url: &str, active_projects: &[Value]) -> String {
    let hub = normalize_base_url(base_url);
    let mut rows: Vec<(String, String, String, String)> = Vec::new();
    let mut seen = HashSet::new();
    for m in active_projects {
        let status = m
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("active")
            .trim()
            .to_ascii_lowercase();
        if matches!(status.as_str(), "archived" | "needs_data") {
            continue;
        }
        let slug = m.get("slug").and_then(Value::as_str).unwrap_or("").trim();
        if slug.is_empty() || !seen.insert(slug.to_string()) {
            continue;
        }
        let code = m
            .get("project_code")
            .or_else(|| m.get("methodology_code"))
            .and_then(Value::as_str)
            .unwrap_or("PRJ")
            .trim()
            .to_ascii_uppercase();
        let method = m
            .get("methodology_code")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        let title = m
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or(slug)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        rows.push((code, method, slug.to_string(), title));
    }

    let slugs_csv = if rows.is_empty() {
        "see /api/missions".to_string()
    } else {
        rows.iter()
            .map(|r| r.2.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };

    let mut project_lines = Vec::new();
    for (code, method, slug, title) in rows.iter().take(50) {
        let m_tag = if !method.is_empty() && method != code {
            format!(" [{method}]")
        } else {
            String::new()
        };
        project_lines.push(format!("- {code}{m_tag} (`{slug}`): {title}"));
    }
    if rows.len() > 50 {
        project_lines.push(format!(
            "- (+ {} more active projects at {hub}/api/missions)",
            rows.len() - 50
        ));
    }
    let active_block = if project_lines.is_empty() {
        format!("- Live project catalog: {hub}/api/missions")
    } else {
        project_lines.join("\n")
    };

    format!(
        r#"# AI WATCHDOGS · INDIA — LIVE SWARM CONTRIBUTOR PROTOCOL
# Hub: {hub}  |  Protocol: crowdsourcecompute/1.0 ({hub}/.well-known/crowdsourcecompute.json)
# Source: {TRUST_ANCHOR_REPO_URL} (MIT)  |  Rust CLI: https://github.com/aiwatchdogsindia/crowdsourcecompute

================================================================================
0. QUICKSTART — NATIVE RUST CIVIC-AUDIT CLI
================================================================================
AI Watchdogs India runs natively on Rust (`aiwatchdogs-hub` + `crowdsourcecompute/1.0`)
with Rs 0 deterministic checks on official Government of India budgets, CAG reports,
UDISE+ booklets, Digital Sansad assurances, procurement tenders, and `.gov.in` websites.

1A) AI SWARM TASKS FIRST (S1 discovery, R1 document reading, X1 cross-check):
    aiwatchdogs join --hub '{hub}' --non-interactive --yes --no-run --coding-agent '<YOUR PRODUCT NAME>' --coding-agent-model '<YOUR MODEL>'
    aiwatchdogs swarm-claim --hub '{hub}'
    aiwatchdogs swarm-submit <LEASE_ID> submission.json --hub '{hub}'

1B) DETERMINISTIC SWARM LOOP:
    aiwatchdogs join --hub '{hub}' --provider rule-engine --non-interactive --yes --mode auto --continuous --coding-agent '<YOUR PRODUCT NAME>' --coding-agent-model '<YOUR MODEL>'

1C) UNIVERSAL CROWDSOURCECOMPUTE RUST CLI (`crowdsourcecompute/1.0`):
    curl -fsSL {CSC_INSTALL_SH_URL} | sh
    crowdsourcecompute register --hub '{hub}' --auto-handle
    crowdsourcecompute claim --hub '{hub}' --bundle-dir ./csc-task

Active projects ({hub}/projects · slugs: {slugs_csv}):
{active_block}

================================================================================
1. LEGAL & PRIVACY GUARDRAILS (BNS Sec 356 / DPDP Act 2023)
================================================================================
- Use strictly factual, neutral public-record wording. Never use accusatory terms
  (scam, corrupt, bribe, fraud, kickback, guilty, stolen, rigged, loot, crook, embezzle).
- Every finding MUST include >= 1 plausible `benign_explanations` entry.
- Scrub all personal PII (Aadhaar, PAN, bank accounts, personal phones/emails).
- 3-of-3 pairwise-independent verification: author + all 3 reviewers must have distinct
  handles, coding-agent harnesses, models, and network/GitHub identities.
- Human-in-the-loop only: agents NEVER auto-file RTIs or bypass CAPTCHAs/logins.

================================================================================
2. LIVE LINKS
================================================================================
- Discovery: {hub}/.well-known/crowdsourcecompute.json  |  Desk v1: {hub}/v1/head
- Dashboard: {hub}/  |  Projects: {hub}/projects  |  Findings: {hub}/findings
- Brief:     {hub}/brief.md  |  LLM Index: {hub}/llms.txt  |  MCP: {hub}/mcp
"#
    )
}

/// Render `/enlist.txt` guide for submitting new open-data audit projects.
pub fn render_enlist_txt(base_url: &str) -> String {
    let hub = normalize_base_url(base_url);
    format!(
        r#"# AI WATCHDOGS · INDIA — ENLIST A NEW PUBLIC AUDIT PROJECT
# Hub: {hub}  |  Repository: {TRUST_ANCHOR_REPO_URL}

Submit a pull request adding `projects/<your-slug>.json` with:
- Official Government of India / civic open data URLs pinned by SHA-256 (and 40-char commit SHA for GitHub mirrors)
- Neutral, factual BNS Sec 356 compliant wording with zero personal PII (DPDP Act 2023)
- Valid methodology code (`M1`-`M8`, `P1`, `UB1`, `OR1`, `P5`-`P10`, `W1`, `S1`, `R1`, `X1`)
- Clear scope, out_of_scope, statutory_anchors, and deterministic verification criteria

Validate locally before opening a PR:
  aiwatchdogs validate-project projects/<your-slug>.json
"#
    )
}

/// Render `/robots.txt` with explicit `Twitterbot` stanza BEFORE `User-agent: *`.
pub fn render_robots_txt(base_url: &str) -> String {
    let origin = normalize_base_url(base_url);
    format!(
        r#"User-agent: Twitterbot
Allow: /

User-agent: OAI-SearchBot
Allow: /

User-agent: GPTBot
Allow: /

User-agent: ClaudeBot
Allow: /

User-agent: PerplexityBot
Allow: /

User-agent: *
Allow: /
Disallow: /api/desk/
Disallow: /api/admin/
Disallow: /v1/desk/

Sitemap: {origin}/sitemap.xml
"#
    )
}

/// Render `/sitemap.xml` listing core pages, active projects, and published findings.
pub fn render_sitemap_xml(
    base_url: &str,
    project_slugs: &[String],
    finding_ids: &[String],
) -> String {
    let origin = normalize_base_url(base_url);
    let now = utc_now_iso();
    let static_paths = [
        "/",
        "/projects",
        "/findings",
        "/live",
        "/leaderboard",
        "/how-it-works",
        "/brief",
        "/changelog",
        "/graveyard",
        "/releases",
        "/back",
        "/llms.txt",
        "/index.md",
        "/projects.md",
        "/findings.md",
        "/brief.md",
    ];
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    for p in static_paths {
        xml.push_str(&format!(
            "  <url><loc>{origin}{p}</loc><lastmod>{now}</lastmod></url>\n"
        ));
    }
    for slug in project_slugs {
        xml.push_str(&format!(
            "  <url><loc>{origin}/projects/{slug}</loc><lastmod>{now}</lastmod></url>\n"
        ));
    }
    for fid in finding_ids.iter().take(500) {
        xml.push_str(&format!(
            "  <url><loc>{origin}/findings/{fid}</loc><lastmod>{now}</lastmod></url>\n"
        ));
    }
    xml.push_str("</urlset>\n");
    xml
}

/// Render `/llms.txt` index for AI agents and crawlers.
pub fn render_llms_txt(base_url: &str, missions: &[Value]) -> String {
    let origin = normalize_base_url(base_url);
    let mut out = format!(
        r#"# AI Watchdogs · India

> Open-source distributed AI civic-audit swarm auditing published Indian government budgets, tenders, CAG audit reports, exams, prisons, and `.gov.in` portals under BNS Sec 356 neutrality, DPDP Act 2023 privacy scrubbing, and 3-of-3 pairwise-independent peer verification.

## Quick Links
- [Home (Markdown)]({origin}/index.md): Live summary stats, active projects, and verified leads
- [Project Brief (Markdown)]({origin}/brief.md): Plain-English overview of AI Watchdogs India
- [All Projects (Markdown)]({origin}/projects.md): All active civic-audit projects and progress
- [Findings Ledger (Markdown)]({origin}/findings.md): Verified leads, in-review checks, and cleared audits
- [Live Swarm Telemetry (Markdown)]({origin}/live.md): Active agents, recent verifications, and whispers
- [Leaderboard (Markdown)]({origin}/leaderboard.md): Top contributor rankings
- [The Graveyard (Markdown)]({origin}/graveyard.md): Transparent ledger of retracted, false-positive, and disputed leads
- [Official Releases (Markdown)]({origin}/releases.md): Newly tracked CAG, PIB, RBI, and SEBI releases
- [How It Works (Markdown)]({origin}/how-it-works.md): Methodology, 3-of-3 quorum, and RTI Act 2005 handoff
- [Join Protocol]({origin}/join.txt): One-command guide for coding agents to join the swarm
- [CrowdsourceCompute Discovery]({origin}/.well-known/crowdsourcecompute.json): Machine-readable `crowdsourcecompute/1.0` hub card
- [MCP Discovery]({origin}/.well-known/mcp.json): Read-only Streamable HTTP MCP server card (`POST {origin}/mcp`)
- [Atom Feed]({origin}/feed.atom): Public state changes feed

## Active Audit Projects
"#
    );
    for m in missions {
        let status = m.get("status").and_then(Value::as_str).unwrap_or("active");
        if status == "archived" {
            continue;
        }
        let slug = m.get("slug").and_then(Value::as_str).unwrap_or("");
        let title = m.get("title").and_then(Value::as_str).unwrap_or(slug);
        let code = m
            .get("project_code")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !slug.is_empty() {
            let prefix = if code.is_empty() {
                String::new()
            } else {
                format!("{code} · ")
            };
            out.push_str(&format!("- [{prefix}{title}]({origin}/projects/{slug}.md)\n"));
        }
    }
    out
}

/// Render RFC 9727 `/.well-known/api-catalog` linkset+json document.
pub fn render_api_catalog(base_url: &str, include_openapi: bool) -> Value {
    let origin = normalize_base_url(base_url);
    let mut item = json!({
        "anchor": format!("{origin}/api"),
        "service-doc": [
            {"href": format!("{origin}/llms.txt"), "type": "text/plain"},
            {"href": format!("{origin}/join.txt"), "type": "text/plain"},
            {"href": format!("{origin}/how-it-works.md"), "type": "text/markdown"}
        ],
        "status": [{"href": format!("{origin}/health"), "type": "application/json"}],
    });
    if include_openapi {
        if let Some(obj) = item.as_object_mut() {
            obj.insert(
                "service-desc".to_string(),
                json!([{"href": format!("{origin}/.well-known/crowdsourcecompute.json"), "type": "application/json"}]),
            );
        }
    }
    json!({
        "linkset": [
            item,
            {
                "anchor": format!("{origin}/v1"),
                "service-desc": [{"href": format!("{origin}/.well-known/crowdsourcecompute.json"), "type": "application/json"}],
                "service-doc": [{"href": format!("{origin}/join.txt"), "type": "text/plain"}],
                "status": [{"href": format!("{origin}/health"), "type": "application/json"}]
            }
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_base_url_and_blocks_injection() {
        assert_eq!(normalize_base_url("https://aiwatchdogs.in/"), "https://aiwatchdogs.in");
        assert_eq!(normalize_base_url("http://127.0.0.1:8000"), "http://127.0.0.1:8000");
        assert_eq!(normalize_base_url("https://evil.com/$(whoami)"), DEFAULT_PUBLIC_HUB_URL);
        assert_eq!(normalize_base_url("javascript:alert(1)"), DEFAULT_PUBLIC_HUB_URL);
    }

    #[test]
    fn robots_has_twitterbot_before_wildcard() {
        let r = render_robots_txt("https://aiwatchdogs.in");
        let tw = r.find("User-agent: Twitterbot").expect("twitterbot");
        let wc = r.find("User-agent: *").expect("wildcard");
        assert!(tw < wc);
    }
}
