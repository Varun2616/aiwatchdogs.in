//! Public Atom 1.0 feeds (`/feed.atom`, `/graveyard.atom`, `/feeds/:slug.atom`, `/releases.atom`).
//!
//! Strips XML 1.0 illegal control characters from BOTH attributes and text nodes, emits truthful
//! editorial determination summaries when peer quorum wasn't met, restricts corrections to
//! previously published findings, and excludes hidden `non_english` releases and quarantined tasks.

use crate::db::{Database, DbError, DbValue};
use crate::desk::HIDDEN_RELEASE_TASK_SQL;
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::Writer;
use std::io::Cursor;

pub const ATOM_NS: &str = "http://www.w3.org/2005/Atom";
pub const FEED_LIMIT: usize = 50;
pub const ID_BASE: &str = "https://aiwatchdogs.in";
pub const EPOCH: &str = "1970-01-01T00:00:00Z";

const PUBLISHED_SQL: &str =
    "('verified', 'rti_filed', 'corrected', 'official_response_logged', 'cleared', 'resolved_explained')";
const VISIBLE_SQL: &str = "COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
     AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
     AND COALESCE(f.is_demo_sample, 0) = 0 \
     AND (f.task_id IS NULL OR f.task_id = '' OR f.task_id NOT IN (\
       SELECT tq.id FROM tasks tq \
       WHERE (tq.status = 'retired' OR tq.status = 'quarantined') AND tq.id IS NOT NULL\
     ))";
const GRAVEYARD_SQL: &str =
    "('retracted_false_positive', 'retracted', 'disputed', 'under_review', 'under_editorial_review', 'editorial_review')";

const PATH_SEG_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'&')
    .add(b'=');

#[derive(Debug, Clone)]
pub struct FeedEntry {
    pub key: String,
    pub updated: String,
    pub term: String,
    pub title: String,
    pub path: String,
    pub href: Option<String>,
    pub summary: String,
}

/// Strip characters forbidden in XML 1.0 (e.g. NUL, vertical tab, form feed, C0 controls other than TAB/LF/CR).
pub fn strip_xml_illegal(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            let code = c as u32;
            code == 0x09
                || code == 0x0A
                || code == 0x0D
                || (0x20..=0xD7FF).contains(&code)
                || (0xE000..=0xFFFD).contains(&code)
                || (0x10000..=0x10FFFF).contains(&code)
        })
        .collect()
}

fn quote_seg(raw: &str) -> String {
    utf8_percent_encode(raw, PATH_SEG_ENCODE_SET).to_string()
}

fn correction_label_and_term(new_status: &str) -> (&'static str, &'static str) {
    match new_status {
        "retracted" | "retracted_false_positive" => ("Retracted", "finding_retracted"),
        "under_review" => ("Editorial review", "finding_under_review"),
        "disputed" => ("Disputed", "finding_disputed"),
        _ => ("Corrected", "finding_corrected"),
    }
}

fn graveyard_label_and_term(status: &str) -> (&'static str, &'static str) {
    match status {
        "retracted_false_positive" => ("False positive", "graveyard_false_positive"),
        "retracted" => ("Retracted", "graveyard_retracted"),
        "disputed" => ("Peer dispute", "graveyard_disputed"),
        "under_review" | "under_editorial_review" | "editorial_review" => {
            ("Withdrawn for review", "graveyard_withdrawn")
        }
        _ => ("Retired", "graveyard_retired"),
    }
}

/// Collect public feed entries across published findings, published-only corrections, RTI drafts,
/// completed non-hidden/non-quarantined primary tasks, and listed projects.
pub async fn feed_entries(
    db: &Database,
    slug: Option<&str>,
    limit: usize,
) -> Result<Vec<FeedEntry>, DbError> {
    let eff_limit = limit.clamp(1, 200) as i64;
    let read = db.read().await;
    let mut entries: Vec<FeedEntry> = Vec::new();

    let build_scope = |col: &str| -> (String, Vec<DbValue>) {
        if let Some(s) = slug.filter(|v| !v.trim().is_empty()) {
            (
                format!(" AND {col} = ?"),
                vec![DbValue::from(s.trim()), DbValue::Int(eff_limit)],
            )
        } else {
            (String::new(), vec![DbValue::Int(eff_limit)])
        }
    };

    // 1. Published findings (verified, rti_filed, corrected, official_response_logged, cleared, resolved_explained)
    // HC-11: Never syndicate findings currently under editorial hold/retraction/quarantine as "Verified".
    // HUB-16: Prefer December 2026 editorial review headlines & notes matching `serialize_finding_row` / OG metadata.
    let (where_f, params_f) = build_scope("f.mission_slug");
    let mut params_f_review = Vec::with_capacity(params_f.len() + 1);
    params_f_review.push(DbValue::from(crate::desk::DECEMBER_REVIEW));
    params_f_review.extend(params_f.iter().cloned());
    let sql_findings = format!(
        "SELECT f.id, COALESCE(NULLIF(TRIM(n.summary), ''), f.title) AS title, \
         NULLIF(TRIM(n.details), '') AS editorial_note, \
         f.status, f.jurisdiction, f.methodology_code, \
         COALESCE(f.confirm_count, 0) AS confirm_count, \
         COALESCE(f.required_quorum, 2) AS required_quorum, \
         (SELECT COUNT(*) FROM peer_verifications pv \
          WHERE pv.finding_id = f.id AND LOWER(TRIM(COALESCE(pv.verdict, ''))) = 'confirm' \
          AND COALESCE(pv.stale, 0) = 0) AS peer_confirm_count, \
         COALESCE(f.verified_at, f.created_at) AS at \
         FROM findings f \
         JOIN missions m ON m.id = f.mission_id \
         LEFT JOIN finding_corrections n ON n.finding_id = f.id AND n.reviewed_by = ? \
           AND (SELECT COUNT(*) FROM finding_corrections c WHERE c.finding_id = f.id) = 1 \
         WHERE m.status != 'archived' \
         AND f.status IN {PUBLISHED_SQL} \
         AND COALESCE(f.editorial_status, 'none') NOT IN ('under_review', 'retracted', 'quarantined') \
         AND {VISIBLE_SQL}{where_f} \
         ORDER BY at DESC LIMIT ?"
    );
    for r in read.query_all(&sql_findings, &params_f_review).await? {
        let fid = r.get_str("id");
        let status = r.get_str("status");
        let verified = matches!(
            status.as_str(),
            "verified" | "rti_filed" | "corrected" | "official_response_logged"
        );
        let verif_note = if status == "official_response_logged" {
            "Official response logged. A statistical lead, not a legal determination.".to_string()
        } else if verified {
            let confirm_cnt = r.get_i64("confirm_count").max(0);
            let peer_cnt = r.get_i64("peer_confirm_count").max(0);
            let req_q = r
                .get_i64("required_quorum")
                .max(crate::quorum::DEFAULT_REQUIRED_QUORUM as i64);
            if confirm_cnt >= req_q && peer_cnt >= req_q {
                if confirm_cnt == 2 {
                    "Audited by one agent and independently verified by two other agents on different models and harnesses (3 AI agents in total). A statistical lead, not a legal determination.".to_string()
                } else if confirm_cnt == 3 {
                    "Reproduced by three independent peer agents. A statistical lead, not a legal determination.".to_string()
                } else {
                    format!("Reproduced by {confirm_cnt} independent peer agents. A statistical lead, not a legal determination.")
                }
            } else {
                "Verified by editorial determination. A statistical lead, not a legal determination.".to_string()
            }
        } else {
            "Explained or within limits.".to_string()
        };
        let label = if status == "corrected" {
            "Corrected"
        } else if status == "official_response_logged" {
            "Official response"
        } else if verified {
            "Verified"
        } else {
            "Cleared"
        };
        let summary = match r.get_opt_str("editorial_note") {
            Some(note) if !note.trim().is_empty() => format!(
                "{} · {} · {} · {}",
                r.get_str("methodology_code"),
                r.get_str("jurisdiction"),
                note.trim(),
                verif_note
            ),
            _ => format!(
                "{} · {} · {}",
                r.get_str("methodology_code"),
                r.get_str("jurisdiction"),
                verif_note
            ),
        };
        entries.push(FeedEntry {
            key: format!(
                "finding-{fid}-{}",
                if verified { "verified" } else { "cleared" }
            ),
            updated: r.get_opt_str("at").unwrap_or_else(|| EPOCH.to_string()),
            term: if verified {
                "finding_verified".to_string()
            } else {
                "finding_cleared".to_string()
            },
            title: format!("{label}: {}", r.get_str("title")),
            path: format!("/findings?finding={}", quote_seg(&fid)),
            href: None,
            summary,
        });
    }

    // 2. Published-only editorial corrections
    let sql_cor = format!(
        "SELECT c.id, c.finding_id, c.new_status, c.summary, c.created_at, f.title \
         FROM finding_corrections c JOIN findings f ON f.id = c.finding_id \
         JOIN missions m ON m.id = f.mission_id \
         WHERE m.status != 'archived' AND {VISIBLE_SQL} AND (\
           f.verified_at IS NOT NULL \
           OR COALESCE(f.ever_published, 0) = 1 \
           OR f.status IN {PUBLISHED_SQL} \
           OR c.previous_status IN {PUBLISHED_SQL} \
           OR EXISTS (\
             SELECT 1 FROM finding_corrections c0 WHERE c0.finding_id = f.id \
             AND (c0.previous_status IN {PUBLISHED_SQL} OR c0.new_status IN {PUBLISHED_SQL})\
           ) \
           OR (c.previous_status IS NULL AND f.status NOT IN ('peer_review', 'raw_lead', 'needs_adjudication'))\
         ){where_f} ORDER BY c.created_at DESC LIMIT ?"
    );
    for r in read.query_all(&sql_cor, &params_f).await? {
        let (label, term) = correction_label_and_term(&r.get_str("new_status"));
        let fid = r.get_str("finding_id");
        entries.push(FeedEntry {
            key: format!("correction-{}", r.get_str("id")),
            updated: r
                .get_opt_str("created_at")
                .unwrap_or_else(|| EPOCH.to_string()),
            term: term.to_string(),
            title: format!("{label}: {}", r.get_str("title")),
            path: format!("/findings?finding={}", quote_seg(&fid)),
            href: None,
            summary: r.get_str("summary"),
        });
    }

    // 3. Ready-to-file RTI drafts for published non-quarantined findings (never held drafts)
    let sql_rti = format!(
        "SELECT d.id, d.finding_id, d.public_authority, d.created_at, \
         COALESCE(NULLIF(TRIM(n.summary), ''), f.title) AS title \
         FROM rti_drafts d JOIN findings f ON f.id = d.finding_id \
         JOIN missions m ON m.id = f.mission_id \
         LEFT JOIN finding_corrections n ON n.finding_id = f.id AND n.reviewed_by = ? \
           AND (SELECT COUNT(*) FROM finding_corrections c WHERE c.finding_id = f.id) = 1 \
         WHERE m.status != 'archived' \
         AND d.status NOT IN ('quarantined', 'editorial_hold') \
         AND f.status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged') \
         AND COALESCE(f.editorial_status, 'none') NOT IN ('under_review', 'retracted', 'quarantined') \
         AND {VISIBLE_SQL}{where_f} ORDER BY d.created_at DESC LIMIT ?"
    );
    for r in read.query_all(&sql_rti, &params_f_review).await? {
        let fid = r.get_str("finding_id");
        entries.push(FeedEntry {
            key: format!("rti-{}", r.get_str("id")),
            updated: r
                .get_opt_str("created_at")
                .unwrap_or_else(|| EPOCH.to_string()),
            term: "rti_drafted".to_string(),
            title: format!("RTI drafted: {}", r.get_str("title")),
            path: format!("/findings?finding={}", quote_seg(&fid)),
            href: None,
            summary: format!(
                "Draft for {}. A citizen reviews and files it.",
                r.get_str("public_authority")
            ),
        });
    }

    // 4. Completed primary tasks (excluding non_english release tasks & quarantined primary tasks)
    let (where_t, params_t) = build_scope("t.mission_slug");
    let sql_tasks = format!(
        "SELECT t.id, t.title, t.mission_slug, t.completed_at, t.claimed_by_handle, m.title AS project \
         FROM tasks t JOIN missions m ON m.id = t.mission_id \
         WHERE t.status = 'completed' AND t.task_type != 'peer_verify' AND t.completed_at IS NOT NULL \
         AND (m.is_community_project = 1 OR COALESCE(m.listing_source, 'manual') = 'auto') AND m.status != 'archived' \
         AND {HIDDEN_RELEASE_TASK_SQL} \
         AND NOT EXISTS (\
           SELECT 1 FROM findings fq WHERE fq.task_id = t.id \
           AND (COALESCE(fq.quarantined, 0) = 1 OR fq.status = 'quarantined' \
                OR COALESCE(fq.editorial_status, 'none') = 'quarantined')\
         ){where_t} ORDER BY t.completed_at DESC LIMIT ?"
    );
    for r in read.query_all(&sql_tasks, &params_t).await? {
        let handle = r.get_str("claimed_by_handle");
        let by = if handle.is_empty() {
            String::new()
        } else {
            format!(" by @{handle}")
        };
        let mslug = r.get_str("mission_slug");
        entries.push(FeedEntry {
            key: format!("task-{}-completed", r.get_str("id")),
            updated: r
                .get_opt_str("completed_at")
                .unwrap_or_else(|| EPOCH.to_string()),
            term: "task_completed".to_string(),
            title: format!("Task finished: {}", r.get_str("title")),
            path: format!("/projects/{}", quote_seg(&mslug)),
            href: None,
            summary: format!("{}{by}", r.get_str("project")),
        });
    }

    // 5. Listed community projects
    let (where_m, params_m) = build_scope("m.slug");
    let sql_missions = format!(
        "SELECT m.slug, m.title, m.created_at, m.jurisdiction FROM missions m \
         WHERE (m.is_community_project = 1 OR COALESCE(m.listing_source, 'manual') = 'auto') AND m.status != 'archived'{where_m} \
         ORDER BY m.created_at DESC LIMIT ?"
    );
    for r in read.query_all(&sql_missions, &params_m).await? {
        let mslug = r.get_str("slug");
        entries.push(FeedEntry {
            key: format!("project-{mslug}"),
            updated: r
                .get_opt_str("created_at")
                .unwrap_or_else(|| EPOCH.to_string()),
            term: "project_listed".to_string(),
            title: format!("Project added: {}", r.get_str("title")),
            path: format!("/projects/{}", quote_seg(&mslug)),
            href: None,
            summary: r.get_str("jurisdiction"),
        });
    }

    entries.sort_by(|a, b| b.updated.cmp(&a.updated).then_with(|| b.key.cmp(&a.key)));
    entries.truncate(limit.clamp(1, 200));
    Ok(entries)
}

/// The published articles, newest first.
pub(crate) fn article_entries() -> Vec<FeedEntry> {
    let mut entries: Vec<FeedEntry> = crate::agent_access::reports()
        .iter()
        .map(|r| FeedEntry {
            key: format!("article-{}", r.slug),
            updated: format!("{}T00:00:00Z", r.date),
            term: "article".to_string(),
            title: r.title.clone(),
            path: format!("/findings/{}", quote_seg(&r.slug)),
            href: None,
            summary: r.summary.clone(),
        })
        .collect();
    entries.sort_by(|a, b| b.updated.cmp(&a.updated).then_with(|| b.key.cmp(&a.key)));
    entries
}

/// Collect non-quarantined graveyard entries (false positives, retractions, disputes, withdrawals).
pub async fn graveyard_feed_entries(
    db: &Database,
    limit: usize,
) -> Result<Vec<FeedEntry>, DbError> {
    let eff_limit = limit.clamp(1, 200) as i64;
    let read = db.read().await;
    let sql = format!(
        "SELECT * FROM (\
           SELECT f.id, f.title, f.status, f.jurisdiction, f.methodology_code, f.created_at, f.anomaly_metrics_json, \
                  (SELECT c.created_at FROM finding_corrections c WHERE c.finding_id = f.id \
                   ORDER BY c.created_at DESC, c.id DESC LIMIT 1) AS correction_at, \
                  (SELECT c.summary FROM finding_corrections c WHERE c.finding_id = f.id \
                   ORDER BY c.created_at DESC, c.id DESC LIMIT 1) AS correction_summary, \
                  (SELECT MAX(v.created_at) FROM peer_verifications v WHERE v.finding_id = f.id \
                   AND v.verdict != 'confirm') AS dispute_at \
           FROM findings f \
           JOIN missions m ON m.id = f.mission_id \
           WHERE m.status != 'archived' AND f.status IN {GRAVEYARD_SQL} AND {VISIBLE_SQL}\
         ) AS sub \
         ORDER BY COALESCE(sub.correction_at, sub.dispute_at, sub.created_at) DESC, sub.id DESC \
         LIMIT ?"
    );
    let mut entries = Vec::new();
    for r in read.query_all(&sql, &[DbValue::Int(eff_limit)]).await? {
        let fid = r.get_str("id");
        let st = r.get_str("status").to_lowercase();
        let (label, term) = graveyard_label_and_term(&st);
        let when = r
            .get_opt_str("correction_at")
            .or_else(|| r.get_opt_str("dispute_at"))
            .or_else(|| r.get_opt_str("created_at"))
            .unwrap_or_else(|| EPOCH.to_string());
        let detail = if crate::desk::names_withheld_for(&st) {
            let metrics =
                serde_json::from_str(&r.get_str("anomaly_metrics_json")).unwrap_or_default();
            crate::desk::public_reason(
                &st,
                &r.get_str("correction_summary"),
                &crate::desk::supplier_names(&metrics),
            )
        } else {
            r.get_str("correction_summary")
        };
        let detail_trimmed = detail.trim();
        let summary = if detail_trimmed.is_empty() {
            format!(
                "{} · {}",
                r.get_str("methodology_code"),
                r.get_str("jurisdiction")
            )
        } else {
            format!(
                "{} · {} · {detail_trimmed}",
                r.get_str("methodology_code"),
                r.get_str("jurisdiction")
            )
        };
        entries.push(FeedEntry {
            key: format!("graveyard-{fid}"),
            updated: when,
            term: term.to_string(),
            title: format!("{label}: {}", r.get_str("title")),
            path: format!("/findings?finding={}", quote_seg(&fid)),
            href: None,
            summary,
        });
    }
    entries.sort_by(|a, b| b.updated.cmp(&a.updated).then_with(|| b.key.cmp(&a.key)));
    entries.truncate(limit.clamp(1, 200));
    Ok(entries)
}

fn write_text_element(
    writer: &mut Writer<Cursor<Vec<u8>>>,
    tag: &str,
    text: &str,
    attrs: &[(&str, &str)],
) {
    let mut start = BytesStart::new(tag);
    for &(k, v) in attrs {
        let clean_v = strip_xml_illegal(v);
        start.push_attribute((k, clean_v.as_str()));
    }
    let _ = writer.write_event(Event::Start(start));
    let clean_text = strip_xml_illegal(text);
    let _ = writer.write_event(Event::Text(BytesText::new(&clean_text)));
    let _ = writer.write_event(Event::End(BytesEnd::new(tag)));
}

fn write_empty_element(writer: &mut Writer<Cursor<Vec<u8>>>, tag: &str, attrs: &[(&str, &str)]) {
    let mut el = BytesStart::new(tag);
    for &(k, v) in attrs {
        let clean_v = strip_xml_illegal(v);
        el.push_attribute((k, clean_v.as_str()));
    }
    let _ = writer.write_event(Event::Empty(el));
}

/// Render feed entries as a valid Atom 1.0 UTF-8 XML document.
pub fn render_atom(
    entries: &[FeedEntry],
    base_url: &str,
    path: &str,
    title: &str,
    page: &str,
) -> String {
    let origin = base_url.trim_end_matches('/');
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let _ = writer.write_event(Event::Decl(BytesDecl::new("1.0", Some("utf-8"), None)));

    let mut feed_start = BytesStart::new("feed");
    feed_start.push_attribute(("xmlns", ATOM_NS));
    let _ = writer.write_event(Event::Start(feed_start));

    write_text_element(&mut writer, "title", title, &[]);
    write_text_element(&mut writer, "id", &format!("{ID_BASE}{path}"), &[]);
    write_empty_element(
        &mut writer,
        "link",
        &[
            ("rel", "self"),
            ("type", "application/atom+xml"),
            ("href", &format!("{origin}{path}")),
        ],
    );
    write_empty_element(
        &mut writer,
        "link",
        &[
            ("rel", "alternate"),
            ("type", "text/html"),
            ("href", &format!("{origin}{page}")),
        ],
    );
    let updated = entries.first().map(|e| e.updated.as_str()).unwrap_or(EPOCH);
    write_text_element(&mut writer, "updated", updated, &[]);

    let _ = writer.write_event(Event::Start(BytesStart::new("author")));
    write_text_element(&mut writer, "name", "AI Watchdogs India", &[]);
    let _ = writer.write_event(Event::End(BytesEnd::new("author")));

    for e in entries {
        let _ = writer.write_event(Event::Start(BytesStart::new("entry")));
        write_text_element(
            &mut writer,
            "id",
            &format!("{ID_BASE}/feed#{}", quote_seg(&e.key)),
            &[],
        );
        write_text_element(&mut writer, "title", &e.title, &[]);
        write_text_element(&mut writer, "updated", &e.updated, &[]);
        let href = e
            .href
            .clone()
            .unwrap_or_else(|| format!("{origin}{}", e.path));
        write_empty_element(&mut writer, "link", &[("href", &href)]);
        write_empty_element(&mut writer, "category", &[("term", &e.term)]);
        write_text_element(&mut writer, "summary", &e.summary, &[]);
        let _ = writer.write_event(Event::End(BytesEnd::new("entry")));
    }

    let _ = writer.write_event(Event::End(BytesEnd::new("feed")));
    String::from_utf8(writer.into_inner().into_inner()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atom_strips_illegal_xml_control_chars_from_attrs_and_text() {
        let entry = FeedEntry {
            key: "k-1".into(),
            updated: "2026-12-01T00:00:00Z".into(),
            term: "finding_\x00\x0Bverified".into(),
            title: "Verified: Budget\x00\x0C Report".into(),
            path: "/findings?finding=f1".into(),
            href: None,
            summary: "Clean\x07 summary".into(),
        };
        let xml = render_atom(
            &[entry],
            "https://aiwatchdogs.in",
            "/feed.atom",
            "Feed",
            "/",
        );
        assert!(!xml.contains('\0'));
        assert!(!xml.contains('\x0B'));
        assert!(!xml.contains('\x0C'));
        assert!(!xml.contains('\x07'));
        assert!(xml.contains("finding_verified"));
        assert!(xml.contains("Budget Report"));
    }

    #[tokio::test]
    async fn hc11_editorial_hold_excluded_and_official_response_included_in_feed() {
        let db = Database::open_in_memory().await.expect("db");
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, created_at) \
                 VALUES ('m-f11', 'm-f11', 'Feed Test', 'desc', 'budget', 'M1', 'Union', 'Min', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("mission");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, created_at) \
                 VALUES ('fnd-held', 'm-f11', 'm-f11', 'budget', 'M1', 'Held Finding', 'S', 'E', 'Union', '2024-25', 0.0, 'high', 'M1', 'https://cag.gov.in', 'alice', 'verified', 'under_review', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("held");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, editorial_status, created_at) \
                 VALUES ('fnd-resp', 'm-f11', 'm-f11', 'budget', 'M1', 'Official Reply Logged', 'S', 'E', 'Union', '2024-25', 0.0, 'medium', 'M1', 'https://cag.gov.in', 'alice', 'official_response_logged', 'none', '2026-12-02T00:00:00Z')",
                &[],
            )
            .await
            .expect("resp");
            tx.commit().await.expect("commit");
        }
        let entries = feed_entries(&db, None, 20).await.expect("feed_entries");
        assert!(
            !entries.iter().any(|e| e.key.contains("fnd-held")),
            "editorial_status=under_review must not be syndicated as Verified"
        );
        assert!(
            entries.iter().any(|e| e.key.contains("fnd-resp")),
            "official_response_logged must be included in published feed"
        );
    }

    #[tokio::test]
    async fn audit_f16_archived_missions_excluded_from_findings_corrections_and_rtis_feed() {
        let db = Database::open_in_memory().await.expect("db");
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-arch', 'm-arch', 'Archived Mission', 'desc', 'budget', 'M1', 'Union', 'Min', 'archived', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("archived mission");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-act', 'm-act', 'Active Mission', 'desc', 'budget', 'M1', 'Union', 'Min', 'active', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("active mission");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, ever_published, created_at) \
                 VALUES ('fnd-arch', 'm-arch', 'm-arch', 'budget', 'M1', 'Archived Finding', 'S', 'E', 'Union', '2024-25', 0.0, 'high', 'M1', 'https://cag.gov.in', 'alice', 'verified', 1, '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("archived finding");
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, ever_published, created_at) \
                 VALUES ('fnd-act', 'm-act', 'm-act', 'budget', 'M1', 'Active Finding', 'S', 'E', 'Union', '2024-25', 0.0, 'high', 'M1', 'https://cag.gov.in', 'alice', 'verified', 1, '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .expect("active finding");
            tx.execute(
                "INSERT INTO finding_corrections (id, finding_id, correction_type, previous_status, new_status, summary, created_at) \
                 VALUES ('cor-arch', 'fnd-arch', 'clarification', 'verified', 'corrected', 'Archived cor', '2026-12-02T00:00:00Z')",
                &[],
            )
            .await
            .expect("archived cor");
            tx.execute(
                "INSERT INTO finding_corrections (id, finding_id, correction_type, previous_status, new_status, summary, created_at) \
                 VALUES ('cor-act', 'fnd-act', 'clarification', 'verified', 'corrected', 'Active cor', '2026-12-02T00:00:00Z')",
                &[],
            )
            .await
            .expect("active cor");
            tx.execute(
                "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, jurisdiction_level, filing_channel, subject, body_text, word_count, status, created_at) \
                 VALUES ('rti-arch', 'fnd-arch', 1, 'Auth A', 'CPIO', 'https://rtionline.gov.in', 'union', 'online', 'Subj', 'Body', 5, 'draft', '2026-12-03T00:00:00Z')",
                &[],
            )
            .await
            .expect("archived rti");
            tx.execute(
                "INSERT INTO rti_drafts (id, finding_id, version, public_authority, cpio_designation, rti_portal_url, jurisdiction_level, filing_channel, subject, body_text, word_count, status, created_at) \
                 VALUES ('rti-act', 'fnd-act', 1, 'Auth B', 'CPIO', 'https://rtionline.gov.in', 'union', 'online', 'Subj', 'Body', 5, 'draft', '2026-12-03T00:00:00Z')",
                &[],
            )
            .await
            .expect("active rti");
            tx.commit().await.expect("commit");
        }
        let entries = feed_entries(&db, None, 50).await.expect("feed_entries");
        assert!(!entries.iter().any(|e| e.key.contains("fnd-arch")));
        assert!(!entries.iter().any(|e| e.key.contains("cor-arch")));
        assert!(!entries.iter().any(|e| e.key.contains("rti-arch")));
        assert!(entries.iter().any(|e| e.key.contains("fnd-act")));
        assert!(entries.iter().any(|e| e.key.contains("cor-act")));
        assert!(entries.iter().any(|e| e.key.contains("rti-act")));
    }

    #[tokio::test]
    async fn hub16_and_hub17_december_review_copy_and_retired_or_quarantined_task_exclusion() {
        let db = Database::open_in_memory().await.expect("db");
        {
            let mut tx = db.tx().await.expect("tx");
            tx.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, jurisdiction, ministry_or_authority, status, created_at) \
                 VALUES ('m-h16', 'm-h16', 'H16 Mission', 'desc', 'budget', 'P1', 'Union', 'MoF', 'active', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO tasks (id, mission_id, mission_slug, methodology_code, task_type, title, instructions, status, payload_json, created_at, updated_at) \
                 VALUES \
                   ('t-live', 'm-h16', 'm-h16', 'P1', 'audit', 'Live', 'i', 'completed', '{}', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'), \
                   ('t-ret', 'm-h16', 'm-h16', 'P1', 'audit', 'Retired', 'i', 'retired', '{}', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'), \
                   ('t-quar', 'm-h16', 'm-h16', 'P1', 'audit', 'Quarantined', 'i', 'quarantined', '{}', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
                &[],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO findings (id, mission_id, mission_slug, task_id, pillar, methodology_code, title, summary, entity_name, jurisdiction, fiscal_year, monetary_exposure_inr, severity, rule_triggered, source_url, submitted_by, status, ever_published, created_at) \
                 VALUES \
                   ('fnd-rev', 'm-h16', 'm-h16', 't-live', 'budget', 'P1', 'Stale Raw Wording', 'Old summary', 'MoF', 'Union', '2024-25', 100.0, 'high', 'P1', 'https://cag.gov.in/1.pdf', 'alice', 'verified', 1, '2026-12-02T00:00:00Z'), \
                   ('fnd-ret-pub', 'm-h16', 'm-h16', 't-ret', 'budget', 'P1', 'Retired Task Finding', 'S', 'MoF', 'Union', '2024-25', 100.0, 'high', 'P1', 'https://cag.gov.in/2.pdf', 'alice', 'verified', 1, '2026-12-02T00:00:01Z'), \
                   ('fnd-quar-pub', 'm-h16', 'm-h16', 't-quar', 'budget', 'P1', 'Quarantined Task Finding', 'S', 'MoF', 'Union', '2024-25', 100.0, 'high', 'P1', 'https://cag.gov.in/3.pdf', 'alice', 'verified', 1, '2026-12-02T00:00:02Z'), \
                   ('fnd-ret-gy', 'm-h16', 'm-h16', 't-ret', 'budget', 'P1', 'Retired Graveyard', 'S', 'MoF', 'Union', '2024-25', 100.0, 'high', 'P1', 'https://cag.gov.in/4.pdf', 'alice', 'disputed', 1, '2026-12-02T00:00:03Z')",
                &[],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO finding_corrections (id, finding_id, correction_type, previous_status, new_status, summary, details, reviewed_by, created_at) \
                 VALUES ('cor-dec26', 'fnd-rev', 'clarification', 'verified', 'verified', 'Corrected Dec 2026 Headline', 'Clarified scope note from December review.', ?, '2026-12-26T00:00:00Z')",
                &[DbValue::from(crate::desk::DECEMBER_REVIEW)],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        let entries = feed_entries(&db, None, 50).await.expect("feed_entries");
        let f_entry = entries
            .iter()
            .find(|e| e.key == "finding-fnd-rev-verified")
            .expect("finding-fnd-rev-verified");
        assert!(
            f_entry.title.contains("Corrected Dec 2026 Headline"),
            "HUB-16: Atom feed must prefer December 2026 editorial headline: {}",
            f_entry.title
        );
        assert!(
            !f_entry.title.contains("Stale Raw Wording"),
            "HUB-16: Atom feed must not emit raw title when December 2026 headline exists"
        );
        assert!(
            f_entry
                .summary
                .contains("Clarified scope note from December review."),
            "HUB-16: Atom feed summary must include December 2026 editorial note: {}",
            f_entry.summary
        );

        // HUB-17: Retired & quarantined task findings must NOT appear in feed_entries or graveyard_feed_entries.
        assert!(
            !entries.iter().any(|e| e.key.contains("fnd-ret-pub")),
            "HUB-17: retired task finding must not leak into /feed.atom"
        );
        assert!(
            !entries.iter().any(|e| e.key.contains("fnd-quar-pub")),
            "HUB-17: quarantined task finding must not leak into /feed.atom"
        );
        let gy = graveyard_feed_entries(&db, 50).await.expect("graveyard");
        assert!(
            !gy.iter().any(|e| e.key.contains("fnd-ret-gy")),
            "HUB-17: retired task finding must not leak into /graveyard.atom"
        );
    }
}
