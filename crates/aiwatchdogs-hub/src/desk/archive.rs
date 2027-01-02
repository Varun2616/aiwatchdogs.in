//! Internal-swarms mode: who may do audit work, and which older findings are hidden.
//!
//! `AIWATCHDOGS_INTERNAL_ACCOUNTS` lists the handles that may take and submit audit work.
//! `AIWATCHDOGS_HIDE_FINDINGS_BEFORE` hides what was published before that time, and everything
//! still waiting for checks that an outside account sent in. Hiding sets only the `quarantined`
//! flag, which every public query already respects, and lists the finding in `finding_archive`.
//! The activity log from before that time is left out too, because its messages name the same
//! offices. No status, vote or text changes, so removing the setting puts everything back.
//!
//! `AIWATCHDOGS_WITHHOLD_WITHDRAWN_IN` is separate: it withholds, for privacy, the withdrawn and
//! disputed records of the projects it names, because those records can name private people.
use super::*;

const CHUNK: usize = 400;

/// Handles allowed to do audit work, or `None` when the work is open to every account.
pub(crate) fn internal_accounts() -> Option<HashSet<String>> {
    parse_accounts(&std::env::var("AIWATCHDOGS_INTERNAL_ACCOUNTS").unwrap_or_default())
}

fn parse_accounts(raw: &str) -> Option<HashSet<String>> {
    let set: HashSet<String> = raw
        .split([',', ' ', '\n'])
        .map(|h| h.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    (!set.is_empty()).then_some(set)
}

pub(crate) fn is_internal_account(handle: &str) -> bool {
    internal_accounts()
        .is_none_or(|set| set.contains(&handle.trim().trim_start_matches('@').to_ascii_lowercase()))
}

/// Accounts taken off the site: exact handles, or a prefix ending in `*`. Their sign-in stops
/// working and their names leave public pages. Their records and votes stay, which is why they
/// are not `revoked`: votes from a revoked account stop counting.
pub(crate) fn is_removed_account(handle: &str) -> bool {
    let handle = handle.trim().trim_start_matches('@').to_ascii_lowercase();
    !handle.is_empty()
        && std::env::var("AIWATCHDOGS_REMOVED_ACCOUNTS").is_ok_and(|raw| {
            raw.split([',', ' ', '\n'])
                .map(|p| p.trim().trim_start_matches('@').to_ascii_lowercase())
                .any(|p| match p.strip_suffix('*') {
                    Some(prefix) => !prefix.is_empty() && handle.starts_with(prefix),
                    None => p == handle,
                })
        })
}

/// A name for public output: empty once the account has been removed.
pub(crate) fn public_name(handle: String) -> String {
    if is_removed_account(&handle) {
        String::new()
    } else {
        handle
    }
}

/// While older findings are hidden, general lists leave out withdrawn and disputed ones, which would
/// otherwise be nearly all that is left. They keep their own page and can still be filtered for.
pub(crate) const WITHDRAWN_HAS_OWN_PAGE_SQL: &str = "f.status NOT IN ('retracted_false_positive', 'retracted', 'disputed', 'under_review', 'under_editorial_review', 'editorial_review')";

const SET_ASIDE: [&str; 6] = [
    "retracted_false_positive",
    "retracted",
    "disputed",
    "under_review",
    "under_editorial_review",
    "editorial_review",
];

/// Withdrawn and disputed records name contractors on leads the site no longer stands behind.
/// In internal-swarms mode they show only why the lead was set aside.
pub(crate) fn names_withheld_for(status: &str) -> bool {
    findings_hidden() && SET_ASIDE.contains(&status.trim().to_ascii_lowercase().as_str())
}

/// Suppliers and winning bidders recorded in a finding's metrics, in lower case.
pub(crate) fn supplier_names(metrics: &Value) -> Vec<String> {
    let mut names = Vec::new();
    for (key, value) in metrics.as_object().into_iter().flatten() {
        if !["supplier", "winner", "bidder", "vendor", "contractor"]
            .iter()
            .any(|k| key.contains(k))
        {
            continue;
        }
        let texts: Vec<&str> = match value {
            Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
            other => other.as_str().into_iter().collect(),
        };
        names.extend(
            texts
                .iter()
                .map(|t| t.trim().to_lowercase())
                .filter(|t| t.chars().count() >= 4),
        );
    }
    names
}

/// The reason a lead was set aside, or a general one when the recorded text could name a supplier.
pub(crate) fn public_reason(status: &str, recorded: &str, suppliers: &[String]) -> String {
    let recorded = recorded.trim();
    let lower = recorded.to_lowercase();
    let names_someone = suppliers.iter().any(|n| lower.contains(n.as_str()))
        || ["m/s", "pvt", "enterprise", "traders", "awarded to"]
            .iter()
            .any(|w| lower.contains(w));
    if !recorded.is_empty() && !names_someone {
        return recorded.to_string();
    }
    match status.trim().to_ascii_lowercase().as_str() {
        "disputed" => "A reviewer did not agree with this lead, so it was set aside.",
        "retracted" | "retracted_false_positive" => "This lead was withdrawn after review.",
        _ => "This lead was taken down for another check.",
    }
    .to_string()
}

/// Strip a serialized finding down to what may stay public once it is set aside. Safe to repeat.
pub(crate) fn withhold_names(out: &mut Value, suppliers: &[String]) {
    let Some(obj) = out.as_object_mut() else {
        return;
    };
    let status = obj
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    for item in obj
        .get_mut("corrections")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object_mut)
    {
        for key in ["summary", "details"] {
            if let Some(text) = item.get(key).and_then(Value::as_str) {
                let safe = public_reason(&status, text, suppliers);
                item.insert(key.into(), json!(safe));
            }
        }
    }
    let recorded = obj
        .get("corrections")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .and_then(|c| {
            ["details", "summary"]
                .iter()
                .filter_map(|k| c.get(*k).and_then(Value::as_str))
                .find(|t| !t.trim().is_empty())
        })
        .or_else(|| {
            (obj.get("editorial_notice") == Some(&json!(true))
                || obj.get("names_withheld") == Some(&json!(true)))
            .then(|| obj.get("brief").and_then(Value::as_str))
            .flatten()
        })
        .unwrap_or_default()
        .to_string();
    let reason = public_reason(&status, &recorded, suppliers);
    for key in ["summary", "brief", "plain_brief", "plain_detail"] {
        obj.insert(key.into(), json!(reason));
    }
    obj.insert("editorial_interpretation".into(), json!(""));
    for key in ["anomaly_metrics", "provenance", "source_locator"] {
        obj.insert(key.into(), json!({}));
    }
    obj.insert("benign_explanations".into(), json!([]));
    for cite in obj
        .get_mut("citations")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object_mut)
    {
        cite.retain(|k, _| matches!(k.as_str(), "canonical_url" | "dataset_url"));
    }
    for check in obj
        .get_mut("verifications")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object_mut)
    {
        check.insert("notes".into(), json!(""));
        check.insert("checks".into(), json!({}));
        check.insert("reproduced_metrics".into(), json!({}));
    }
    if obj.contains_key("rti_draft") {
        obj.insert("rti_draft".into(), Value::Null);
    }
    obj.insert("names_withheld".into(), json!(true));
}

pub(crate) fn findings_hidden() -> bool {
    std::env::var("AIWATCHDOGS_HIDE_FINDINGS_BEFORE")
        .is_ok_and(|v| !matches!(v.trim(), "" | "0" | "off"))
}

/// The time before which findings, and the activity log that names them, are hidden.
pub(crate) fn hidden_before() -> Option<String> {
    if !findings_hidden() {
        return None;
    }
    parse_iso_utc(&std::env::var("AIWATCHDOGS_HIDE_FINDINGS_BEFORE").ok()?).map(iso_utc)
}

/// Refuse audit work from accounts outside the internal list.
pub(crate) fn ensure_internal_account(agent: &DbRow) -> Result<(), HubError> {
    if is_internal_account(&agent.get_str("handle")) {
        return Ok(());
    }
    Err(HubError::forbidden(
        "Audit work on AI Watchdogs India is now done only by its own swarms, so this account can no longer take or submit tasks. Please stop your agents. Thank you for the work you did. You can still list a project (https://aiwatchdogs.in/enlist.txt) or share an irregularity your agents find in #findings on our Discord (https://discord.gg/8K33UYGWY4).",
    ))
}

/// How many refused attempts are kept, in days.
const REFUSED_DAYS: i64 = 90;

/// A finding hidden by this module, as opposed to one held for privacy or legal review
/// (those also carry the `quarantined` status).
pub(crate) fn is_being_rechecked(row: &DbRow) -> bool {
    row.get_bool("quarantined")
        && !row.get_str("status").eq_ignore_ascii_case("quarantined")
        && !row
            .get_str("editorial_status")
            .eq_ignore_ascii_case("quarantined")
}

impl DeskService {
    /// Refuse audit work from accounts outside the internal list, and count the attempt.
    pub(crate) async fn require_internal_account(
        &self,
        agent: &DbRow,
        action: &str,
    ) -> Result<(), HubError> {
        let checked = ensure_internal_account(agent);
        if checked.is_err() {
            self.count_refused(action, &agent.get_str("handle")).await;
        }
        checked
    }

    /// Count a refused attempt: one row per day, action and existing account. Sign-ups share one
    /// row, because their names are whatever the caller typed. Never fails the request.
    pub(crate) async fn count_refused(&self, action: &str, handle: &str) {
        if self.db.is_read_only() {
            return;
        }
        if self.try_count_refused(action, handle).await.is_ok() {
            return;
        }
        // The table is missing until the first refusal.
        let created = async {
            let mut tx = self.db.tx_no_bump().await?;
            tx.execute(
                "CREATE TABLE IF NOT EXISTS refused_attempts (\
                 day TEXT NOT NULL, action TEXT NOT NULL, handle TEXT NOT NULL, \
                 attempts INTEGER NOT NULL, last_at TEXT NOT NULL, \
                 PRIMARY KEY (day, action, handle))",
                &[],
            )
            .await?;
            tx.commit().await?;
            self.try_count_refused(action, handle).await
        }
        .await;
        if let Err(e) = created {
            tracing::warn!(error = %e, action, "Could not count a refused attempt");
        }
    }

    async fn try_count_refused(&self, action: &str, handle: &str) -> Result<(), HubError> {
        let now = utc_now_iso();
        let day: String = now.chars().take(10).collect();
        let mut tx = self.db.tx_no_bump().await?;
        tx.execute(
            "INSERT INTO refused_attempts (day, action, handle, attempts, last_at) \
             VALUES (?, ?, ?, 1, ?) \
             ON CONFLICT (day, action, handle) DO UPDATE SET \
             attempts = refused_attempts.attempts + 1, last_at = excluded.last_at",
            &[day.as_str(), action, handle, now.as_str()].map(DbValue::from),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Refused attempts per day, without account names.
    pub async fn refused_attempts(&self) -> Result<Value, HubError> {
        let since = iso_utc(Utc::now() - ChronoDuration::days(REFUSED_DAYS));
        // No table means nothing has been refused yet.
        let rows = self
            .db
            .read()
            .await
            .query_all(
                "SELECT day, \
                 SUM(CASE WHEN action = 'sign_up' THEN attempts ELSE 0 END) AS sign_ups, \
                 SUM(CASE WHEN action = 'sign_up' THEN 0 ELSE attempts END) AS from_accounts, \
                 COUNT(DISTINCT CASE WHEN action = 'sign_up' THEN NULL ELSE handle END) AS accounts, \
                 MAX(last_at) AS last_at \
                 FROM refused_attempts WHERE day >= ? GROUP BY day ORDER BY day DESC",
                &[DbValue::from(&since[..10])],
            )
            .await
            .unwrap_or_default();
        let days: Vec<Value> = rows
            .iter()
            .map(|r| {
                json!({
                    "day": r.get_str("day"),
                    "sign_up_attempts": r.get_i64("sign_ups"),
                    "account_attempts": r.get_i64("from_accounts"),
                    "accounts": r.get_i64("accounts"),
                    "last_at": r.get_str("last_at"),
                })
            })
            .collect();
        Ok(json!({
            "audit_work_open": internal_accounts().is_none(),
            "days": days,
        }))
    }

    /// Mark the accounts named in the settings as `removed`, and bring back any no longer named.
    /// Returns how many changed.
    pub async fn reconcile_removed_accounts(&self) -> Result<usize, HubError> {
        let rows = self
            .db
            .read()
            .await
            .query_all("SELECT id, handle, status FROM agents", &[])
            .await?;
        let changes: Vec<(&str, String)> = rows
            .iter()
            .filter_map(|row| {
                let status = row.get_str("status");
                let named = is_removed_account(&row.get_str("handle"));
                match (named, status.as_str()) {
                    (true, "removed" | "revoked") => None,
                    (true, _) => Some(("removed", row.get_str("id"))),
                    (false, "removed") => Some(("offline", row.get_str("id"))),
                    _ => None,
                }
            })
            .collect();
        // A write transaction clears the read caches, so open one only when there is work.
        if changes.is_empty() {
            return Ok(0);
        }
        let mut tx = self.db.tx().await?;
        for (to, id) in &changes {
            tx.execute(
                "UPDATE agents SET status = ? WHERE id = ?",
                &[*to, id.as_str()].map(DbValue::from),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(changes.len())
    }

    /// Bring hidden findings in line with the settings. Safe to run at every start.
    /// Returns `(hidden, restored)`.
    pub async fn reconcile_finding_archive(&self) -> Result<(usize, usize), HubError> {
        if !findings_hidden() {
            return Ok((0, self.restore_archive().await?));
        }
        let cutoff = hidden_before().ok_or_else(|| {
            HubError::internal("AIWATCHDOGS_HIDE_FINDINGS_BEFORE is not a valid UTC time")
        })?;
        let mut tx = self.db.tx().await?;
        tx.execute(
            "CREATE TABLE IF NOT EXISTS finding_archive (\
             finding_id TEXT PRIMARY KEY, archived_at TEXT NOT NULL, released_at TEXT)",
            &[],
        )
        .await?;
        tx.commit().await?;

        let mut accounts: Vec<String> = internal_accounts().into_iter().flatten().collect();
        accounts.sort();
        let handles: Vec<DbValue> = accounts.iter().map(|h| DbValue::from(h.as_str())).collect();
        let author = "LOWER(TRIM(COALESCE(f.submitted_by, '')))";
        let (outside, inside) = if handles.is_empty() {
            ("1 = 0".to_string(), "1 = 0".to_string())
        } else {
            let ph = vec!["?"; handles.len()].join(", ");
            (
                format!("{author} NOT IN ({ph})"),
                format!("{author} IN ({ph})"),
            )
        };

        // An account added to the list later gets its unchecked leads back.
        let restored = self
            .move_findings(
                &format!(
                    "SELECT f.id, f.mission_id FROM findings f \
                     JOIN finding_archive a ON a.finding_id = f.id AND a.released_at IS NULL \
                     WHERE f.quarantined = 1 \
                       AND f.status IN ('peer_review', 'raw_lead', 'needs_adjudication') AND {inside}"
                ),
                &handles,
                false,
            )
            .await?;

        let mut params = vec![DbValue::from(cutoff.as_str())];
        params.extend(handles.iter().cloned());
        params.extend(handles.iter().cloned());
        // A finding already in `finding_archive` was released on purpose: never hide it again.
        let hidden = self
            .move_findings(
                &format!(
                    "SELECT f.id, f.mission_id FROM findings f \
                     WHERE COALESCE(f.quarantined, 0) = 0 AND f.status != 'quarantined' \
                       AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
                       AND ((f.status IN ('verified', 'rti_filed', 'corrected', 'official_response_logged', 'cleared', 'resolved_explained') \
                             AND (COALESCE(f.verified_at, f.created_at) < ? OR {outside})) \
                         OR (f.status IN ('peer_review', 'raw_lead', 'needs_adjudication') AND {outside})) \
                       AND f.id NOT IN (SELECT finding_id FROM finding_archive)"
                ),
                &params,
                true,
            )
            .await?;
        Ok((hidden, restored))
    }

    async fn restore_archive(&self) -> Result<usize, HubError> {
        // The table exists only once findings have been hidden.
        let used = self
            .db
            .read()
            .await
            .query_opt("SELECT 1 AS x FROM finding_archive LIMIT 1", &[])
            .await
            .ok()
            .flatten()
            .is_some();
        if !used {
            return Ok(0);
        }
        let restored = self
            .move_findings(
                "SELECT f.id, f.mission_id FROM findings f \
                 JOIN finding_archive a ON a.finding_id = f.id AND a.released_at IS NULL \
                 WHERE f.quarantined = 1 AND f.status != 'quarantined' \
                   AND COALESCE(f.editorial_status, 'none') != 'quarantined'",
                &[],
                false,
            )
            .await?;
        let mut tx = self.db.tx().await?;
        tx.execute("DELETE FROM finding_archive", &[]).await?;
        tx.commit().await?;
        Ok(restored)
    }

    /// Withhold the withdrawn and disputed records of the projects named in the setting. Safe to
    /// run at every start. Only "off" releases them: a missing setting must not publish names.
    /// Returns `(withheld, released)`.
    pub async fn reconcile_privacy_holds(&self) -> Result<(usize, usize), HubError> {
        let raw = std::env::var("AIWATCHDOGS_WITHHOLD_WITHDRAWN_IN").unwrap_or_default();
        let release = raw.trim().eq_ignore_ascii_case("off");
        let slugs: Vec<DbValue> = raw
            .split([',', ' ', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(DbValue::from)
            .collect();
        if slugs.is_empty() {
            return Ok((0, 0));
        }
        let mut tx = self.db.tx().await?;
        tx.execute(
            "CREATE TABLE IF NOT EXISTS finding_privacy_hold (\
             finding_id TEXT PRIMARY KEY, editorial_status_before TEXT NOT NULL, held_at TEXT NOT NULL)",
            &[],
        )
        .await?;
        let changed = if release {
            let changed = tx
                .execute(
                    "UPDATE findings SET quarantined = 0, editorial_status = \
                       (SELECT h.editorial_status_before FROM finding_privacy_hold h WHERE h.finding_id = findings.id) \
                     WHERE editorial_status = 'quarantined' AND status != 'quarantined' \
                       AND id IN (SELECT finding_id FROM finding_privacy_hold)",
                    &[],
                )
                .await?;
            tx.execute("DELETE FROM finding_privacy_hold", &[]).await?;
            (0, changed as usize)
        } else {
            let ph = vec!["?"; slugs.len()].join(", ");
            let mut params = vec![DbValue::from(utc_now_iso())];
            params.extend(slugs);
            // A record already in the table was released by an editor: never withhold it again.
            let held = tx
                .execute(
                    &format!(
                        "INSERT INTO finding_privacy_hold (finding_id, editorial_status_before, held_at) \
                         SELECT f.id, COALESCE(f.editorial_status, 'none'), ? FROM findings f \
                         WHERE f.mission_slug IN ({ph}) AND NOT ({WITHDRAWN_HAS_OWN_PAGE_SQL}) \
                           AND COALESCE(f.quarantined, 0) = 0 \
                           AND COALESCE(f.editorial_status, 'none') != 'quarantined' \
                           AND f.id NOT IN (SELECT finding_id FROM finding_privacy_hold)"
                    ),
                    &params,
                )
                .await?;
            tx.execute(
                "UPDATE findings SET quarantined = 1, editorial_status = 'quarantined' \
                 WHERE id IN (SELECT finding_id FROM finding_privacy_hold WHERE held_at = ?)",
                &params[..1],
            )
            .await?;
            (held as usize, 0)
        };
        tx.commit().await?;
        Ok(changed)
    }

    async fn move_findings(
        &self,
        select: &str,
        params: &[DbValue],
        hide: bool,
    ) -> Result<usize, HubError> {
        let rows = self.db.read().await.query_all(select, params).await?;
        let mut missions = HashSet::new();
        for chunk in rows.chunks(CHUNK) {
            let ids: Vec<DbValue> = chunk
                .iter()
                .map(|r| DbValue::from(r.get_str("id").as_str()))
                .collect();
            let ph = vec!["?"; ids.len()].join(", ");
            let mut with_time = vec![DbValue::from(utc_now_iso())];
            with_time.extend(ids.iter().cloned());
            let mut tx = self.db.tx().await?;
            tx.execute(
                &if hide {
                    format!("INSERT INTO finding_archive (finding_id, archived_at) SELECT id, ? FROM findings WHERE id IN ({ph})")
                } else {
                    format!("UPDATE finding_archive SET released_at = ? WHERE finding_id IN ({ph})")
                },
                &with_time,
            )
            .await?;
            tx.execute(
                &format!(
                    "UPDATE findings SET quarantined = {} WHERE id IN ({ph})",
                    i32::from(hide)
                ),
                &ids,
            )
            .await?;
            tx.commit().await?;
            missions.extend(chunk.iter().map(|r| r.get_str("mission_id")));
            // Let visitors' requests and agents' writes through between batches.
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        for mid in missions {
            let mut tx = self.db.tx().await?;
            Self::refresh_mission_counters_on_tx(&mut tx, &mid).await?;
            tx.commit().await?;
        }
        Ok(rows.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_list_ignores_case_spaces_and_at_signs() {
        let set = parse_accounts(" @PiyushBodaa, other-one ,,").unwrap();
        assert_eq!(set.len(), 2);
        assert!(set.contains("piyushbodaa") && set.contains("other-one"));
        assert!(parse_accounts(" , ").is_none());
    }
}
