//! Fixed, opt-in ledger publication. No file paths, SQL or record IDs come from the caller.
//! A full preflight precedes any changes. Each short transaction checks the snapshot again.
//! A retry skips completed entries and never replays over a later editorial decision.
use super::*;
use serde::Deserialize;

pub(crate) const REVIEWER: &str = "AI-assisted editorial review (2026-12-26)";
const MANIFEST: &str = include_str!("review_20261226.jsonl");
const CHECK: &str = "SELECT f.id, f.artifact_sha256, f.secondary_sha256, f.verified_at, f.title, \
    f.summary, f.rule_triggered, f.source_url, f.provenance_json, f.confirm_count, f.dispute_count, \
    f.quarantined, f.is_demo_sample, f.status, f.editorial_status, f.required_quorum, \
    rd.status AS draft_status, rd.filed_date, rd.official_reply_artifact_id, \
    (SELECT COUNT(*) FROM finding_corrections c WHERE c.finding_id=f.id) AS total_edits, \
    fc.reviewed_by, fc.summary AS edited_headline, fc.details AS edited_note, fc.correction_type \
    FROM findings f LEFT JOIN rti_drafts rd ON rd.finding_id=f.id \
    LEFT JOIN finding_corrections fc ON fc.finding_id=f.id WHERE f.id=? LIMIT 1";

#[derive(Debug, Deserialize, PartialEq, Eq, Copy, Clone)]
enum Action {
    Withdraw,
    Hold,
    Relabel,
    Correct,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    id: String,
    action: Action,
    pin: String,
    draft: bool,
    headline: String,
    note: String,
}

fn entries() -> Result<Vec<Entry>, HubError> {
    let mut ids = HashSet::new();
    let mut counts = [0; 4];
    let mut drafts = 0;
    let mut items = Vec::new();
    for line in MANIFEST.lines() {
        let e: Entry =
            serde_json::from_str(line).map_err(|_| HubError::internal("Bad review data"))?;
        if !ids.insert(e.id.clone())
            || !e.id.starts_with("fnd-")
            || e.pin.len() != 64
            || e.headline.trim().is_empty()
            || e.note.trim().is_empty()
        {
            return Err(e.mismatch());
        }
        counts[e.action as usize] += 1;
        if e.draft && e.changes_status() {
            drafts += 1;
        }
        items.push(e);
    }
    if counts != [219, 1591, 168, 3665] || drafts != 1712 {
        return Err(HubError::internal("Unexpected review totals"));
    }
    Ok(items)
}

impl Entry {
    fn changes_status(&self) -> bool {
        matches!(self.action, Action::Withdraw | Action::Hold)
    }

    fn target(&self) -> (&'static str, &'static str, &'static str) {
        match self.action {
            Action::Withdraw => ("retraction", "retracted", "retracted"),
            Action::Hold => ("editorial_review", "under_review", "under_review"),
            Action::Relabel | Action::Correct => ("clarification", "verified", "none"),
        }
    }

    fn mismatch(&self) -> HubError {
        HubError::conflict(format!(
            "REVIEW_20261226 changed or missing finding {}",
            self.id
        ))
    }

    // Return the checked source URL for an untouched row, None for an exact replay.
    fn check(&self, r: &DbRow) -> Result<Option<String>, HubError> {
        let provenance = loads_json(r.get_opt_str("provenance_json").as_deref(), json!({}));
        let mut fields = [
            "id",
            "artifact_sha256",
            "secondary_sha256",
            "verified_at",
            "title",
            "summary",
            "rule_triggered",
            "source_url",
        ]
        .map(|k| r.get_str(k))
        .to_vec();
        let url = provenance["retrieval_url"]
            .as_str()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .unwrap_or(&fields[7])
            .to_owned();
        fields.extend([
            url.clone(),
            r.get_i64("confirm_count").to_string(),
            r.get_i64("dispute_count").to_string(),
        ]);
        if r.get_str("id") != self.id
            || r.get_bool("quarantined")
            || r.get_bool("is_demo_sample")
            || r.get_i64("required_quorum") != 3
            || compute_sha256(fields.join("\n").as_bytes()) != self.pin
        {
            return Err(self.mismatch());
        }
        let (kind, status, editorial) = self.target();
        let draft = r.get_str("draft_status");
        if r.get_i64("total_edits") != 0 {
            if r.get_i64("total_edits") == 1
                && r.get_str("reviewed_by") == REVIEWER
                && r.get_str("correction_type") == kind
                && r.get_str("edited_headline") == self.headline
                && r.get_str("edited_note") == self.note
                && r.get_str("status") == status
                && r.get_str("editorial_status") == editorial
                && (!self.changes_status()
                    || if self.draft {
                        draft == "editorial_hold"
                    } else {
                        draft.is_empty()
                    })
            {
                return Ok(None);
            }
            return Err(self.mismatch());
        }
        if r.get_str("status") != "verified"
            || r.get_str("editorial_status") != "none"
            || draft != if self.draft { "draft" } else { "" }
            || !r.get_str("filed_date").is_empty()
            || !r.get_str("official_reply_artifact_id").is_empty()
        {
            return Err(self.mismatch());
        }
        Ok(Some(
            validate_safe_http_url_opts(&url, false, false, 2048).map_err(|_| self.mismatch())?,
        ))
    }

    pub(super) async fn check_locked(&self, tx: &mut DbTx<'_>, id: &str) -> Result<(), HubError> {
        let row = tx
            .query_opt(CHECK, &[DbValue::from(id)])
            .await?
            .ok_or_else(|| self.mismatch())?;
        self.check(&row)?.ok_or_else(|| self.mismatch())?;
        Ok(())
    }

    fn params(&self, source: String) -> EditorialCorrectionParams {
        let (kind, status, editorial) = self.target();
        EditorialCorrectionParams {
            correction_type: kind.into(),
            new_status: status.into(),
            editorial_status: editorial.into(),
            summary: self.headline.clone(),
            details: self.note.clone(),
            reviewed_by: REVIEWER.into(),
            source_evidence_url: Some(source),
            secondary_evidence_url: None,
            evidence_urls: None,
            rti_editorial_notice: Some(format!("{}. Do not file this draft.", self.headline)),
            clear_quarantine: false,
            updated_title: None,
            updated_summary: None,
            updated_anomaly_metrics: None,
            updated_monetary_exposure_inr: None,
        }
    }

    // A publication note only appends to the existing history. It has no status-transition
    // capability, never writes findings, and cannot regenerate a draft or invalidate votes.
    async fn append_note(&self, desk: &DeskService, source: &str) -> Result<(), HubError> {
        if self.changes_status() {
            return Err(self.mismatch());
        }
        let mut tx = desk.db.tx().await?;
        self.check_locked(&mut tx, &self.id).await?;
        let digest = compute_sha256(
            dumps_json(&json!([
                REVIEWER,
                self.id,
                self.headline,
                self.note,
                source
            ]))
            .as_bytes(),
        );
        tx.execute("INSERT INTO finding_corrections (id,finding_id,correction_type,previous_status,new_status, \
            summary,details,source_evidence_url,evidence_urls_json,reviewed_by,payload_hash,created_at) \
            VALUES (?,?,'clarification','verified','verified',?,?,?,?,?,?,?)",
            &[DbValue::from(format!("cor-{}",rand_hex(6))),DbValue::from(self.id.as_str()),
            DbValue::from(self.headline.as_str()),DbValue::from(self.note.as_str()),DbValue::from(source),
            DbValue::from(dumps_json(&json!([source]))),DbValue::from(REVIEWER),DbValue::from(digest),
            DbValue::from(utc_now_iso())]).await?;
        tx.commit().await?;
        Ok(())
    }
}

impl DeskService {
    pub async fn review_20261226(&self, apply: bool) -> Result<(), HubError> {
        if self.db.is_postgres() || (apply && self.db.is_read_only()) {
            return Err(HubError::conflict("Incompatible ledger mode"));
        }
        let items = entries()?;
        let mut pending = Vec::new();
        let mut changed = 0;
        {
            let read = self.db.read().await;
            for entry in &items {
                let row = read
                    .query_opt(CHECK, &[DbValue::from(entry.id.as_str())])
                    .await?;
                match row
                    .ok_or_else(|| entry.mismatch())
                    .and_then(|r| entry.check(&r))
                {
                    Ok(Some(url)) => pending.push((entry, url)),
                    Ok(None) => (),
                    Err(e) => {
                        changed += 1;
                        if changed <= 10 {
                            eprintln!("{e}");
                        }
                    }
                }
            }
        }
        if changed != 0 {
            return Err(HubError::conflict(format!(
                "REVIEW_20261226 stopped before writes, {changed} mismatches"
            )));
        }
        println!("REVIEW_20261226 checked={} pending={} complete={} withdraw=219 hold=1591 relabel=168 correct=3665 affected_drafts=1712",items.len(),pending.len(),items.len()-pending.len());
        if !apply {
            return Ok(());
        }
        let mut points = 0;
        for (index, (entry, source)) in pending.iter().enumerate() {
            if entry.changes_status() {
                let saved = self
                    .record_guarded_correction(&entry.id, entry.params(source.clone()), Some(entry))
                    .await?;
                points += saved["points_clawed_back"].as_i64().unwrap_or(0);
            } else {
                entry.append_note(self, source).await?;
            }
            if (index + 1) % 500 == 0 {
                println!("REVIEW_20261226 committed={}", index + 1);
            }
            if (index + 1) % 50 == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        }
        println!(
            "REVIEW_20261226 applied={} points_reversed={points}",
            pending.len()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_manifest_is_unique_and_publication_safe() {
        let rows = entries().unwrap();
        assert_eq!(rows.len(), 5643);
        for e in rows {
            validate_submission_neutrality_and_pii(&json!([e.headline, e.note]), &e.id).unwrap();
        }
    }

    #[tokio::test]
    async fn publication_preserves_computation_and_stops_on_drift() {
        let db = Database::open_in_memory().await.unwrap();
        let desk = DeskService::new(db.clone(), SSEBroker::new(db.clone()), PathBuf::new());
        let mut tx = db.tx().await.unwrap();
        tx.execute("INSERT INTO missions(id,slug,title,description,pillar,methodology_code,jurisdiction,ministry_or_authority,created_at) \
            VALUES ('m','test','Test','Test','budget','P7','Union','Example','2026-01-01')",&[]).await.unwrap();
        tx.execute("INSERT INTO findings(id,mission_id,mission_slug,pillar,title,summary,methodology_code,entity_name,jurisdiction, \
            fiscal_year,submitted_by,created_at,status,confirm_count,required_quorum,source_url,anomaly_metrics_json) \
            VALUES ('fnd-test','m','test','budget','Title','Original','P7','Example','Union','2026','sample','2026-01-01','verified',3,3, \
            'https://example.gov.in/test','{\"original\":42}')",&[]).await.unwrap();
        tx.commit().await.unwrap();

        let source = "https://example.gov.in/test";
        let mut entry = Entry {
            id: "fnd-test".into(),
            action: Action::Correct,
            pin: compute_sha256(
                [
                    "fnd-test", "", "", "", "Title", "Original", "", source, source, "3", "0",
                ]
                .join("\n")
                .as_bytes(),
            ),
            draft: false,
            headline: "Editorial headline".into(),
            note: "Revised public explanation".into(),
        };
        entry.append_note(&desk, source).await.unwrap();
        let detail = desk.get_finding_detail("fnd-test").await.unwrap();
        assert_eq!(detail["headline"], entry.headline);
        assert_eq!(detail["summary"], "Original");
        assert_eq!(detail["confirm_count"], 3);
        assert_eq!(detail["anomaly_metrics"]["original"], 42);
        assert_eq!(detail["correction_count"], 1);
        assert_eq!(detail["status"], "verified");
        let list = desk
            .list_findings(&FindingListParams {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(list["findings"][0]["brief"], entry.note);
        {
            let read = db.read().await;
            let r = read
                .query_opt(CHECK, &[DbValue::from("fnd-test")])
                .await
                .unwrap()
                .unwrap();
            assert_eq!(entry.check(&r).unwrap(), None);
            assert_eq!(
                read.query_opt("SELECT COUNT(*) AS n FROM tasks", &[])
                    .await
                    .unwrap()
                    .unwrap()
                    .get_i64("n"),
                0
            );
        }
        assert!(entry.append_note(&desk, source).await.is_err());
        let mut tx = db.tx().await.unwrap();
        tx.execute(
            "UPDATE findings SET title='Newer text' WHERE id='fnd-test'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        entry.action = Action::Hold;
        assert!(desk
            .record_guarded_correction(&entry.id, entry.params(source.into()), Some(&entry))
            .await
            .is_err());
        let current = desk.get_finding_detail("fnd-test").await.unwrap();
        assert_eq!(current["correction_count"], 1);
        assert_eq!(current["status"], "verified");
    }
}
