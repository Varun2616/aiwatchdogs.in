use super::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

fn jstr(obj: &Value, key: &str) -> String {
    obj.get(key)
        .and_then(|v| match v {
            Value::String(s) => Some(s.trim().to_string()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_default()
}

fn jopt_str(obj: &Value, key: &str) -> Option<String> {
    let s = jstr(obj, key);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn jopt_i64(obj: &Value, key: &str) -> Option<i64> {
    obj.get(key).and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
            .or_else(|| v.as_f64().map(|f| f.round() as i64))
    })
}

fn jopt_f64(obj: &Value, key: &str) -> Option<f64> {
    obj.get(key)
        .and_then(|v| v.as_f64().or_else(|| v.as_i64().map(|n| n as f64)))
        .filter(|f| f.is_finite())
}

fn jbool(obj: &Value, key: &str) -> bool {
    obj.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn pct_of(done: i64, total: i64) -> f64 {
    if total <= 0 {
        0.0
    } else {
        round2(done as f64 * 100.0 / total as f64)
    }
}

fn extract_task_ctx<'a>(payload: &'a Value, ctx_key: &str) -> &'a Value {
    payload
        .get("context")
        .and_then(|c| c.get(ctx_key))
        .unwrap_or(&Value::Null)
}

struct TaskRecord {
    id: String,
    status: String,
    fiscal_year: String,
    payload: Value,
}

struct FindingRecord {
    id: String,
    task_id: String,
    entity_name: String,
    jurisdiction: String,
    title: String,
    summary: String,
    status: String,
    severity: String,
    fiscal_year: String,
    rule_triggered: String,
    exposure_inr: f64,
    metrics: Value,
}

struct LoadedVisualCorpus {
    tasks: Vec<TaskRecord>,
    active_findings: Vec<FindingRecord>,
    by_task_id: HashMap<String, usize>,
    verified: i64,
    peer_review: i64,
    cleared_tasks: i64,
    by_signal: BTreeMap<String, i64>,
    generated_on: String,
    documents_url: String,
    coverage_url: String,
}

fn is_excluded_finding_status(status: &str) -> bool {
    matches!(
        status,
        "quarantined"
            | "retracted"
            | "retracted_false_positive"
            | "disputed"
            | "under_review"
            | "under_editorial_review"
    )
}

fn is_cleared_finding_status(status: &str) -> bool {
    matches!(status, "cleared" | "resolved_explained")
}

fn is_verified_finding_status(status: &str) -> bool {
    matches!(status, "verified" | "rti_filed" | "corrected")
}

fn is_in_review_finding_status(status: &str) -> bool {
    matches!(status, "peer_review" | "raw_lead" | "needs_adjudication")
}

async fn load_visual_corpus(
    read: &crate::db::DbRead<'_>,
    mid: &str,
    canon_slug: &str,
    mission: &Value,
) -> Result<LoadedVisualCorpus, DbError> {
    let t_rows = read
        .query_all(
            &format!(
                "SELECT t.id, t.status, t.payload_json FROM tasks t \
                 WHERE t.mission_id = ? AND t.task_type != 'peer_verify' AND t.status != 'retired' \
                 AND {TASK_NOT_QUARANTINED_SQL} AND {HIDDEN_RELEASE_TASK_SQL} \
                 ORDER BY t.created_at ASC, t.id ASC"
            ),
            &[DbValue::from(mid)],
        )
        .await?;
    let tasks: Vec<TaskRecord> = t_rows
        .into_iter()
        .map(|r| {
            let payload = loads_json(r.get_opt_str("payload_json").as_deref(), json!({}));
            let fiscal_year = jstr(&payload, "fiscal_year");
            TaskRecord {
                id: r.get_str("id"),
                status: r.get_str("status"),
                fiscal_year,
                payload,
            }
        })
        .collect();

    let f_rows = read
        .query_all(
            "SELECT id, task_id, entity_name, jurisdiction, title, summary, status, severity, \
             fiscal_year, rule_triggered, monetary_exposure_inr, anomaly_metrics_json \
             FROM findings WHERE mission_id = ? AND COALESCE(quarantined, 0) = 0 \
             AND status != 'quarantined' \
             ORDER BY COALESCE(monetary_exposure_inr, 0) DESC, created_at ASC",
            &[DbValue::from(mid)],
        )
        .await?;

    let mut active_findings = Vec::new();
    let mut by_task_id = HashMap::new();
    let mut verified = 0i64;
    let mut peer_review = 0i64;
    let mut cleared_rows = 0i64;
    let mut by_signal = BTreeMap::new();

    for r in f_rows {
        let status = r.get_str("status");
        if is_excluded_finding_status(&status) {
            continue;
        }
        if is_cleared_finding_status(&status) {
            cleared_rows += 1;
            continue;
        }
        if is_verified_finding_status(&status) {
            verified += 1;
        } else if is_in_review_finding_status(&status) {
            peer_review += 1;
        }
        let metrics = loads_json(r.get_opt_str("anomaly_metrics_json").as_deref(), json!({}));
        let sig = jstr(&metrics, "signal_category");
        if !sig.is_empty() {
            *by_signal.entry(sig).or_insert(0) += 1;
        }
        let tid = r.get_str("task_id");
        let idx = active_findings.len();
        if !tid.is_empty() {
            by_task_id.entry(tid.clone()).or_insert(idx);
        }
        active_findings.push(FindingRecord {
            id: r.get_str("id"),
            task_id: tid,
            entity_name: r.get_str("entity_name"),
            jurisdiction: r.get_str("jurisdiction"),
            title: r.get_str("title"),
            summary: r.get_str("summary"),
            status,
            severity: r.get_str("severity"),
            fiscal_year: r.get_str("fiscal_year"),
            rule_triggered: r.get_str("rule_triggered"),
            exposure_inr: r.get_f64("monetary_exposure_inr").max(0.0),
            metrics,
        });
    }

    let mission_cleared = mission
        .get("cleared_count")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0);
    let cleared_tasks = mission_cleared.max(cleared_rows);

    Ok(LoadedVisualCorpus {
        tasks,
        active_findings,
        by_task_id,
        verified,
        peer_review,
        cleared_tasks,
        by_signal,
        generated_on: chrono::Utc::now().format("%Y-%m-%d").to_string(),
        documents_url: format!("/projects/{canon_slug}"),
        coverage_url: format!("/projects/{canon_slug}"),
    })
}

pub(super) async fn build_extended_visual_summary(
    read: &crate::db::DbRead<'_>,
    method: &str,
    mid: &str,
    canon_slug: &str,
    mission: &Value,
) -> Result<Option<(&'static str, Value)>, DbError> {
    let key = match method {
        "OR1" => "one_road_two_bills",
        "P5" => "one_teacher_five_grades",
        "P6" => "parliaments_to_do_list",
        "P7" => "only_one_bid",
        "P8" => "sovereign_lies",
        "P9" => "auditing_government_exams",
        "P10" => "innocent_but_locked_up",
        _ => return Ok(None),
    };
    let corpus = load_visual_corpus(read, mid, canon_slug, mission).await?;
    let val = match method {
        "OR1" => build_or1_visual(&corpus),
        "P5" => build_p5_visual(&corpus),
        "P6" => build_p6_visual(&corpus),
        "P7" => build_p7_visual(&corpus),
        "P8" => build_p8_visual(&corpus),
        "P9" => build_p9_visual(&corpus),
        "P10" => build_p10_visual(&corpus),
        _ => unreachable!(),
    };
    Ok(Some((key, val)))
}

fn build_or1_visual(c: &LoadedVisualCorpus) -> Value {
    #[derive(Default)]
    struct YearAgg {
        reports: HashSet<String>,
        pages: HashSet<String>,
        blocks: i64,
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        leads: i64,
        flagged_inr: f64,
    }

    let mut report_ids = HashSet::new();
    let mut all_pages = HashSet::new();
    let mut total_blocks = 0i64;
    let mut by_year: BTreeMap<String, YearAgg> = BTreeMap::new();

    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "one_road_two_bills");
        let rep = spec.get("report").unwrap_or(&Value::Null);
        let cag_id = jopt_str(rep, "cag_id").unwrap_or_else(|| jstr(rep, "report_no"));
        let yr = jopt_str(rep, "year")
            .or_else(|| jopt_str(rep, "report_year"))
            .unwrap_or_else(|| t.fiscal_year.trim_start_matches("FY").to_string());
        let y_key = if yr.is_empty() {
            "unknown".to_string()
        } else {
            yr
        };
        let y = by_year.entry(y_key.clone()).or_default();
        y.tasks += 1;
        match t.status.as_str() {
            "completed" => y.done += 1,
            "claimed" => y.claimed += 1,
            _ => y.open += 1,
        }
        if !cag_id.is_empty() {
            report_ids.insert(cag_id.clone());
            y.reports.insert(cag_id.clone());
        }
        if let Some(wins) = spec.get("windows").and_then(Value::as_array) {
            let n = wins.len() as i64;
            total_blocks += n;
            y.blocks += n;
            for w in wins {
                if let Some(p) = jopt_i64(w, "page") {
                    let pk = format!("{cag_id}:{p}");
                    all_pages.insert(pk.clone());
                    y.pages.insert(pk);
                }
            }
        }
    }

    let mut flagged_inr = 0.0f64;
    let mut top_leads = Vec::new();
    for f in &c.active_findings {
        flagged_inr += f.exposure_inr;
        let yr_raw = jopt_str(&f.metrics, "report_year")
            .unwrap_or_else(|| f.fiscal_year.trim_start_matches("FY").to_string());
        if !yr_raw.is_empty() {
            let y = by_year.entry(yr_raw.clone()).or_default();
            y.leads += 1;
            y.flagged_inr += f.exposure_inr;
        }
        if top_leads.len() < 25 {
            top_leads.push(json!({
                "finding_id": f.id,
                "title": f.title,
                "entity_name": f.entity_name,
                "fiscal_year": if yr_raw.is_empty() { f.fiscal_year.clone() } else { yr_raw },
                "status": f.status,
                "report_no": jstr(&f.metrics, "report_no"),
                "page": f.metrics.get("page").cloned().unwrap_or(Value::Null),
                "para_number": jstr(&f.metrics, "para_number"),
                "signal_category": jstr(&f.metrics, "signal_category"),
                "flagged_inr_cr": round2(f.exposure_inr / 1e7),
            }));
        }
    }

    let report_years: Vec<String> = by_year
        .keys()
        .filter(|k| k.as_str() != "unknown")
        .cloned()
        .collect();
    let years: Vec<Value> = by_year
        .into_iter()
        .filter(|(k, _)| k != "unknown")
        .map(|(year, y)| {
            json!({
                "year": year,
                "reports": y.reports.len(),
                "pages": y.pages.len(),
                "blocks": y.blocks,
                "tasks": y.tasks,
                "done": y.done,
                "claimed": y.claimed,
                "open": y.open,
                "pct": pct_of(y.done, y.tasks),
                "leads": y.leads,
                "flagged_inr_cr": round2(y.flagged_inr / 1e7),
            })
        })
        .collect();

    json!({
        "reports": report_ids.len(),
        "pages": all_pages.len(),
        "blocks": total_blocks,
        "report_years": report_years,
        "generated_on": c.generated_on,
        "leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "flagged_inr_cr": round2(flagged_inr / 1e7),
        "by_signal": c.by_signal,
        "years": years,
        "top_leads": top_leads,
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
    })
}

fn build_p5_visual(c: &LoadedVisualCorpus) -> Value {
    #[derive(Default)]
    struct YearAgg {
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        leads: i64,
        single_schools: i64,
        single_enrolments: i64,
        total_schools: i64,
        gov_primary_schools: i64,
        gov_primary_teachers: f64,
    }

    let mut states_set = HashSet::new();
    let mut by_year: BTreeMap<String, YearAgg> = BTreeMap::new();

    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "one_teacher_five_grades");
        let yr = jopt_str(spec, "academic_year").unwrap_or_else(|| t.fiscal_year.clone());
        let sk = jopt_str(spec, "state_key").unwrap_or_else(|| jstr(spec, "state_name"));
        if !sk.is_empty() {
            states_set.insert(sk);
        }
        let y = by_year.entry(yr).or_default();
        y.tasks += 1;
        match t.status.as_str() {
            "completed" => y.done += 1,
            "claimed" => y.claimed += 1,
            _ => y.open += 1,
        }
    }

    let mut flagged_students_total = 0i64;
    let mut top_states: Vec<(i64, Value)> = Vec::new();
    for f in &c.active_findings {
        let yr = jopt_str(&f.metrics, "academic_year").unwrap_or_else(|| f.fiscal_year.clone());
        let st_schools = jopt_i64(&f.metrics, "single_teacher_schools").unwrap_or(0);
        let st_enr = jopt_i64(&f.metrics, "single_teacher_enrolments").unwrap_or(0);
        let tot_sch = jopt_i64(&f.metrics, "total_schools").unwrap_or(0);
        let gp_sch = jopt_i64(&f.metrics, "gov_primary_1_5_schools").unwrap_or(0);
        let gp_tch = jopt_f64(&f.metrics, "gov_primary_1_5_teachers").unwrap_or(0.0);
        flagged_students_total += st_enr;
        let y = by_year.entry(yr.clone()).or_default();
        y.leads += 1;
        y.single_schools += st_schools;
        y.single_enrolments += st_enr;
        y.total_schools += tot_sch;
        y.gov_primary_schools += gp_sch;
        y.gov_primary_teachers += gp_tch;

        let sname = jopt_str(&f.metrics, "state_name").unwrap_or_else(|| f.entity_name.clone());
        top_states.push((
            st_enr,
            json!({
                "finding_id": f.id,
                "state_name": sname,
                "academic_year": yr,
                "status": f.status,
                "signal_category": jstr(&f.metrics, "signal_category"),
                "single_teacher_schools": st_schools,
                "total_schools": tot_sch,
                "single_teacher_share_pct": jopt_f64(&f.metrics, "single_teacher_share_pct").unwrap_or_else(|| pct_of(st_schools, tot_sch)),
                "single_teacher_enrolments": st_enr,
                "students_per_single_teacher": jopt_f64(&f.metrics, "students_per_single_teacher").unwrap_or(0.0),
                "gov_primary_schools": gp_sch,
                "gov_primary_teachers_per_school": f.metrics.get("gov_primary_teachers_per_school").cloned().unwrap_or(Value::Null),
            }),
        ));
    }
    top_states.sort_by_key(|a| std::cmp::Reverse(a.0));
    let top_states_vals: Vec<Value> = top_states.into_iter().take(40).map(|(_, v)| v).collect();

    let academic_years: Vec<String> = by_year.keys().filter(|k| !k.is_empty()).cloned().collect();
    let national_baseline = by_year
        .iter()
        .rev()
        .find(|(k, y)| !k.is_empty() && y.single_schools > 0)
        .map(|(_, y)| {
            json!({
                "total_schools": y.total_schools,
                "single_teacher_schools": y.single_schools,
                "single_teacher_enrolments": y.single_enrolments,
                "single_teacher_share_pct": pct_of(y.single_schools, y.total_schools),
                "students_per_single_teacher": if y.single_schools > 0 { round2(y.single_enrolments as f64 / y.single_schools as f64) } else { 0.0 },
                "gov_primary_1_5_schools": y.gov_primary_schools,
                "gov_primary_teachers_per_school": if y.gov_primary_schools > 0 { round2(y.gov_primary_teachers / y.gov_primary_schools as f64) } else { 0.0 },
            })
        })
        .unwrap_or_else(|| json!({}));

    let years: Vec<Value> = by_year
        .into_iter()
        .filter(|(k, _)| !k.is_empty())
        .map(|(year, y)| {
            json!({
                "year": year,
                "tasks": y.tasks,
                "done": y.done,
                "claimed": y.claimed,
                "open": y.open,
                "pct": pct_of(y.done, y.tasks),
                "leads": y.leads,
                "all_india_single_teacher_schools": y.single_schools,
                "all_india_single_teacher_enrolments": y.single_enrolments,
            })
        })
        .collect();

    json!({
        "academic_years": academic_years,
        "states_covered": states_set.len(),
        "total_tasks": c.tasks.len(),
        "generated_on": c.generated_on,
        "national_baseline": national_baseline,
        "leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "flagged_students_total": flagged_students_total,
        "by_signal": c.by_signal,
        "years": years,
        "top_states": top_states_vals,
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
    })
}

fn classify_p6_status(raw: &str) -> &'static str {
    let lo = raw.trim().to_ascii_lowercase();
    if lo.contains("fulfil") || lo.contains("implement") && !lo.contains("partly") {
        "fulfilled"
    } else if lo.contains("partly") || lo.contains("partial") {
        "partly_implemented"
    } else if lo.contains("drop") {
        "dropped"
    } else if lo.contains("pend") {
        "pending"
    } else {
        "other"
    }
}

fn build_p6_visual(c: &LoadedVisualCorpus) -> Value {
    #[derive(Default)]
    struct HouseAgg {
        house: String,
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        pending: i64,
        fulfilled: i64,
        partly: i64,
        dropped: i64,
        leads: i64,
    }
    #[derive(Default)]
    struct MinAgg {
        ministry: String,
        ministry_key: String,
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        lok_sabha_tasks: i64,
        rajya_sabha_tasks: i64,
        pending: i64,
        fulfilled: i64,
        partly: i64,
        dropped: i64,
        other: i64,
        leads: i64,
        verified: i64,
    }

    let mut houses_set = BTreeSet::new();
    let mut by_house: BTreeMap<String, HouseAgg> = BTreeMap::new();
    let mut by_recorded_status: BTreeMap<String, i64> = BTreeMap::new();
    let mut ministries: BTreeMap<String, MinAgg> = BTreeMap::new();
    let mut anchor_case: Option<Value> = None;

    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "parliaments_to_do_list");
        let house = jopt_str(spec, "house").unwrap_or_else(|| {
            if jstr(spec, "house_code").eq_ignore_ascii_case("RS") {
                "Rajya Sabha".to_string()
            } else {
                "Lok Sabha".to_string()
            }
        });
        let house_key = house.to_ascii_lowercase().replace(' ', "_");
        houses_set.insert(house.clone());
        let rec_status = jopt_str(spec, "recorded_status").unwrap_or_else(|| "pending".to_string());
        let bucket = classify_p6_status(&rec_status);
        *by_recorded_status.entry(rec_status.clone()).or_insert(0) += 1;

        let h = by_house.entry(house_key).or_insert_with(|| HouseAgg {
            house: house.clone(),
            ..Default::default()
        });
        h.tasks += 1;
        match t.status.as_str() {
            "completed" => h.done += 1,
            "claimed" => h.claimed += 1,
            _ => h.open += 1,
        }
        match bucket {
            "fulfilled" => h.fulfilled += 1,
            "partly_implemented" => h.partly += 1,
            "dropped" => h.dropped += 1,
            "pending" => h.pending += 1,
            _ => {}
        }

        let ministry = jopt_str(spec, "ministry").unwrap_or_else(|| "Unspecified".to_string());
        let mkey = jopt_str(spec, "ministry_key").unwrap_or_else(|| ministry.to_ascii_lowercase());
        let m = ministries.entry(mkey.clone()).or_insert_with(|| MinAgg {
            ministry: ministry.clone(),
            ministry_key: mkey,
            ..Default::default()
        });
        m.tasks += 1;
        match t.status.as_str() {
            "completed" => m.done += 1,
            "claimed" => m.claimed += 1,
            _ => m.open += 1,
        }
        if house.to_ascii_lowercase().contains("rajya") {
            m.rajya_sabha_tasks += 1;
        } else {
            m.lok_sabha_tasks += 1;
        }
        match bucket {
            "fulfilled" => m.fulfilled += 1,
            "partly_implemented" => m.partly += 1,
            "dropped" => m.dropped += 1,
            "pending" => m.pending += 1,
            _ => m.other += 1,
        }

        if anchor_case.is_none() && jbool(spec, "is_anchor_case") {
            let f_opt = c
                .by_task_id
                .get(&t.id)
                .and_then(|&idx| c.active_findings.get(idx));
            anchor_case = Some(json!({
                "task_id": t.id,
                "finding_id": f_opt.map(|f| f.id.as_str()),
                "assurance_ref": jstr(spec, "assurance_ref"),
                "house": house,
                "session": jstr(spec, "session"),
                "promise_date": jstr(spec, "promise_date"),
                "ministry": ministry,
                "member": jopt_str(spec, "member"),
                "minister": jopt_str(spec, "minister"),
                "subject": jstr(spec, "subject"),
                "recorded_status": rec_status,
                "days_elapsed": f_opt.and_then(|f| jopt_i64(&f.metrics, "days_elapsed")),
                "original_promise": f_opt.map(|f| jstr(&f.metrics, "original_promise")).unwrap_or_default(),
                "followup_answer": f_opt.map(|f| jstr(&f.metrics, "followup_answer")).unwrap_or_default(),
                "source_url": jopt_str(&t.payload, "retrieval_url"),
                "secondary_url": jopt_str(&t.payload, "secondary_url"),
            }));
        }
    }

    let mut top_leads = Vec::new();
    for f in &c.active_findings {
        let house = jopt_str(&f.metrics, "house").unwrap_or_else(|| "Lok Sabha".to_string());
        let hkey = house.to_ascii_lowercase().replace(' ', "_");
        if let Some(h) = by_house.get_mut(&hkey) {
            h.leads += 1;
        }
        let ministry = jopt_str(&f.metrics, "ministry").unwrap_or_else(|| f.entity_name.clone());
        let mkey =
            jopt_str(&f.metrics, "ministry_key").unwrap_or_else(|| ministry.to_ascii_lowercase());
        if let Some(m) = ministries.get_mut(&mkey) {
            m.leads += 1;
            if is_verified_finding_status(&f.status) {
                m.verified += 1;
            }
        }
        if jbool(&f.metrics, "is_anchor_case") {
            anchor_case = Some(json!({
                "task_id": f.task_id,
                "finding_id": f.id,
                "assurance_ref": jstr(&f.metrics, "assurance_ref"),
                "house": house,
                "session": jstr(&f.metrics, "session"),
                "promise_date": jstr(&f.metrics, "promise_date"),
                "ministry": ministry,
                "member": jopt_str(&f.metrics, "member"),
                "minister": jopt_str(&f.metrics, "minister"),
                "subject": jopt_str(&f.metrics, "subject").unwrap_or_else(|| f.title.clone()),
                "recorded_status": jstr(&f.metrics, "recorded_status"),
                "days_elapsed": jopt_i64(&f.metrics, "days_elapsed"),
                "original_promise": jstr(&f.metrics, "original_promise"),
                "followup_answer": jstr(&f.metrics, "followup_answer"),
            }));
        }
        if top_leads.len() < 25 {
            top_leads.push(json!({
                "finding_id": f.id,
                "title": f.title,
                "ministry": ministry,
                "house": house,
                "session": jstr(&f.metrics, "session"),
                "assurance_ref": jstr(&f.metrics, "assurance_ref"),
                "promise_date": jstr(&f.metrics, "promise_date"),
                "recorded_status": jstr(&f.metrics, "recorded_status"),
                "signal_category": jstr(&f.metrics, "signal_category"),
                "days_elapsed": jopt_i64(&f.metrics, "days_elapsed"),
                "original_promise": jstr(&f.metrics, "original_promise"),
                "followup_answer": jstr(&f.metrics, "followup_answer"),
                "status": f.status,
            }));
        }
    }

    let mut min_list: Vec<MinAgg> = ministries.into_values().collect();
    min_list.sort_by(|a, b| b.leads.cmp(&a.leads).then(b.tasks.cmp(&a.tasks)));
    let ministries_out: Vec<Value> = min_list
        .iter()
        .take(50)
        .map(|m| {
            json!({
                "ministry": m.ministry,
                "ministry_key": m.ministry_key,
                "tasks": m.tasks,
                "done": m.done,
                "claimed": m.claimed,
                "open": m.open,
                "pct": pct_of(m.done, m.tasks),
                "lok_sabha_tasks": m.lok_sabha_tasks,
                "rajya_sabha_tasks": m.rajya_sabha_tasks,
                "pending_count": m.pending,
                "fulfilled_count": m.fulfilled,
                "partly_implemented_count": m.partly,
                "dropped_count": m.dropped,
                "other_count": m.other,
                "leads": m.leads,
                "verified": m.verified,
            })
        })
        .collect();

    let by_house_out: serde_json::Map<String, Value> = by_house
        .into_iter()
        .map(|(k, h)| {
            (
                k,
                json!({
                    "house": h.house,
                    "tasks": h.tasks,
                    "done": h.done,
                    "claimed": h.claimed,
                    "open": h.open,
                    "pct": pct_of(h.done, h.tasks),
                    "pending_count": h.pending,
                    "fulfilled_count": h.fulfilled,
                    "partly_implemented_count": h.partly,
                    "dropped_count": h.dropped,
                    "leads": h.leads,
                }),
            )
        })
        .collect();

    json!({
        "total_tasks": c.tasks.len(),
        "ministries_covered": min_list.len(),
        "houses": houses_set.into_iter().collect::<Vec<_>>(),
        "by_house": by_house_out,
        "generated_on": c.generated_on,
        "as_of_date": c.generated_on,
        "by_recorded_status": by_recorded_status,
        "leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "by_signal": c.by_signal,
        "anchor_case": anchor_case,
        "ministries": ministries_out,
        "top_leads": top_leads,
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
    })
}

fn build_p7_visual(c: &LoadedVisualCorpus) -> Value {
    #[derive(Default)]
    struct CohortAgg {
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        leads: i64,
        flagged_inr: f64,
    }
    #[derive(Default)]
    struct YearAgg {
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        sb: i64,
        rw: i64,
        both: i64,
        leads: i64,
        flagged_inr: f64,
    }
    #[derive(Default)]
    struct JurAgg {
        jurisdiction: String,
        level: String,
        portal: String,
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        sb: i64,
        rw: i64,
        both: i64,
        authorities: HashSet<String>,
        leads: i64,
        flagged_inr: f64,
    }
    #[derive(Default)]
    struct AuthAgg {
        authority: String,
        authority_key: String,
        jurisdiction: String,
        level: String,
        portal: String,
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        sb: i64,
        rw: i64,
        both: i64,
        leads: i64,
        verified: i64,
        flagged_inr: f64,
        winners: HashSet<String>,
        sb_rate: Option<f64>,
    }

    let mut portals = HashSet::new();
    let mut by_cohort: BTreeMap<String, CohortAgg> = BTreeMap::new();
    let mut by_year: BTreeMap<String, YearAgg> = BTreeMap::new();
    let mut by_jur: BTreeMap<String, JurAgg> = BTreeMap::new();
    let mut by_auth: BTreeMap<String, AuthAgg> = BTreeMap::new();
    let mut anchor_case: Option<Value> = None;

    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "only_one_bid");
        let mode = jopt_str(spec, "audit_mode").unwrap_or_else(|| "single_bidder".to_string());
        let yr = jopt_str(spec, "year")
            .or_else(|| jopt_str(spec, "fiscal_year"))
            .unwrap_or_else(|| t.fiscal_year.clone());
        let portal = jstr(spec, "portal");
        if !portal.is_empty() {
            portals.insert(portal.clone());
        }
        let jur = jopt_str(spec, "jurisdiction").unwrap_or_else(|| "India".to_string());
        let jlevel = jopt_str(spec, "jurisdiction_level").unwrap_or_else(|| "central".to_string());
        let auth = jopt_str(spec, "authority").unwrap_or_else(|| jur.clone());
        let akey = jopt_str(spec, "authority_key").unwrap_or_else(|| auth.to_ascii_lowercase());

        let co = by_cohort.entry(mode.clone()).or_default();
        co.tasks += 1;
        match t.status.as_str() {
            "completed" => co.done += 1,
            "claimed" => co.claimed += 1,
            _ => co.open += 1,
        }

        if !yr.is_empty() {
            let y = by_year.entry(yr).or_default();
            y.tasks += 1;
            match t.status.as_str() {
                "completed" => y.done += 1,
                "claimed" => y.claimed += 1,
                _ => y.open += 1,
            }
            match mode.as_str() {
                "repeat_winner" => y.rw += 1,
                "both" => y.both += 1,
                _ => y.sb += 1,
            }
        }

        let j = by_jur.entry(jur.clone()).or_insert_with(|| JurAgg {
            jurisdiction: jur.clone(),
            level: jlevel.clone(),
            portal: portal.clone(),
            ..Default::default()
        });
        j.tasks += 1;
        match t.status.as_str() {
            "completed" => j.done += 1,
            "claimed" => j.claimed += 1,
            _ => j.open += 1,
        }
        match mode.as_str() {
            "repeat_winner" => j.rw += 1,
            "both" => j.both += 1,
            _ => j.sb += 1,
        }
        j.authorities.insert(akey.clone());

        let a = by_auth.entry(akey.clone()).or_insert_with(|| AuthAgg {
            authority: auth.clone(),
            authority_key: akey.clone(),
            jurisdiction: jur.clone(),
            level: jlevel.clone(),
            portal: portal.clone(),
            ..Default::default()
        });
        a.tasks += 1;
        match t.status.as_str() {
            "completed" => a.done += 1,
            "claimed" => a.claimed += 1,
            _ => a.open += 1,
        }
        match mode.as_str() {
            "repeat_winner" => a.rw += 1,
            "both" => a.both += 1,
            _ => a.sb += 1,
        }

        if anchor_case.is_none() && jbool(spec, "is_anchor_case") {
            let f_opt = c
                .by_task_id
                .get(&t.id)
                .and_then(|&idx| c.active_findings.get(idx));
            anchor_case = Some(json!({
                "task_id": t.id,
                "case_key": jopt_str(spec, "case_key"),
                "finding_id": f_opt.map(|f| f.id.as_str()),
                "portal": portal,
                "authority": auth,
                "jurisdiction": jur,
                "jurisdiction_level": jlevel,
                "fiscal_year": jopt_str(spec, "fiscal_year"),
                "audit_mode": mode,
                "summary": f_opt.map(|f| f.summary.as_str()),
                "source_url": jopt_str(&t.payload, "retrieval_url"),
                "secondary_url": jopt_str(&t.payload, "secondary_url"),
            }));
        }
    }

    let mut flagged_inr = 0.0f64;
    let mut repeat_winners: BTreeMap<String, Value> = BTreeMap::new();
    let mut distinct_winners = HashSet::new();
    let mut top_leads = Vec::new();

    for f in &c.active_findings {
        flagged_inr += f.exposure_inr;
        let mode =
            jopt_str(&f.metrics, "audit_mode").unwrap_or_else(|| "single_bidder".to_string());
        if let Some(co) = by_cohort.get_mut(&mode) {
            co.leads += 1;
            co.flagged_inr += f.exposure_inr;
        }
        let fy = jopt_str(&f.metrics, "fiscal_year").unwrap_or_else(|| f.fiscal_year.clone());
        let ykey = if by_year.contains_key(&fy) {
            fy.clone()
        } else {
            fy.chars().take(4).collect::<String>()
        };
        if let Some(y) = by_year.get_mut(&ykey) {
            y.leads += 1;
            y.flagged_inr += f.exposure_inr;
        }
        let jur = jopt_str(&f.metrics, "jurisdiction").unwrap_or_else(|| f.jurisdiction.clone());
        if let Some(j) = by_jur.get_mut(&jur) {
            j.leads += 1;
            j.flagged_inr += f.exposure_inr;
        }
        let auth = jopt_str(&f.metrics, "authority").unwrap_or_else(|| f.entity_name.clone());
        let akey =
            jopt_str(&f.metrics, "authority_key").unwrap_or_else(|| auth.to_ascii_lowercase());
        let wname = jstr(&f.metrics, "winner_name");
        let wkey = jopt_str(&f.metrics, "normalized_winner_key")
            .unwrap_or_else(|| wname.to_ascii_lowercase());
        if !wkey.is_empty() {
            distinct_winners.insert(wkey.clone());
        }
        if let Some(a) = by_auth.get_mut(&akey) {
            a.leads += 1;
            a.flagged_inr += f.exposure_inr;
            if is_verified_finding_status(&f.status) {
                a.verified += 1;
            }
            if !wkey.is_empty() {
                a.winners.insert(wkey.clone());
            }
            if a.sb_rate.is_none() {
                a.sb_rate = jopt_f64(&f.metrics, "authority_single_bid_rate_pct");
            }
        }
        if !wname.is_empty() {
            let rw_key = format!("{akey}::{wkey}");
            repeat_winners.entry(rw_key).or_insert_with(|| {
                json!({
                    "winner_name": wname,
                    "normalized_winner_key": wkey,
                    "authority": auth,
                    "authority_key": akey,
                    "jurisdiction": jur,
                    "portal": jstr(&f.metrics, "portal"),
                    "winner_total_wins": jopt_i64(&f.metrics, "winner_total_wins").unwrap_or(1),
                    "winner_single_bid_wins": jopt_i64(&f.metrics, "winner_single_bid_wins").unwrap_or(0),
                    "winner_cohort_total_inr": jopt_f64(&f.metrics, "winner_cohort_total_inr"),
                    "winner_share_by_count_pct": jopt_f64(&f.metrics, "winner_share_by_count_pct"),
                    "winner_share_by_value_pct": jopt_f64(&f.metrics, "winner_share_by_value_pct"),
                    "consecutive_win_streak": jopt_i64(&f.metrics, "consecutive_win_streak"),
                    "leads": 1,
                    "related_tender_ids": f.metrics.get("related_tender_ids").cloned().unwrap_or(json!([])),
                    "finding_id": f.id,
                })
            });
        }
        if jbool(&f.metrics, "is_anchor_case") {
            anchor_case = Some(json!({
                "task_id": f.task_id,
                "case_key": jopt_str(&f.metrics, "case_key"),
                "finding_id": f.id,
                "portal": jstr(&f.metrics, "portal"),
                "authority": auth,
                "jurisdiction": jur,
                "jurisdiction_level": jstr(&f.metrics, "jurisdiction_level"),
                "tender_id": jstr(&f.metrics, "tender_id"),
                "ocid": jstr(&f.metrics, "ocid"),
                "tender_title": jstr(&f.metrics, "tender_title"),
                "title": f.title,
                "fiscal_year": fy,
                "audit_mode": mode,
                "signal_category": jstr(&f.metrics, "signal_category"),
                "procurement_method": jstr(&f.metrics, "procurement_method"),
                "bids_received": f.metrics.get("bids_received").cloned().unwrap_or(Value::Null),
                "technically_qualified_bids": f.metrics.get("technically_qualified_bids").cloned().unwrap_or(Value::Null),
                "effective_bids": f.metrics.get("effective_bids").cloned().unwrap_or(Value::Null),
                "single_bid_mechanism": jopt_str(&f.metrics, "single_bid_mechanism"),
                "bid_window_days": jopt_i64(&f.metrics, "bid_window_days"),
                "winner_name": wname,
                "winner_total_wins": jopt_i64(&f.metrics, "winner_total_wins"),
                "winner_single_bid_wins": jopt_i64(&f.metrics, "winner_single_bid_wins"),
                "winner_share_by_count_pct": jopt_f64(&f.metrics, "winner_share_by_count_pct"),
                "winner_share_by_value_pct": jopt_f64(&f.metrics, "winner_share_by_value_pct"),
                "consecutive_win_streak": jopt_i64(&f.metrics, "consecutive_win_streak"),
                "amount_type": jstr(&f.metrics, "amount_type"),
                "award_value_inr": jopt_f64(&f.metrics, "award_value_inr"),
                "tender_estimate_inr": jopt_f64(&f.metrics, "tender_estimate_inr"),
                "target_value_inr_cr": round2(f.exposure_inr / 1e7),
                "winner_cohort_total_inr": jopt_f64(&f.metrics, "winner_cohort_total_inr"),
                "governing_instrument": jstr(&f.metrics, "governing_instrument"),
                "summary": f.summary,
            }));
        }
        if top_leads.len() < 25 {
            top_leads.push(json!({
                "finding_id": f.id,
                "title": f.title,
                "authority": auth,
                "entity_name": f.entity_name,
                "jurisdiction": jur,
                "portal": jstr(&f.metrics, "portal"),
                "fiscal_year": fy,
                "tender_id": jstr(&f.metrics, "tender_id"),
                "ocid": jstr(&f.metrics, "ocid"),
                "audit_mode": mode,
                "signal_category": jstr(&f.metrics, "signal_category"),
                "verdict": jstr(&f.metrics, "verdict"),
                "bids_received": f.metrics.get("bids_received").cloned().unwrap_or(Value::Null),
                "technically_qualified_bids": f.metrics.get("technically_qualified_bids").cloned().unwrap_or(Value::Null),
                "effective_bids": f.metrics.get("effective_bids").cloned().unwrap_or(Value::Null),
                "winner_name": wname,
                "winner_total_wins": jopt_i64(&f.metrics, "winner_total_wins"),
                "winner_single_bid_wins": jopt_i64(&f.metrics, "winner_single_bid_wins"),
                "flagged_inr_cr": round2(f.exposure_inr / 1e7),
                "monetary_exposure_inr": f.exposure_inr,
                "status": f.status,
            }));
        }
    }

    let year_keys: Vec<String> = by_year.keys().cloned().collect();
    let year_range = match (year_keys.first(), year_keys.last()) {
        (Some(a), Some(b)) if a != b => format!("{a}–{b}"),
        (Some(a), _) => a.clone(),
        _ => String::new(),
    };
    let by_cohort_out: serde_json::Map<String, Value> = by_cohort
        .into_iter()
        .map(|(k, v)| {
            (
                k.clone(),
                json!({
                    "cohort": k,
                    "tasks": v.tasks,
                    "done": v.done,
                    "claimed": v.claimed,
                    "open": v.open,
                    "pct": pct_of(v.done, v.tasks),
                    "leads": v.leads,
                    "flagged_inr_cr": round2(v.flagged_inr / 1e7),
                }),
            )
        })
        .collect();
    let years_out: Vec<Value> = by_year
        .into_iter()
        .map(|(yr, y)| {
            json!({
                "year": yr,
                "fiscal_year": yr,
                "tasks": y.tasks,
                "done": y.done,
                "claimed": y.claimed,
                "open": y.open,
                "pct": pct_of(y.done, y.tasks),
                "single_bidder_tasks": y.sb,
                "repeat_winner_tasks": y.rw,
                "both_tasks": y.both,
                "leads": y.leads,
                "flagged_inr_cr": round2(y.flagged_inr / 1e7),
            })
        })
        .collect();
    let jurisdictions_out: Vec<Value> = by_jur
        .into_values()
        .map(|j| {
            json!({
                "jurisdiction": j.jurisdiction,
                "jurisdiction_level": j.level,
                "portal": j.portal,
                "tasks": j.tasks,
                "done": j.done,
                "claimed": j.claimed,
                "open": j.open,
                "pct": pct_of(j.done, j.tasks),
                "single_bidder_tasks": j.sb,
                "repeat_winner_tasks": j.rw,
                "both_tasks": j.both,
                "authorities": j.authorities.len(),
                "leads": j.leads,
                "flagged_inr_cr": round2(j.flagged_inr / 1e7),
            })
        })
        .collect();
    let mut auth_vec: Vec<AuthAgg> = by_auth.into_values().collect();
    let authorities_covered = auth_vec.len();
    auth_vec.sort_by(|a, b| b.leads.cmp(&a.leads).then(b.tasks.cmp(&a.tasks)));
    let top_authorities: Vec<Value> = auth_vec
        .into_iter()
        .take(25)
        .map(|a| {
            json!({
                "authority": a.authority,
                "authority_key": a.authority_key,
                "jurisdiction": a.jurisdiction,
                "jurisdiction_level": a.level,
                "portal": a.portal,
                "tasks": a.tasks,
                "done": a.done,
                "claimed": a.claimed,
                "open": a.open,
                "pct": pct_of(a.done, a.tasks),
                "single_bidder_tasks": a.sb,
                "repeat_winner_tasks": a.rw,
                "both_tasks": a.both,
                "single_bid_rate_pct": a.sb_rate,
                "distinct_repeat_winners": a.winners.len(),
                "leads": a.leads,
                "verified": a.verified,
                "flagged_inr_cr": round2(a.flagged_inr / 1e7),
            })
        })
        .collect();
    let mut top_rw: Vec<Value> = repeat_winners.into_values().collect();
    top_rw.sort_by(|a, b| {
        jopt_i64(b, "winner_single_bid_wins")
            .cmp(&jopt_i64(a, "winner_single_bid_wins"))
            .then_with(|| jopt_i64(b, "winner_total_wins").cmp(&jopt_i64(a, "winner_total_wins")))
    });
    top_rw.truncate(25);

    json!({
        "generated_on": c.generated_on,
        "as_of_date": c.generated_on,
        "total_tasks": c.tasks.len(),
        "year_range": year_range,
        "portals_covered": portals.len(),
        "authorities_covered": authorities_covered,
        "distinct_repeat_winners": distinct_winners.len(),
        "leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "flagged_total_inr_cr": round2(flagged_inr / 1e7),
        "by_cohort": by_cohort_out,
        "by_signal": c.by_signal,
        "years": years_out,
        "jurisdictions": jurisdictions_out,
        "top_authorities": top_authorities,
        "top_repeat_winners": top_rw,
        "anchor_case": anchor_case,
        "top_leads": top_leads,
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
    })
}

fn build_p8_visual(c: &LoadedVisualCorpus) -> Value {
    #[derive(Default)]
    struct Bucket {
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        leads: i64,
        cleared: i64,
        flagged_inr: f64,
    }
    #[derive(Default)]
    struct JurAgg {
        jurisdiction: String,
        level: String,
        state_or_ut: Option<String>,
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        leads: i64,
        cleared: i64,
        flagged_inr: f64,
    }
    #[derive(Default)]
    struct SchemeAgg {
        scheme_name: String,
        scheme_slug: String,
        jurisdiction: String,
        level: String,
        state_or_ut: Option<String>,
        category: String,
        mechanism: String,
        impact: String,
        tasks: i64,
        done: i64,
        leads: i64,
        cleared: i64,
        is_sgb_anchor: bool,
    }

    let mut scheme_set = HashSet::new();
    let mut state_ut_set = HashSet::new();
    let mut sgb_tasks_count = 0i64;
    let mut cleared_controls = 0i64;
    let mut by_level: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut by_mech: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut by_impact: BTreeMap<String, i64> = BTreeMap::new();
    let mut by_cat: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut by_jur: BTreeMap<String, JurAgg> = BTreeMap::new();
    let mut by_scheme: BTreeMap<String, SchemeAgg> = BTreeMap::new();
    let mut sgb_anchor_case: Option<Value> = None;

    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "sovereign_lies");
        let sname = jopt_str(spec, "scheme_name").unwrap_or_else(|| "Scheme".to_string());
        let sslug = jopt_str(spec, "scheme_slug").unwrap_or_else(|| sname.to_ascii_lowercase());
        scheme_set.insert(sslug.clone());
        let jur = jopt_str(spec, "jurisdiction").unwrap_or_else(|| "Union of India".to_string());
        let jlevel = jopt_str(spec, "jurisdiction_level").unwrap_or_else(|| "union".to_string());
        let st_ut = jopt_str(spec, "state_or_ut");
        if let Some(ref s) = st_ut {
            state_ut_set.insert(s.clone());
        }
        let cat = jopt_str(spec, "scheme_category")
            .unwrap_or_else(|| "welfare_health_public_services".to_string());
        let mech = jopt_str(spec, "walkback_mechanism")
            .unwrap_or_else(|| "midstream_benefit_cut".to_string());
        let impact = jopt_str(spec, "retroactive_impact")
            .unwrap_or_else(|| "mid_stream_active_scheme".to_string());
        let is_sgb = jbool(spec, "is_sgb_anchor");
        if is_sgb {
            sgb_tasks_count += 1;
        }
        if mech == "grandfathered_or_honored" || impact == "grandfathered_or_honored" {
            cleared_controls += 1;
        }
        let is_done = t.status == "completed";
        let is_claimed = t.status == "claimed";

        for bucket in [
            by_level.entry(jlevel.clone()).or_default(),
            by_mech.entry(mech.clone()).or_default(),
            by_cat.entry(cat.clone()).or_default(),
        ] {
            bucket.tasks += 1;
            if is_done {
                bucket.done += 1;
            } else if is_claimed {
                bucket.claimed += 1;
            } else {
                bucket.open += 1;
            }
        }
        *by_impact.entry(impact.clone()).or_insert(0) += 1;

        let j = by_jur.entry(jur.clone()).or_insert_with(|| JurAgg {
            jurisdiction: jur.clone(),
            level: jlevel.clone(),
            state_or_ut: st_ut.clone(),
            ..Default::default()
        });
        j.tasks += 1;
        if is_done {
            j.done += 1;
        } else if is_claimed {
            j.claimed += 1;
        } else {
            j.open += 1;
        }

        let sc = by_scheme.entry(sslug.clone()).or_insert_with(|| SchemeAgg {
            scheme_name: sname.clone(),
            scheme_slug: sslug.clone(),
            jurisdiction: jur.clone(),
            level: jlevel.clone(),
            state_or_ut: st_ut.clone(),
            category: cat.clone(),
            mechanism: mech.clone(),
            impact: impact.clone(),
            is_sgb_anchor: is_sgb,
            ..Default::default()
        });
        sc.tasks += 1;
        if is_done {
            sc.done += 1;
        }
        if is_sgb {
            sc.is_sgb_anchor = true;
        }

        if sgb_anchor_case.is_none() && is_sgb {
            let f_opt = c
                .by_task_id
                .get(&t.id)
                .and_then(|&idx| c.active_findings.get(idx));
            sgb_anchor_case = Some(json!({
                "task_id": t.id,
                "finding_id": f_opt.map(|f| f.id.as_str()),
                "scheme_name": sname,
                "tranche_or_phase": jopt_str(spec, "tranche_or_phase"),
                "jurisdiction": jur,
                "authority": jstr(spec, "authority"),
                "promise_date": jopt_str(spec, "promise_date"),
                "promise_summary": jstr(spec, "promise_summary"),
                "promise_document_ref": jopt_str(spec, "promise_document_ref"),
                "walkback_date": jopt_str(spec, "walkback_date"),
                "walkback_summary": jstr(spec, "walkback_summary"),
                "walkback_document_ref": jopt_str(spec, "walkback_document_ref"),
                "walkback_mechanism": mech,
                "retroactive_impact": impact,
                "promised_metric": jopt_str(spec, "promised_metric"),
                "revised_metric": jopt_str(spec, "revised_metric"),
                "metric_unit": jopt_str(spec, "metric_unit"),
                "affected_group": jopt_str(spec, "affected_group"),
                "days_from_promise_to_walkback": f_opt.and_then(|f| jopt_i64(&f.metrics, "days_from_promise_to_walkback")),
                "source_url": jopt_str(&t.payload, "retrieval_url"),
                "secondary_url": jopt_str(&t.payload, "secondary_url"),
            }));
        }
    }

    let mut flagged_inr = 0.0f64;
    let mut top_leads = Vec::new();
    for f in &c.active_findings {
        flagged_inr += f.exposure_inr;
        let jlevel = jstr(&f.metrics, "jurisdiction_level");
        let mech = jstr(&f.metrics, "walkback_mechanism");
        let cat = jstr(&f.metrics, "scheme_category");
        let jur = jopt_str(&f.metrics, "jurisdiction").unwrap_or_else(|| f.jurisdiction.clone());
        let sslug = jstr(&f.metrics, "scheme_slug");

        if let Some(b) = by_level.get_mut(&jlevel) {
            b.leads += 1;
            b.flagged_inr += f.exposure_inr;
        }
        if let Some(b) = by_mech.get_mut(&mech) {
            b.leads += 1;
            b.flagged_inr += f.exposure_inr;
        }
        if let Some(b) = by_cat.get_mut(&cat) {
            b.leads += 1;
            b.flagged_inr += f.exposure_inr;
        }
        if let Some(j) = by_jur.get_mut(&jur) {
            j.leads += 1;
            j.flagged_inr += f.exposure_inr;
        }
        if let Some(sc) = by_scheme.get_mut(&sslug) {
            sc.leads += 1;
        }
        if jbool(&f.metrics, "is_sgb_anchor") {
            sgb_anchor_case = Some(json!({
                "task_id": f.task_id,
                "finding_id": f.id,
                "scheme_name": jstr(&f.metrics, "scheme_name"),
                "tranche_or_phase": jopt_str(&f.metrics, "tranche_or_phase"),
                "jurisdiction": jur,
                "authority": jopt_str(&f.metrics, "authority").unwrap_or_else(|| f.entity_name.clone()),
                "promise_date": jopt_str(&f.metrics, "promise_date"),
                "promise_summary": jstr(&f.metrics, "promise_summary"),
                "promise_document_ref": jopt_str(&f.metrics, "promise_document_ref"),
                "walkback_date": jopt_str(&f.metrics, "walkback_date"),
                "walkback_summary": jstr(&f.metrics, "walkback_summary"),
                "walkback_document_ref": jopt_str(&f.metrics, "walkback_document_ref"),
                "walkback_mechanism": mech,
                "retroactive_impact": jstr(&f.metrics, "retroactive_impact"),
                "promised_metric": jopt_str(&f.metrics, "promised_metric"),
                "revised_metric": jopt_str(&f.metrics, "revised_metric"),
                "metric_unit": jopt_str(&f.metrics, "metric_unit"),
                "affected_group": jopt_str(&f.metrics, "affected_group"),
                "days_from_promise_to_walkback": jopt_i64(&f.metrics, "days_from_promise_to_walkback"),
            }));
        }
        if top_leads.len() < 25 {
            top_leads.push(json!({
                "finding_id": f.id,
                "title": f.title,
                "scheme_name": jstr(&f.metrics, "scheme_name"),
                "scheme_slug": sslug,
                "tranche_or_phase": jopt_str(&f.metrics, "tranche_or_phase"),
                "entity_name": f.entity_name,
                "jurisdiction": jur,
                "jurisdiction_level": jlevel,
                "state_or_ut": jopt_str(&f.metrics, "state_or_ut"),
                "scheme_category": cat,
                "walkback_mechanism": mech,
                "retroactive_impact": jstr(&f.metrics, "retroactive_impact"),
                "signal_category": jstr(&f.metrics, "signal_category"),
                "promise_date": jopt_str(&f.metrics, "promise_date"),
                "walkback_date": jopt_str(&f.metrics, "walkback_date"),
                "days_from_promise_to_walkback": jopt_i64(&f.metrics, "days_from_promise_to_walkback"),
                "promised_metric": jopt_str(&f.metrics, "promised_metric"),
                "revised_metric": jopt_str(&f.metrics, "revised_metric"),
                "metric_unit": jopt_str(&f.metrics, "metric_unit"),
                "affected_group": jopt_str(&f.metrics, "affected_group"),
                "is_sgb_anchor": jbool(&f.metrics, "is_sgb_anchor"),
                "monetary_exposure_inr": f.exposure_inr,
                "flagged_inr_cr": round2(f.exposure_inr / 1e7),
                "severity": f.severity,
                "status": f.status,
            }));
        }
    }

    let level_out: serde_json::Map<String, Value> = by_level
        .into_iter()
        .map(|(k, b)| {
            (
                k,
                json!({
                    "tasks": b.tasks,
                    "done": b.done,
                    "claimed": b.claimed,
                    "open": b.open,
                    "pct": pct_of(b.done, b.tasks),
                    "leads": b.leads,
                    "cleared": b.cleared,
                    "flagged_inr_cr": round2(b.flagged_inr / 1e7),
                }),
            )
        })
        .collect();
    let mech_out: serde_json::Map<String, Value> = by_mech
        .into_iter()
        .map(|(k, b)| {
            (
                k,
                json!({
                    "tasks": b.tasks,
                    "done": b.done,
                    "leads": b.leads,
                    "cleared": b.cleared,
                    "flagged_inr_cr": round2(b.flagged_inr / 1e7),
                }),
            )
        })
        .collect();
    let cat_out: Vec<Value> = by_cat
        .into_iter()
        .map(|(cat, b)| {
            json!({
                "category": cat,
                "tasks": b.tasks,
                "done": b.done,
                "leads": b.leads,
                "cleared": b.cleared,
                "flagged_inr_cr": round2(b.flagged_inr / 1e7),
            })
        })
        .collect();
    let jur_out: Vec<Value> = by_jur
        .into_values()
        .map(|j| {
            json!({
                "jurisdiction": j.jurisdiction,
                "jurisdiction_level": j.level,
                "state_or_ut": j.state_or_ut,
                "tasks": j.tasks,
                "done": j.done,
                "claimed": j.claimed,
                "open": j.open,
                "pct": pct_of(j.done, j.tasks),
                "leads": j.leads,
                "cleared": j.cleared,
                "flagged_inr_cr": round2(j.flagged_inr / 1e7),
            })
        })
        .collect();
    let mut sch_vec: Vec<SchemeAgg> = by_scheme.into_values().collect();
    sch_vec.sort_by(|a, b| {
        b.is_sgb_anchor
            .cmp(&a.is_sgb_anchor)
            .then(b.leads.cmp(&a.leads))
            .then(b.tasks.cmp(&a.tasks))
    });
    let top_schemes: Vec<Value> = sch_vec
        .into_iter()
        .take(25)
        .map(|s| {
            json!({
                "scheme_name": s.scheme_name,
                "scheme_slug": s.scheme_slug,
                "jurisdiction": s.jurisdiction,
                "jurisdiction_level": s.level,
                "state_or_ut": s.state_or_ut,
                "scheme_category": s.category,
                "walkback_mechanism": s.mechanism,
                "retroactive_impact": s.impact,
                "tasks": s.tasks,
                "done": s.done,
                "leads": s.leads,
                "cleared": s.cleared,
                "is_sgb_anchor": s.is_sgb_anchor,
            })
        })
        .collect();

    json!({
        "generated_on": c.generated_on,
        "as_of_date": c.generated_on,
        "total_tasks": c.tasks.len(),
        "unique_schemes_covered": scheme_set.len(),
        "states_and_uts_covered": state_ut_set.len(),
        "sgb_tasks_count": sgb_tasks_count,
        "cleared_control_tasks_embedded": cleared_controls,
        "leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "flagged_total_inr_cr": round2(flagged_inr / 1e7),
        "by_jurisdiction_level": level_out,
        "by_mechanism": mech_out,
        "by_signal": c.by_signal,
        "by_retroactive_impact": by_impact,
        "by_category": cat_out,
        "jurisdictions": jur_out,
        "top_schemes": top_schemes,
        "sgb_anchor_case": sgb_anchor_case,
        "top_leads": top_leads,
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
    })
}

#[derive(Default)]
struct P9Agg {
    tasks: i64,
    done: i64,
    claimed: i64,
    open: i64,
    leads: i64,
    cleared: i64,
    not_flawless: i64,
    flawless: i64,
    cancelled_after: i64,
    postponed: i64,
    rescheduled: i64,
    delayed: i64,
    cancelled_before: i64,
    partial_glitch: i64,
    affected_candidates: i64,
}

impl P9Agg {
    fn record_task(&mut self, status: &str, dtype: &str, candidates: i64) {
        self.tasks += 1;
        match status {
            "completed" => self.done += 1,
            "claimed" => self.claimed += 1,
            _ => self.open += 1,
        }
        self.affected_candidates += candidates.max(0);
        match dtype {
            "flawless_conduct" => self.flawless += 1,
            "cancelled_after_conduct" => {
                self.not_flawless += 1;
                self.cancelled_after += 1;
            }
            "postponed" => {
                self.not_flawless += 1;
                self.postponed += 1;
            }
            "rescheduled" => {
                self.not_flawless += 1;
                self.rescheduled += 1;
            }
            "delayed" => {
                self.not_flawless += 1;
                self.delayed += 1;
            }
            "cancelled_before_conduct" => {
                self.not_flawless += 1;
                self.cancelled_before += 1;
            }
            "partial_reexam_or_glitch" => {
                self.not_flawless += 1;
                self.partial_glitch += 1;
            }
            _ => self.not_flawless += 1,
        }
    }
}

fn build_p9_visual(c: &LoadedVisualCorpus) -> Value {
    let mut exams_set = HashSet::new();
    let mut auth_set = HashSet::new();
    let mut state_set = HashSet::new();
    let mut completed_tasks = 0i64;
    let mut headline = P9Agg::default();
    let mut by_disruption: BTreeMap<String, P9Agg> = BTreeMap::new();
    let mut by_level: BTreeMap<String, P9Agg> = BTreeMap::new();
    let mut by_auth_type: BTreeMap<String, P9Agg> = BTreeMap::new();
    let mut by_exam_cat: BTreeMap<String, P9Agg> = BTreeMap::new();
    let mut by_year: BTreeMap<i64, P9Agg> = BTreeMap::new();
    let mut by_reason: BTreeMap<String, P9Agg> = BTreeMap::new();
    let mut by_jur: BTreeMap<String, (String, Option<String>, P9Agg)> = BTreeMap::new();
    let mut by_auth: BTreeMap<String, (String, String, String, String, P9Agg)> = BTreeMap::new();
    let mut anchor_cases = Vec::new();
    let mut min_date: Option<String> = None;
    let mut max_date: Option<String> = None;

    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "auditing_government_exams");
        let eslug = jopt_str(spec, "exam_slug").unwrap_or_else(|| jstr(spec, "exam_name"));
        if !eslug.is_empty() {
            exams_set.insert(eslug);
        }
        let auth = jopt_str(spec, "authority").unwrap_or_else(|| "Authority".to_string());
        let akey = jopt_str(spec, "authority_key").unwrap_or_else(|| auth.to_ascii_lowercase());
        auth_set.insert(akey.clone());
        let st_ut = jopt_str(spec, "state_or_ut");
        if let Some(ref s) = st_ut {
            state_set.insert(s.clone());
        }
        let jur = jopt_str(spec, "jurisdiction").unwrap_or_else(|| "Union of India".to_string());
        let jlevel = jopt_str(spec, "jurisdiction_level").unwrap_or_else(|| "union".to_string());
        let atype = jopt_str(spec, "authority_type")
            .unwrap_or_else(|| "central_testing_agency".to_string());
        let ecat =
            jopt_str(spec, "exam_category").unwrap_or_else(|| "board_and_other_public".to_string());
        let dtype = jopt_str(spec, "disruption_type").unwrap_or_else(|| "delayed".to_string());
        let rcat = jopt_str(spec, "disruption_reason_category")
            .unwrap_or_else(|| "administrative_or_logistical".to_string());
        let eyear = jopt_i64(spec, "exam_year").unwrap_or(2024);
        let cand = jopt_i64(spec, "affected_candidates_count").unwrap_or(0);
        if t.status == "completed" {
            completed_tasks += 1;
        }
        for d in [
            jopt_str(spec, "scheduled_date"),
            jopt_str(spec, "actual_or_event_date"),
        ]
        .into_iter()
        .flatten()
        {
            if min_date.as_ref().is_none_or(|m| d < *m) {
                min_date = Some(d.clone());
            }
            if max_date.as_ref().is_none_or(|m| d > *m) {
                max_date = Some(d);
            }
        }

        headline.record_task(&t.status, &dtype, cand);
        by_disruption
            .entry(dtype.clone())
            .or_default()
            .record_task(&t.status, &dtype, cand);
        by_level
            .entry(jlevel.clone())
            .or_default()
            .record_task(&t.status, &dtype, cand);
        by_auth_type
            .entry(atype.clone())
            .or_default()
            .record_task(&t.status, &dtype, cand);
        by_exam_cat
            .entry(ecat.clone())
            .or_default()
            .record_task(&t.status, &dtype, cand);
        by_year
            .entry(eyear)
            .or_default()
            .record_task(&t.status, &dtype, cand);
        by_reason
            .entry(rcat.clone())
            .or_default()
            .record_task(&t.status, &dtype, cand);
        by_jur
            .entry(jur.clone())
            .or_insert_with(|| (jlevel.clone(), st_ut.clone(), P9Agg::default()))
            .2
            .record_task(&t.status, &dtype, cand);
        by_auth
            .entry(akey.clone())
            .or_insert_with(|| {
                (
                    auth.clone(),
                    atype.clone(),
                    jur.clone(),
                    jlevel.clone(),
                    P9Agg::default(),
                )
            })
            .4
            .record_task(&t.status, &dtype, cand);

        if jbool(spec, "is_anchor_case") && anchor_cases.len() < 12 {
            let f_opt = c
                .by_task_id
                .get(&t.id)
                .and_then(|&idx| c.active_findings.get(idx));
            anchor_cases.push(json!({
                "task_id": t.id,
                "case_key": jstr(spec, "case_key"),
                "finding_id": f_opt.map(|f| f.id.as_str()),
                "exam_name": jstr(spec, "exam_name"),
                "exam_slug": jopt_str(spec, "exam_slug"),
                "cycle_or_stage": jopt_str(spec, "cycle_or_stage"),
                "exam_year": eyear,
                "jurisdiction": jur,
                "jurisdiction_level": jlevel,
                "state_or_ut": st_ut,
                "authority": auth,
                "authority_key": akey,
                "authority_type": atype,
                "exam_category": ecat,
                "scheduled_date": jopt_str(spec, "scheduled_date"),
                "actual_or_event_date": jopt_str(spec, "actual_or_event_date"),
                "delay_days": jopt_i64(spec, "delay_days"),
                "disruption_type": dtype,
                "disruption_reason_category": rcat,
                "students_took_exam_before_cancellation": jbool(spec, "students_took_exam_before_cancellation"),
                "schedule_summary": jstr(spec, "schedule_summary"),
                "schedule_document_ref": jopt_str(spec, "schedule_document_ref"),
                "outcome_summary": jstr(spec, "outcome_summary"),
                "outcome_document_ref": jopt_str(spec, "outcome_document_ref"),
                "affected_candidates_count": jopt_i64(spec, "affected_candidates_count"),
                "affected_candidates_basis": jopt_str(spec, "affected_candidates_basis"),
                "statutory_anchor": jopt_str(spec, "statutory_anchor"),
                "source_url": jopt_str(&t.payload, "retrieval_url"),
                "secondary_url": jopt_str(&t.payload, "secondary_url"),
                "severity": f_opt.map(|f| f.severity.as_str()),
            }));
        }
    }

    let mut leads = Vec::new();
    for f in &c.active_findings {
        let dtype = jstr(&f.metrics, "disruption_type");
        let jlevel = jstr(&f.metrics, "jurisdiction_level");
        let atype = jstr(&f.metrics, "authority_type");
        let ecat = jstr(&f.metrics, "exam_category");
        let rcat = jstr(&f.metrics, "disruption_reason_category");
        let eyear = jopt_i64(&f.metrics, "exam_year").unwrap_or(2024);
        let jur = jopt_str(&f.metrics, "jurisdiction").unwrap_or_else(|| f.jurisdiction.clone());
        let akey = jstr(&f.metrics, "authority_key");
        if let Some(a) = by_disruption.get_mut(&dtype) {
            a.leads += 1;
        }
        if let Some(a) = by_level.get_mut(&jlevel) {
            a.leads += 1;
        }
        if let Some(a) = by_auth_type.get_mut(&atype) {
            a.leads += 1;
        }
        if let Some(a) = by_exam_cat.get_mut(&ecat) {
            a.leads += 1;
        }
        if let Some(a) = by_year.get_mut(&eyear) {
            a.leads += 1;
        }
        if let Some(a) = by_reason.get_mut(&rcat) {
            a.leads += 1;
        }
        if let Some(j) = by_jur.get_mut(&jur) {
            j.2.leads += 1;
        }
        if let Some(a) = by_auth.get_mut(&akey) {
            a.4.leads += 1;
        }

        if leads.len() < 50 {
            leads.push(json!({
                "finding_id": f.id,
                "task_id": f.task_id,
                "case_key": jstr(&f.metrics, "case_key"),
                "title": f.title,
                "exam_name": jstr(&f.metrics, "exam_name"),
                "exam_slug": jopt_str(&f.metrics, "exam_slug"),
                "cycle_or_stage": jopt_str(&f.metrics, "cycle_or_stage"),
                "exam_year": eyear,
                "jurisdiction": jur,
                "jurisdiction_level": jlevel,
                "state_or_ut": jopt_str(&f.metrics, "state_or_ut"),
                "authority": jopt_str(&f.metrics, "authority").unwrap_or_else(|| f.entity_name.clone()),
                "authority_key": akey,
                "authority_type": atype,
                "exam_category": ecat,
                "scheduled_date": jopt_str(&f.metrics, "scheduled_date"),
                "actual_or_event_date": jopt_str(&f.metrics, "actual_or_event_date"),
                "delay_days": jopt_i64(&f.metrics, "delay_days"),
                "disruption_type": dtype,
                "disruption_reason_category": rcat,
                "signal_category": jstr(&f.metrics, "signal_category"),
                "rule_triggered": f.rule_triggered,
                "students_took_exam_before_cancellation": jbool(&f.metrics, "students_took_exam_before_cancellation"),
                "schedule_summary": jopt_str(&f.metrics, "schedule_summary"),
                "schedule_document_ref": jopt_str(&f.metrics, "schedule_document_ref"),
                "outcome_summary": jopt_str(&f.metrics, "outcome_summary"),
                "outcome_document_ref": jopt_str(&f.metrics, "outcome_document_ref"),
                "affected_candidates_count": jopt_i64(&f.metrics, "affected_candidates_count"),
                "affected_candidates_basis": jopt_str(&f.metrics, "affected_candidates_basis"),
                "statutory_anchor": jopt_str(&f.metrics, "statutory_anchor"),
                "is_anchor_case": jbool(&f.metrics, "is_anchor_case"),
                "severity": f.severity,
                "status": f.status,
            }));
        }
    }

    let years_nums: Vec<i64> = by_year.keys().copied().collect();
    let audit_window = json!({
        "start_date": min_date.unwrap_or_default(),
        "end_date": max_date.unwrap_or_default(),
        "years": years_nums,
        "label": "Audit Window",
    });
    let headline_counts = json!({
        "total_audited": headline.tasks,
        "not_flawless_count": headline.not_flawless,
        "flawless_count": headline.flawless,
        "not_flawless_rate_pct": pct_of(headline.not_flawless, headline.tasks),
        "flawless_rate_pct": pct_of(headline.flawless, headline.tasks),
        "cancelled_after_conduct": headline.cancelled_after,
        "postponed": headline.postponed,
        "rescheduled": headline.rescheduled,
        "delayed": headline.delayed,
        "cancelled_before_conduct": headline.cancelled_before,
        "partial_reexam_or_glitch": headline.partial_glitch,
        "documented_affected_candidates_total": headline.affected_candidates,
    });
    let disruption_out: serde_json::Map<String, Value> = by_disruption
        .into_iter()
        .map(|(k, b)| {
            (
                k.clone(),
                json!({
                    "disruption_type": k,
                    "tasks": b.tasks,
                    "done": b.done,
                    "leads": b.leads,
                    "cleared": b.cleared,
                    "pct": pct_of(b.tasks, headline.tasks),
                    "documented_affected_candidates": b.affected_candidates,
                }),
            )
        })
        .collect();
    let level_out: serde_json::Map<String, Value> = by_level
        .into_iter()
        .map(|(k, b)| {
            (
                k,
                json!({
                    "tasks": b.tasks,
                    "done": b.done,
                    "claimed": b.claimed,
                    "open": b.open,
                    "pct": pct_of(b.done, b.tasks),
                    "leads": b.leads,
                    "cleared": b.cleared,
                    "not_flawless": b.not_flawless,
                    "flawless": b.flawless,
                    "cancelled_after_conduct": b.cancelled_after,
                }),
            )
        })
        .collect();
    let auth_types_out: Vec<Value> = by_auth_type
        .into_iter()
        .map(|(k, b)| {
            json!({
                "authority_type": k,
                "tasks": b.tasks,
                "done": b.done,
                "leads": b.leads,
                "not_flawless": b.not_flawless,
                "flawless": b.flawless,
                "cancelled_after_conduct": b.cancelled_after,
            })
        })
        .collect();
    let exam_cats_out: Vec<Value> = by_exam_cat
        .into_iter()
        .map(|(k, b)| {
            json!({
                "exam_category": k,
                "tasks": b.tasks,
                "done": b.done,
                "leads": b.leads,
                "not_flawless": b.not_flawless,
                "flawless": b.flawless,
                "cancelled_after_conduct": b.cancelled_after,
            })
        })
        .collect();
    let years_out: Vec<Value> = by_year
        .into_iter()
        .map(|(yr, b)| {
            json!({
                "year": yr,
                "tasks": b.tasks,
                "done": b.done,
                "leads": b.leads,
                "not_flawless": b.not_flawless,
                "flawless": b.flawless,
                "cancelled_after_conduct": b.cancelled_after,
                "postponed": b.postponed,
                "rescheduled": b.rescheduled,
                "delayed": b.delayed,
                "cancelled_before_conduct": b.cancelled_before,
                "partial_reexam_or_glitch": b.partial_glitch,
            })
        })
        .collect();
    let reasons_out: Vec<Value> = by_reason
        .into_iter()
        .map(|(k, b)| json!({ "reason_category": k, "tasks": b.tasks, "leads": b.leads }))
        .collect();
    let jurisdictions_out: Vec<Value> = by_jur
        .into_iter()
        .map(|(jur, (level, st, b))| {
            json!({
                "jurisdiction": jur,
                "jurisdiction_level": level,
                "state_or_ut": st,
                "tasks": b.tasks,
                "done": b.done,
                "leads": b.leads,
                "cleared": b.cleared,
                "not_flawless": b.not_flawless,
                "flawless": b.flawless,
                "cancelled_after_conduct": b.cancelled_after,
                "postponed": b.postponed,
                "rescheduled": b.rescheduled,
                "delayed": b.delayed,
                "cancelled_before_conduct": b.cancelled_before,
                "partial_reexam_or_glitch": b.partial_glitch,
                "not_flawless_rate_pct": pct_of(b.not_flawless, b.tasks),
                "documented_affected_candidates": b.affected_candidates,
            })
        })
        .collect();
    let mut auth_vec: Vec<_> = by_auth.into_iter().collect();
    auth_vec.sort_by(|a, b| {
        b.1 .4
            .leads
            .cmp(&a.1 .4.leads)
            .then(b.1 .4.tasks.cmp(&a.1 .4.tasks))
    });
    let top_authorities: Vec<Value> = auth_vec
        .into_iter()
        .take(25)
        .map(|(akey, (auth, atype, jur, level, b))| {
            json!({
                "authority": auth,
                "authority_key": akey,
                "authority_type": atype,
                "jurisdiction": jur,
                "jurisdiction_level": level,
                "tasks": b.tasks,
                "done": b.done,
                "leads": b.leads,
                "not_flawless": b.not_flawless,
                "flawless": b.flawless,
                "cancelled_after_conduct": b.cancelled_after,
                "postponed": b.postponed,
                "rescheduled": b.rescheduled,
                "delayed": b.delayed,
                "cancelled_before_conduct": b.cancelled_before,
                "partial_reexam_or_glitch": b.partial_glitch,
                "not_flawless_rate_pct": pct_of(b.not_flawless, b.tasks),
                "documented_affected_candidates": b.affected_candidates,
            })
        })
        .collect();

    json!({
        "generated_on": c.generated_on,
        "as_of_date": c.generated_on,
        "audit_window": audit_window,
        "total_tasks": c.tasks.len(),
        "completed_tasks": completed_tasks,
        "published_leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "unevaluable_tasks": 0,
        "unique_exams_covered": exams_set.len(),
        "unique_authorities_covered": auth_set.len(),
        "states_and_uts_covered": state_set.len(),
        "leads_source": "live",
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
        "headline_counts": headline_counts,
        "by_disruption_type": disruption_out,
        "by_jurisdiction_level": level_out,
        "by_authority_type": auth_types_out,
        "by_exam_category": exam_cats_out,
        "by_year": years_out,
        "by_reason_category": reasons_out,
        "jurisdictions": jurisdictions_out,
        "top_authorities": top_authorities,
        "anchor_cases": anchor_cases,
        "leads": leads,
    })
}

fn build_p10_visual(c: &LoadedVisualCorpus) -> Value {
    #[derive(Default)]
    struct Agg {
        tasks: i64,
        done: i64,
        claimed: i64,
        open: i64,
        leads: i64,
        cleared: i64,
        full_4: i64,
        overrun_days: i64,
        comp_inr: f64,
    }

    let mut docs_set = HashSet::new();
    let mut state_set = HashSet::new();
    let mut court_set = HashSet::new();
    let mut prison_set = HashSet::new();
    let mut full_4_tasks = 0i64;
    let mut contempt_tasks = 0i64;
    let mut verified_release_tasks = 0i64;
    let mut cleared_controls = 0i64;
    let mut overrun_days_samples: Vec<i64> = Vec::new();
    let mut total_overrun_days = 0i64;
    let mut max_overrun_days: Option<i64> = None;
    let mut total_comp_inr = 0.0f64;

    let mut by_portal: BTreeMap<String, Agg> = BTreeMap::new();
    let mut by_year: BTreeMap<String, Agg> = BTreeMap::new();
    let mut by_tier: BTreeMap<String, Agg> = BTreeMap::new();
    let mut by_mech: BTreeMap<String, Agg> = BTreeMap::new();
    let mut by_chain: BTreeMap<String, i64> = BTreeMap::new();
    let mut by_state: BTreeMap<String, (Option<String>, Option<String>, Agg)> = BTreeMap::new();
    let mut by_court: BTreeMap<String, (String, Option<String>, Agg)> = BTreeMap::new();
    let mut by_prison: BTreeMap<String, (Option<String>, Agg)> = BTreeMap::new();
    let mut anchor_case: Option<Value> = None;
    let mut min_yr: Option<i64> = None;
    let mut max_yr: Option<i64> = None;

    for t in &c.tasks {
        let spec = extract_task_ctx(&t.payload, "innocent_but_locked_up");
        let pcat = jopt_str(spec, "portal_category").unwrap_or_else(|| "court_portal".to_string());
        let ctier = jopt_str(spec, "court_tier").unwrap_or_else(|| "high_court".to_string());
        let state_ut = jopt_str(spec, "state_ut");
        let jur = jopt_str(spec, "jurisdiction").unwrap_or_else(|| "Union of India".to_string());
        let skey = state_ut.clone().unwrap_or_else(|| jur.clone());
        if let Some(ref st) = state_ut {
            state_set.insert(st.clone());
        }
        let doc_ref = jstr(spec, "document_ref");
        if !doc_ref.is_empty() {
            docs_set.insert(doc_ref.clone());
        }
        let court = jopt_str(spec, "acquittal_court").or_else(|| jopt_str(spec, "contempt_court"));
        if let Some(ref ct) = court {
            court_set.insert(ct.clone());
        }
        let prison = jopt_str(spec, "prison_name");
        if let Some(ref pr) = prison {
            prison_set.insert(pr.clone());
        }
        let yr_num = jopt_i64(spec, "year");
        if let Some(y) = yr_num {
            min_yr = Some(min_yr.map_or(y, |m| m.min(y)));
            max_yr = Some(max_yr.map_or(y, |m| m.max(y)));
        }
        let yr_str = yr_num
            .map(|y| y.to_string())
            .unwrap_or_else(|| t.fiscal_year.clone());
        let mech = jopt_str(spec, "overrun_mechanism")
            .unwrap_or_else(|| "post_acquittal_contempt_overrun".to_string());
        if mech == "timely_release_or_compliant" {
            cleared_controls += 1;
        }
        let s1 = jbool(spec, "stage_1_acquittal_verified");
        let s2 = jbool(spec, "stage_2_continued_detention_verified");
        let s3 = jbool(spec, "stage_3_contempt_verified");
        let s4 = jbool(spec, "stage_4_release_verified") || jbool(spec, "release_verified");
        let is_full4 = s1 && s2 && s3 && s4;
        if is_full4 {
            full_4_tasks += 1;
        }
        if s3 {
            contempt_tasks += 1;
        }
        if s4 {
            verified_release_tasks += 1;
        }
        let odays = jopt_i64(spec, "overrun_days").unwrap_or(0).max(0);
        if odays > 0 {
            overrun_days_samples.push(odays);
            total_overrun_days += odays;
            max_overrun_days = Some(max_overrun_days.map_or(odays, |m| m.max(odays)));
        }
        let comp = jopt_f64(spec, "compensation_inr").unwrap_or(0.0).max(0.0);
        total_comp_inr += comp;

        let is_done = t.status == "completed";
        let is_claimed = t.status == "claimed";
        let bump = |a: &mut Agg| {
            a.tasks += 1;
            if is_done {
                a.done += 1;
            } else if is_claimed {
                a.claimed += 1;
            } else {
                a.open += 1;
            }
            if is_full4 {
                a.full_4 += 1;
            }
            a.overrun_days += odays;
            a.comp_inr += comp;
        };
        bump(by_portal.entry(pcat.clone()).or_default());
        if !yr_str.is_empty() {
            bump(by_year.entry(yr_str.clone()).or_default());
        }
        bump(by_tier.entry(ctier.clone()).or_default());
        bump(by_mech.entry(mech.clone()).or_default());
        bump(
            &mut by_state
                .entry(skey)
                .or_insert_with(|| (state_ut.clone(), Some(jur.clone()), Agg::default()))
                .2,
        );
        if let Some(ref ct) = court {
            bump(
                &mut by_court
                    .entry(ct.clone())
                    .or_insert_with(|| (ctier.clone(), state_ut.clone(), Agg::default()))
                    .2,
            );
        }
        if let Some(ref pr) = prison {
            bump(
                &mut by_prison
                    .entry(pr.clone())
                    .or_insert_with(|| (state_ut.clone(), Agg::default()))
                    .1,
            );
        }

        if anchor_case.is_none() && jbool(spec, "is_anchor_case") {
            let f_opt = c
                .by_task_id
                .get(&t.id)
                .and_then(|&idx| c.active_findings.get(idx));
            anchor_case = Some(json!({
                "task_id": t.id,
                "finding_id": f_opt.map(|f| f.id.as_str()),
                "case_title": jstr(spec, "case_title"),
                "portal_category": pcat,
                "court_tier": ctier,
                "state_ut": state_ut,
                "jurisdiction": jur,
                "year": yr_num,
                "document_ref": doc_ref,
                "overrun_mechanism": mech,
                "stages_verified_count": f_opt.and_then(|f| jopt_i64(&f.metrics, "stages_verified_count")),
                "chain_status": f_opt.and_then(|f| jopt_str(&f.metrics, "chain_status")),
                "acquittal_order_date": jopt_str(spec, "acquittal_order_date"),
                "acquittal_court": jopt_str(spec, "acquittal_court"),
                "acquittal_case_number": jopt_str(spec, "acquittal_case_number"),
                "acquittal_order_type": jopt_str(spec, "acquittal_order_type"),
                "acquittal_quote": jopt_str(spec, "acquittal_quote"),
                "prison_name": jopt_str(spec, "prison_name"),
                "custody_authority": jopt_str(spec, "custody_authority"),
                "non_release_reason": jopt_str(spec, "non_release_reason"),
                "overrun_days": jopt_i64(spec, "overrun_days"),
                "overrun_window": jopt_str(spec, "overrun_window"),
                "contempt_case_number": jopt_str(spec, "contempt_case_number"),
                "contempt_court": jopt_str(spec, "contempt_court"),
                "contempt_filing_date": jopt_str(spec, "contempt_filing_date"),
                "contempt_order_date": jopt_str(spec, "contempt_order_date"),
                "contempt_quote": jopt_str(spec, "contempt_quote"),
                "release_date": jopt_str(spec, "release_date"),
                "release_verified": s4,
                "compensation_inr": jopt_f64(spec, "compensation_inr"),
                "judicial_direction_summary": jopt_str(spec, "judicial_direction_summary"),
                "source_url": jopt_str(&t.payload, "retrieval_url"),
                "secondary_url": jopt_str(&t.payload, "secondary_url"),
            }));
        }
    }

    let mut top_leads = Vec::new();
    for f in &c.active_findings {
        let pcat = jstr(&f.metrics, "portal_category");
        let yr_str = f
            .metrics
            .get("year")
            .and_then(|v| v.as_i64().map(|n| n.to_string()))
            .unwrap_or_else(|| f.fiscal_year.clone());
        let ctier = jstr(&f.metrics, "court_tier");
        let mech = jstr(&f.metrics, "overrun_mechanism");
        let cstat = jstr(&f.metrics, "chain_status");
        if !cstat.is_empty() {
            *by_chain.entry(cstat.clone()).or_insert(0) += 1;
        }
        if let Some(a) = by_portal.get_mut(&pcat) {
            a.leads += 1;
        }
        if let Some(a) = by_year.get_mut(&yr_str) {
            a.leads += 1;
        }
        if let Some(a) = by_tier.get_mut(&ctier) {
            a.leads += 1;
        }
        if let Some(a) = by_mech.get_mut(&mech) {
            a.leads += 1;
        }
        let st = jopt_str(&f.metrics, "state_ut");
        let skey = st.clone().unwrap_or_else(|| f.jurisdiction.clone());
        if let Some(entry) = by_state.get_mut(&skey) {
            entry.2.leads += 1;
        }
        if let Some(ct) = jopt_str(&f.metrics, "acquittal_court")
            .or_else(|| jopt_str(&f.metrics, "contempt_court"))
        {
            if let Some(entry) = by_court.get_mut(&ct) {
                entry.2.leads += 1;
            }
        }
        if let Some(pr) = jopt_str(&f.metrics, "prison_name") {
            if let Some(entry) = by_prison.get_mut(&pr) {
                entry.1.leads += 1;
            }
        }

        if jbool(&f.metrics, "is_anchor_case") {
            anchor_case = Some(json!({
                "task_id": f.task_id,
                "finding_id": f.id,
                "case_title": jopt_str(&f.metrics, "case_title").unwrap_or_else(|| f.title.clone()),
                "portal_category": pcat,
                "court_tier": ctier,
                "state_ut": st,
                "jurisdiction": f.jurisdiction,
                "year": f.metrics.get("year").cloned().unwrap_or(Value::Null),
                "document_ref": jopt_str(&f.metrics, "document_ref"),
                "overrun_mechanism": mech,
                "stages_verified_count": jopt_i64(&f.metrics, "stages_verified_count"),
                "chain_status": cstat,
                "acquittal_order_date": jopt_str(&f.metrics, "acquittal_order_date"),
                "acquittal_court": jopt_str(&f.metrics, "acquittal_court"),
                "acquittal_case_number": jopt_str(&f.metrics, "acquittal_case_number"),
                "acquittal_order_type": jopt_str(&f.metrics, "acquittal_order_type"),
                "acquittal_quote": jopt_str(&f.metrics, "acquittal_quote"),
                "prison_name": jopt_str(&f.metrics, "prison_name"),
                "custody_authority": jopt_str(&f.metrics, "custody_authority"),
                "non_release_reason": jopt_str(&f.metrics, "non_release_reason"),
                "overrun_days": jopt_i64(&f.metrics, "overrun_days"),
                "overrun_window": jopt_str(&f.metrics, "overrun_window"),
                "contempt_case_number": jopt_str(&f.metrics, "contempt_case_number"),
                "contempt_court": jopt_str(&f.metrics, "contempt_court"),
                "contempt_filing_date": jopt_str(&f.metrics, "contempt_filing_date"),
                "contempt_order_date": jopt_str(&f.metrics, "contempt_order_date"),
                "contempt_quote": jopt_str(&f.metrics, "contempt_quote"),
                "release_date": jopt_str(&f.metrics, "release_date"),
                "release_verified": jbool(&f.metrics, "release_verified"),
                "compensation_inr": jopt_f64(&f.metrics, "compensation_inr"),
                "judicial_direction_summary": jopt_str(&f.metrics, "judicial_direction_summary"),
            }));
        }

        if top_leads.len() < 25 {
            top_leads.push(json!({
                "finding_id": f.id,
                "title": f.title,
                "case_key": jopt_str(&f.metrics, "case_key"),
                "case_title": jopt_str(&f.metrics, "case_title").unwrap_or_else(|| f.title.clone()),
                "entity_name": f.entity_name,
                "portal_category": pcat,
                "court_tier": ctier,
                "state_ut": st,
                "jurisdiction": f.jurisdiction,
                "year": f.metrics.get("year").cloned().unwrap_or(Value::Null),
                "document_ref": jopt_str(&f.metrics, "document_ref"),
                "overrun_mechanism": mech,
                "signal_category": jstr(&f.metrics, "signal_category"),
                "stages_verified_count": jopt_i64(&f.metrics, "stages_verified_count"),
                "chain_status": cstat,
                "acquittal_order_date": jopt_str(&f.metrics, "acquittal_order_date"),
                "acquittal_court": jopt_str(&f.metrics, "acquittal_court"),
                "acquittal_case_number": jopt_str(&f.metrics, "acquittal_case_number"),
                "acquittal_quote": jopt_str(&f.metrics, "acquittal_quote"),
                "prison_name": jopt_str(&f.metrics, "prison_name"),
                "overrun_days": jopt_i64(&f.metrics, "overrun_days"),
                "overrun_window": jopt_str(&f.metrics, "overrun_window"),
                "contempt_court": jopt_str(&f.metrics, "contempt_court"),
                "release_date": jopt_str(&f.metrics, "release_date"),
                "release_verified": jbool(&f.metrics, "release_verified"),
                "compensation_inr": jopt_f64(&f.metrics, "compensation_inr"),
                "is_anchor_case": jbool(&f.metrics, "is_anchor_case"),
                "severity": f.severity,
                "status": f.status,
            }));
        }
    }

    overrun_days_samples.sort_unstable();
    let median_overrun_days = if overrun_days_samples.is_empty() {
        None
    } else {
        Some(overrun_days_samples[overrun_days_samples.len() / 2])
    };
    let year_range = match (min_yr, max_yr) {
        (Some(a), Some(b)) => json!([a, b]),
        _ => json!([]),
    };
    let portal_out: Vec<Value> = by_portal
        .into_iter()
        .map(|(k, a)| {
            json!({
                "portal_category": k,
                "tasks": a.tasks,
                "done": a.done,
                "claimed": a.claimed,
                "open": a.open,
                "pct": pct_of(a.done, a.tasks),
                "leads": a.leads,
                "cleared": a.cleared,
            })
        })
        .collect();
    let years_out: Vec<Value> = by_year
        .into_iter()
        .map(|(yr, a)| {
            json!({
                "year": yr.parse::<i64>().map(Value::from).unwrap_or(Value::String(yr)),
                "tasks": a.tasks,
                "done": a.done,
                "claimed": a.claimed,
                "open": a.open,
                "pct": pct_of(a.done, a.tasks),
                "leads": a.leads,
                "cleared": a.cleared,
                "full_4_stage": a.full_4,
                "overrun_days": a.overrun_days,
            })
        })
        .collect();
    let tier_out: serde_json::Map<String, Value> = by_tier
        .into_iter()
        .map(|(k, a)| {
            (
                k,
                json!({ "tasks": a.tasks, "done": a.done, "leads": a.leads, "cleared": a.cleared }),
            )
        })
        .collect();
    let mech_out: serde_json::Map<String, Value> = by_mech
        .into_iter()
        .map(|(k, a)| {
            (
                k,
                json!({ "tasks": a.tasks, "leads": a.leads, "done": a.done, "cleared": a.cleared }),
            )
        })
        .collect();
    let states_out: Vec<Value> = by_state
        .into_values()
        .map(|(st, jur, a)| {
            json!({
                "state_ut": st,
                "jurisdiction": jur,
                "tasks": a.tasks,
                "done": a.done,
                "leads": a.leads,
                "cleared": a.cleared,
                "full_4_stage": a.full_4,
                "total_overrun_days": a.overrun_days,
                "compensation_inr": a.comp_inr,
            })
        })
        .collect();
    let mut court_vec: Vec<_> = by_court.into_iter().collect();
    court_vec.sort_by(|a, b| {
        b.1 .2
            .leads
            .cmp(&a.1 .2.leads)
            .then(b.1 .2.tasks.cmp(&a.1 .2.tasks))
    });
    let top_courts: Vec<Value> = court_vec
        .into_iter()
        .take(25)
        .map(|(name, (tier, st, a))| {
            json!({
                "court_name": name,
                "court_tier": tier,
                "state_ut": st,
                "tasks": a.tasks,
                "leads": a.leads,
                "full_4_stage": a.full_4,
            })
        })
        .collect();
    let mut prison_vec: Vec<_> = by_prison.into_iter().collect();
    prison_vec.sort_by(|a, b| {
        b.1 .1
            .leads
            .cmp(&a.1 .1.leads)
            .then(b.1 .1.tasks.cmp(&a.1 .1.tasks))
    });
    let top_prisons: Vec<Value> = prison_vec
        .into_iter()
        .take(25)
        .map(|(name, (st, a))| {
            json!({
                "prison_name": name,
                "state_ut": st,
                "tasks": a.tasks,
                "leads": a.leads,
                "total_overrun_days": a.overrun_days,
            })
        })
        .collect();

    json!({
        "generated_on": c.generated_on,
        "as_of_date": c.generated_on,
        "year_range": year_range,
        "total_tasks": c.tasks.len(),
        "unique_documents_covered": docs_set.len(),
        "states_and_uts_covered": state_set.len(),
        "courts_covered": court_set.len(),
        "prisons_named": prison_set.len(),
        "full_4_stage_tasks": full_4_tasks,
        "contempt_tasks": contempt_tasks,
        "verified_release_tasks": verified_release_tasks,
        "cleared_control_tasks_embedded": cleared_controls,
        "total_overrun_days_documented": total_overrun_days,
        "median_overrun_days": median_overrun_days,
        "max_overrun_days": max_overrun_days,
        "total_compensation_ordered_inr": round2(total_comp_inr),
        "leads": c.active_findings.len(),
        "verified": c.verified,
        "peer_review": c.peer_review,
        "cleared_tasks": c.cleared_tasks,
        "flagged_compensation_inr_cr": round2(total_comp_inr / 1e7),
        "by_portal_category": portal_out,
        "by_year": years_out,
        "by_court_tier": tier_out,
        "by_mechanism": mech_out,
        "by_signal": c.by_signal,
        "by_chain_status": by_chain,
        "states": states_out,
        "top_courts": top_courts,
        "top_prisons": top_prisons,
        "anchor_case": anchor_case,
        "top_leads": top_leads,
        "documents_url": c.documents_url,
        "coverage_url": c.coverage_url,
    })
}
