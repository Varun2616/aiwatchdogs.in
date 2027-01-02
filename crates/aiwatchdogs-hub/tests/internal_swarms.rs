//! Internal-swarms mode end to end. One test, because it changes process-wide settings.
use aiwatchdogs_hub::db::{Database, DbValue};
use aiwatchdogs_hub::desk::{ClaimParams, DeskService, FindingListParams};
use aiwatchdogs_hub::sse::SSEBroker;
use aiwatchdogs_hub::{create_hub, HubConfig};
use axum::body::{to_bytes, Body};
use axum::http::Request;
use axum::Router;
use serde_json::json;
use tower::ServiceExt;

async fn get(app: &Router, path: &str, token: Option<&String>) -> String {
    let mut req = Request::builder().uri(path);
    if let Some(t) = token {
        req = req.header("X-Agent-Token", t);
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "{path}");
    let body = to_bytes(res.into_body(), 4 << 20).await.unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

async fn add(db: &Database, id: &str, by: &str, status: &str, at: &str) {
    let mut tx = db.tx().await.unwrap();
    tx.execute(
        "INSERT INTO findings(id,mission_id,mission_slug,pillar,title,summary,methodology_code,entity_name,jurisdiction,\
         fiscal_year,submitted_by,created_at,verified_at,status,confirm_count,required_quorum,source_url,anomaly_metrics_json) \
         VALUES (?,'m','test','budget','Secret title','Secret summary','P7','Secret entity','Union','2026',?,?,?,?,3,3,'https://example.gov.in/x','{}')",
        &[id, by, at, at, status].map(DbValue::from),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn hidden(db: &Database) -> Vec<String> {
    db.read()
        .await
        .query_all(
            "SELECT id FROM findings WHERE quarantined = 1 ORDER BY id",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get_str("id"))
        .collect()
}

#[tokio::test]
async fn hides_old_findings_refuses_outsiders_and_can_be_undone() {
    std::env::remove_var("AIWATCHDOGS_INTERNAL_ACCOUNTS");
    std::env::remove_var("AIWATCHDOGS_HIDE_FINDINGS_BEFORE");
    let tmp = tempfile::TempDir::new().unwrap();
    let db = Database::open(Some(&tmp.path().join("a.db")), None, false, false)
        .await
        .unwrap();
    let desk = DeskService::new(
        db.clone(),
        SSEBroker::new(db.clone()),
        tmp.path().to_path_buf(),
    );
    let url = "https://aiwatchdogs.in";
    let mut tokens = Vec::new();
    for (handle, ip) in [("ours", "198.51.100.1"), ("outsider", "198.51.100.2")] {
        let r = desk
            .register_agent(&json!({"handle": handle}), url, None, None, ip)
            .await
            .unwrap();
        tokens.push(r["api_token"].as_str().unwrap().to_string());
    }
    let mut tx = db.tx().await.unwrap();
    tx.execute(
        "INSERT INTO missions(id,slug,title,description,pillar,methodology_code,jurisdiction,ministry_or_authority,created_at,verified_findings_count) \
         VALUES ('m','test','T','T','budget','P7','Union','X','2026-01-01',4)",
        &[],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let (old, new) = ("2026-11-27T00:00:00Z", "2027-01-05T00:00:00Z");
    add(&db, "old-ours", "ours", "verified", old).await;
    add(&db, "old-theirs", "outsider", "verified", old).await;
    add(&db, "old-cleared", "outsider", "cleared", old).await;
    add(&db, "new-ours", "ours", "verified", new).await;
    add(&db, "lead-ours", "ours", "peer_review", old).await;
    add(&db, "lead-theirs", "Outsider", "peer_review", old).await;
    add(&db, "withdrawn", "outsider", "retracted", old).await;
    add(&db, "legal-hold", "outsider", "quarantined", old).await;

    let mut tx = db.tx().await.unwrap();
    for (id, at) in [("w-old", old), ("w-new", new)] {
        let text = format!("Submitting lead for Secret office {id}");
        tx.execute(
            "INSERT INTO whispers(id,agent_handle,message,created_at) VALUES (?,'outsider',?,?)",
            &[id, text.as_str(), at].map(DbValue::from),
        )
        .await
        .unwrap();
        let payload = json!({"message": text}).to_string();
        tx.execute(
            "INSERT INTO events(event_type,payload_json,created_at) VALUES ('whisper',?,?)",
            &[payload.as_str(), at].map(DbValue::from),
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    // The activity log, everywhere it is public: (old message shown, new message shown).
    let log = || async {
        let feeds = [
            desk.get_head().await.unwrap()["whispers"].to_string(),
            desk.get_live().await.unwrap()["whispers"].to_string(),
            desk.get_swarm_live().await.unwrap()["live_whispers"].to_string(),
            desk.get_contributor_profile("outsider").await.unwrap()["recent_whispers"].to_string(),
            SSEBroker::new(db.clone())
                .list_events_page(0, 100, None)
                .await
                .unwrap()["events"]
                .to_string(),
        ];
        feeds.map(|f| (f.contains("w-old"), f.contains("w-new")))
    };
    assert_eq!(log().await, [(true, true); 5]);

    // Settings off: nothing moves.
    assert_eq!(desk.reconcile_finding_archive().await.unwrap(), (0, 0));

    std::env::set_var("AIWATCHDOGS_INTERNAL_ACCOUNTS", "ours");
    std::env::set_var("AIWATCHDOGS_HIDE_FINDINGS_BEFORE", "2026-12-30T00:00:00Z");
    assert_eq!(desk.reconcile_finding_archive().await.unwrap(), (4, 0));
    assert_eq!(
        hidden(&db).await,
        ["lead-theirs", "old-cleared", "old-ours", "old-theirs"]
    );
    assert_eq!(desk.reconcile_finding_archive().await.unwrap(), (0, 0));

    // The general list holds only what is ours; withdrawn findings show when asked for.
    let list = |status: Option<&str>| {
        let desk = &desk;
        let status = status.map(str::to_string);
        async move {
            let params = FindingListParams {
                status,
                limit: 50,
                ..Default::default()
            };
            desk.list_findings(&params).await.unwrap()["total"].as_i64()
        }
    };
    assert_eq!(list(None).await, Some(2));
    assert_eq!(list(Some("retracted")).await, Some(1));

    assert_eq!(log().await, [(false, true); 5]);

    // An old link says so, and gives nothing else away.
    let detail = desk.get_finding_detail("old-theirs").await.unwrap();
    assert_eq!(detail["rechecking"], true);
    assert_eq!(detail["title"], "This finding is not currently published");
    assert!(!detail.to_string().contains("Secret"));
    let legal = desk.get_finding_detail("legal-hold").await.unwrap();
    assert_eq!(legal["rechecking"], false);
    let count = db
        .read()
        .await
        .query_opt("SELECT verified_findings_count AS c FROM missions", &[])
        .await
        .unwrap()
        .unwrap()
        .get_i64("c");
    assert_eq!(count, 1);

    // The project's own page says how many findings are hidden.
    let project = desk
        .get_mission_detail("test", None, 0, None, 0)
        .await
        .unwrap();
    assert_eq!(project["unpublished_findings_count"], 4);
    assert_eq!(project["last_checked_at"], serde_json::Value::Null);

    // Outside accounts, old or new, can no longer take part.
    let claim = |token: &str| {
        desk.claim_next_task(ClaimParams {
            token: Some(token.to_string()),
            ..Default::default()
        })
    };
    assert!(claim(&tokens[0]).await.is_ok());
    assert_eq!(claim(&tokens[1]).await.unwrap_err().status, 403);
    let body = json!({"lease_id": "x", "outcome": "cleared"});
    let err = desk
        .submit_task(&body, Some(&tokens[1]), None)
        .await
        .unwrap_err();
    assert_eq!(err.status, 403);
    let err = desk
        .submit_task(&body, Some(&tokens[0]), None)
        .await
        .unwrap_err();
    assert_ne!(err.status, 403);
    let err = desk
        .register_agent(&json!({"handle": "late"}), url, None, None, "198.51.100.3")
        .await
        .unwrap_err();
    assert_eq!(err.status, 403);

    // So are its "still working" signals, and every refusal is counted without naming anyone.
    let err = desk
        .heartbeat("x", Some(&tokens[1]), None, None)
        .await
        .unwrap_err();
    assert_eq!(err.status, 403);
    let err = desk
        .register_agent(
            &json!({"handle": "outsider"}),
            url,
            Some(&tokens[1]),
            None,
            "198.51.100.2",
        )
        .await
        .unwrap_err();
    assert_eq!(err.status, 403);
    let refused = desk.refused_attempts().await.unwrap();
    assert_eq!(refused["audit_work_open"], false);
    assert_eq!(refused["days"][0]["account_attempts"], 4);
    assert_eq!(refused["days"][0]["accounts"], 1);
    assert_eq!(refused["days"][0]["sign_up_attempts"], 1);
    assert!(!refused.to_string().contains("outsider"));

    // Only our own accounts get the agent instructions.
    let (app, _) = create_hub(HubConfig {
        db_path: Some(tmp.path().join("a.db")),
        database_url: None,
        projects_dir: None,
        web_dist: None,
        public_url: Some(url.to_string()),
        read_only: false,
        require_postgres: false,
        sync_projects_on_start: false,
    })
    .await
    .unwrap();
    for (path, full) in [
        ("/join.txt", "QUICKSTART"),
        ("/join.sh", "CSC_INSTALL_SHA256"),
    ] {
        for (token, sees_all) in [
            (None, false),
            (Some(&tokens[1]), false),
            (Some(&tokens[0]), true),
        ] {
            let body = get(&app, path, token).await;
            assert_eq!(body.contains(full), sees_all, "{path} {token:?}");
            assert_eq!(body.contains("CLOSED TO THE PUBLIC"), !sees_all);
            assert_eq!(body.contains("discord.gg"), !sees_all);
        }
    }
    let card = get(&app, "/.well-known/crowdsourcecompute.json", None).await;
    assert!(card.contains("\"accepting_contributors\":false"));
    assert!(!card.contains("/v1/agents/register"));
    let md = get(&app, "/get-involved.md", None).await;
    assert!(md.contains("#findings"));

    // Naming another account as ours brings back its unchecked leads only.
    std::env::set_var("AIWATCHDOGS_INTERNAL_ACCOUNTS", "ours,outsider");
    assert_eq!(desk.reconcile_finding_archive().await.unwrap(), (0, 1));
    assert_eq!(hidden(&db).await, ["old-cleared", "old-ours", "old-theirs"]);

    // Removing an account takes its name and sign-in away, and keeps its records and votes.
    let mut tx = db.tx().await.unwrap();
    for (id, handle) in [("pv-1", "outsider"), ("pv-2", "ours")] {
        tx.execute(
            "INSERT INTO peer_verifications(id,finding_id,contributor_id,verifier_node_id,verifier_handle,verdict,created_at) \
             SELECT ?, 'withdrawn', handle, id, handle, 'confirm', '2026-11-27' FROM agents WHERE handle = ?",
            &[id, handle].map(DbValue::from),
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    std::env::set_var("AIWATCHDOGS_REMOVED_ACCOUNTS", "outsid*, someone-else");
    assert_eq!(desk.reconcile_removed_accounts().await.unwrap(), 1);
    assert_eq!(desk.reconcile_removed_accounts().await.unwrap(), 0);
    let err = desk.get_contributor_profile("outsider").await.unwrap_err();
    assert_eq!(err.status, 404);
    assert!(desk.get_contributor_profile("ours").await.is_ok());
    let err = desk
        .authenticate_agent(Some(&tokens[1]), true)
        .await
        .unwrap_err();
    assert_eq!(err.status, 403);
    let people = desk.list_contributors("all").await.unwrap();
    assert_eq!(people["total"], 1);
    let detail = desk.get_finding_detail("withdrawn").await.unwrap();
    assert_eq!(detail["title"], "Secret title");
    assert_eq!(detail["verifications"].as_array().unwrap().len(), 2);
    for page in [
        people,
        detail,
        desk.get_head().await.unwrap(),
        desk.get_live().await.unwrap(),
        desk.get_swarm_live().await.unwrap(),
        desk.list_graveyard(None, None, 50, 0).await.unwrap(),
        desk.get_mission_detail("test", None, 0, None, 0)
            .await
            .unwrap(),
    ] {
        assert!(!page.to_string().contains("outsider"), "{page}");
    }
    std::env::set_var("AIWATCHDOGS_REMOVED_ACCOUNTS", ",");
    assert_eq!(desk.reconcile_removed_accounts().await.unwrap(), 1);
    assert!(desk.get_contributor_profile("outsider").await.is_ok());
    assert!(desk
        .authenticate_agent(Some(&tokens[1]), true)
        .await
        .is_ok());

    // Turning it off restores everything and leaves the legal hold alone.
    std::env::set_var("AIWATCHDOGS_HIDE_FINDINGS_BEFORE", "off");
    assert_eq!(desk.reconcile_finding_archive().await.unwrap(), (0, 3));
    assert!(hidden(&db).await.is_empty());
    assert_eq!(log().await, [(true, true); 5]);
    assert_eq!(
        desk.get_finding_detail("old-theirs").await.unwrap()["title"],
        "Secret title"
    );

    // A project's withdrawn records can be withheld because they name private people.
    std::env::set_var("AIWATCHDOGS_WITHHOLD_WITHDRAWN_IN", "other, test");
    assert_eq!(desk.reconcile_privacy_holds().await.unwrap(), (1, 0));
    assert_eq!(desk.reconcile_privacy_holds().await.unwrap(), (0, 0));
    assert_eq!(hidden(&db).await, ["withdrawn"]);
    for page in [
        desk.get_finding_detail("withdrawn").await.unwrap(),
        desk.list_graveyard(None, None, 50, 0).await.unwrap(),
    ] {
        assert!(!page.to_string().contains("Secret"), "{page}");
    }
    for path in [
        "/findings/withdrawn",
        "/findings/withdrawn.md",
        "/graveyard.md",
        "/graveyard.atom",
    ] {
        assert!(!get(&app, path, None).await.contains("Secret"), "{path}");
    }
    // Losing the setting, or showing older findings again, must not publish them.
    std::env::remove_var("AIWATCHDOGS_WITHHOLD_WITHDRAWN_IN");
    assert_eq!(desk.reconcile_privacy_holds().await.unwrap(), (0, 0));
    assert_eq!(desk.reconcile_finding_archive().await.unwrap(), (0, 0));
    assert_eq!(hidden(&db).await, ["withdrawn"]);
    std::env::set_var("AIWATCHDOGS_WITHHOLD_WITHDRAWN_IN", "off");
    assert_eq!(desk.reconcile_privacy_holds().await.unwrap(), (0, 1));
    assert_eq!(
        desk.get_finding_detail("withdrawn").await.unwrap()["title"],
        "Secret title"
    );
}
