use super::*;


    #[test]
    fn reproduced_metrics_checks_tolerance_unwrapping_and_spoofing() {
        let finding = json!({"variance_pct": 42.5, "numerator": 100.0, "denominator": 200.0});
        // Valid nested unwrap within 1%
        let (ok, errs) = check_reproduced_metrics_consistency(
            &finding,
            &json!({"anomaly_metrics": {"variance_pct": 42.55, "numerator": 100.0, "denominator": 200.0}}),
        );
        assert!(ok, "{errs:?}");

        // Rejects string spoofing
        let (ok2, _) = check_reproduced_metrics_consistency(
            &finding,
            &json!({"variance_pct": "42.5", "numerator": 100.0, "denominator": 200.0}),
        );
        assert!(!ok2);

        // Rejects zero-overlap placeholder
        let (ok3, _) = check_reproduced_metrics_consistency(&finding, &json!({"ok": 1}));
        assert!(!ok3);

        // Rejects >1% deviation
        let (ok4, _) = check_reproduced_metrics_consistency(
            &finding,
            &json!({"variance_pct": 50.0, "numerator": 100.0, "denominator": 200.0}),
        );
        assert!(!ok4);

        // Budget exposure dedup key preserves digits
        assert_ne!(
            budget_exposure_dedup_key("union-budget-2024-25-demand-42"),
            budget_exposure_dedup_key("union-budget-2025-26-demand-42")
        );
    }
