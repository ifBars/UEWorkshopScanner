use ue_workshop_scanner::{
    game_profile::game_profile,
    scanner::{REPORT_SCHEMA_VERSION, Scanner, ScannerOptions},
};

fn fixture(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "uews-api-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn external_integrations_can_scan_with_a_built_in_profile() {
    let fixture = fixture("profile");
    std::fs::create_dir_all(&fixture).unwrap();
    std::fs::write(fixture.join("readme.txt"), "benign fixture").unwrap();

    let mut options = ScannerOptions::default();
    options.game_profile = game_profile("meccha-chameleon").unwrap();
    let report = Scanner::new(options).unwrap().scan(&fixture).unwrap();

    assert_eq!(report.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(
        report
            .game_profile
            .as_ref()
            .map(|profile| profile.id.as_str()),
        Some("meccha-chameleon")
    );
    assert_eq!(report.verdict, "incomplete");

    std::fs::remove_dir_all(fixture).unwrap();
}

#[test]
fn external_integrations_receive_findings_and_a_fail_closed_verdict() {
    let fixture = fixture("blocking");
    std::fs::create_dir_all(&fixture).unwrap();
    std::fs::write(
        fixture.join("payload.ps1"),
        "powershell Invoke-WebRequest https://127.0.0.1/payload.cmd",
    )
    .unwrap();

    let report = Scanner::new(ScannerOptions::default())
        .unwrap()
        .scan(&fixture)
        .unwrap();

    assert_eq!(report.verdict, "block");
    assert!(!report.complete);
    assert!(report.disposition.blocking_recommended);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "UWS200" && finding.location == "payload.ps1")
    );
    assert!(
        report
            .analysis_completeness
            .reasons
            .iter()
            .any(|reason| reason.reason_id == "no-iostore-entrypoint")
    );

    std::fs::remove_dir_all(fixture).unwrap();
}
