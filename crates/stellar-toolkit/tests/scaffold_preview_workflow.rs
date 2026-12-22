//! Integration tests for the scaffolder template preview command (issue #316).

use clap::Parser;
use stellar_toolkit::{App, ScaffoldOptions, Scaffolder, TemplatePreview};

#[test]
fn cli_scaffold_preview_parses_and_runs_without_touching_filesystem() {
    let dir = tempfile::tempdir().expect("tempdir");
    let before = std::fs::read_dir(dir.path()).expect("read_dir").count();

    let app = App::try_parse_from([
        "stellar-toolkit",
        "scaffold",
        "preview",
        "my-amm",
        "--description",
        "Custom preview description",
        "--author",
        "Dev <dev@example.com>",
        "--file",
        "Cargo.toml",
        "--json",
    ])
    .expect("CLI parses scaffold preview");

    app.cmd.run().expect("scaffold preview runs cleanly");

    let after = std::fs::read_dir(dir.path()).expect("read_dir").count();
    assert_eq!(before, after, "preview must never write files to disk");
}

#[test]
fn cli_scaffold_preview_list_only_and_no_tests_workflow() {
    let app = App::try_parse_from([
        "stellar-toolkit",
        "scaffold",
        "preview",
        "vault-core",
        "--no-tests",
        "--list-only",
    ])
    .expect("CLI parses list-only preview");

    app.cmd.run().expect("list-only preview succeeds");

    let preview = Scaffolder::new(ScaffoldOptions::new("vault-core").with_tests(false))
        .preview(None)
        .expect("library preview matches");
    let json = preview.to_json().expect("json");
    let decoded: TemplatePreview = serde_json::from_str(&json).expect("decode json");
    assert_eq!(decoded.name, "vault-core");
    assert_eq!(decoded.file_count, 4);
    assert!(decoded.lint_passed);
}

#[test]
fn cli_scaffold_preview_rejects_invalid_name_and_unknown_file() {
    let bad_name = App::try_parse_from(["stellar-toolkit", "scaffold", "preview", "../bad"])
        .expect("CLI parses invalid name for runtime validation");
    let err = bad_name.cmd.run().expect_err("invalid name must fail");
    assert!(err.to_string().contains("invalid template name"));

    let bad_file = App::try_parse_from([
        "stellar-toolkit",
        "scaffold",
        "preview",
        "amm-pool",
        "--file",
        "nonexistent.rs",
    ])
    .expect("CLI parses unknown file filter");
    let err = bad_file.cmd.run().expect_err("unknown file must fail");
    assert!(err.to_string().contains("not found in preview"));
}
