//! Soroban project scaffolder with template lint (issue #242).
//!
//! The scaffolder renders a minimal Soroban contract crate from a built-in
//! template and then lints the rendered files. The lint is deterministic and
//! dependency free, so it can run as a CI gate (`stellar-toolkit scaffold lint`)
//! on freshly scaffolded projects as well as on hand written contract crates that
//! follow the same layout.

use crate::error::{Result, ToolkitError};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

/// Files that every scaffolded project must contain.
pub const REQUIRED_FILES: [&str; 3] = ["Cargo.toml", "src/lib.rs", "README.md"];

/// Optional files that are only linted when present.
const OPTIONAL_FILES: [&str; 3] = ["src/test.rs", "tests", ".gitignore"];

/// Rust edition used by the template.
const TEMPLATE_EDITION: &str = "2021";

const CONTRACT_LIB: &str = r"#![no_std]

use soroban_sdk::{contract, contractimpl, contracttype, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Counter,
}

/// Starting point contract scaffolded by `stellar-toolkit scaffold new`.
#[contractimpl]
pub struct CounterContract;

#[contractimpl]
impl CounterContract {
    /// Increments the stored counter and returns the new value.
    pub fn increment(env: Env) -> u32 {
        let current: u32 = env.storage().instance().get(&DataKey::Counter).unwrap_or(0);
        let next = current + 1;
        env.storage().instance().set(&DataKey::Counter, &next);
        next
    }

    /// Returns the current counter value.
    pub fn get(env: Env) -> u32 {
        env.storage().instance().get(&DataKey::Counter).unwrap_or(0)
    }
}
";

const CONTRACT_TEST: &str = r"#![cfg(test)]

use super::*;
use soroban_sdk::Env;

#[test]
fn counts_up_from_zero() {
    let env = Env::default();
    let contract_id = env.register(CounterContract, ());
    let client = CounterContractClient::new(&env, &contract_id);

    assert_eq!(client.get(), 0);
    assert_eq!(client.increment(), 1);
    assert_eq!(client.increment(), 2);
    assert_eq!(client.get(), 2);
}
";

const GITIGNORE: &str = r"/target
";

/// Options describing the project to scaffold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaffoldOptions {
    /// Crate name, must be kebab-case (`amm-pool`).
    pub name: String,
    /// `description` field of the generated `Cargo.toml`.
    pub description: String,
    /// `authors` field of the generated `Cargo.toml`.
    pub author: String,
    /// Whether the counter test module is rendered.
    pub include_tests: bool,
}

impl ScaffoldOptions {
    pub fn new(name: impl Into<String>) -> Self {
        let name = name.into();
        let description = format!("{name} - Soroban contract scaffolded by stellar-toolkit");
        Self {
            name,
            description,
            author: "Your Name <your.email@example.com>".to_string(),
            include_tests: true,
        }
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    pub fn with_author(mut self, author: impl Into<String>) -> Self {
        self.author = author.into();
        self
    }

    #[must_use]
    pub fn with_tests(mut self, include_tests: bool) -> Self {
        self.include_tests = include_tests;
        self
    }
}

/// A single rendered template file. `path` is always relative to the project root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedFile {
    pub path: String,
    pub contents: String,
}

/// Metadata and contents for a single file in a [`TemplatePreview`] (issue #316).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplatePreviewFile {
    /// Relative path within the generated project.
    pub path: String,
    /// Size of `contents` in UTF-8 bytes.
    pub bytes: usize,
    /// Number of lines in `contents`.
    pub lines: usize,
    /// Full rendered file contents.
    pub contents: String,
}

/// Read-only preview of a rendered template without touching the filesystem (issue #316).
///
/// Produced by [`Scaffolder::preview`]. Always validates the template name and
/// any optional file filter explicitly before rendering, and reports lint status
/// for the full rendered template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplatePreview {
    /// Validated kebab-case crate name.
    pub name: String,
    /// Number of files included in `files` (after any `--file` filter).
    pub file_count: usize,
    /// Total UTF-8 bytes across all files included in `files`.
    pub total_bytes: usize,
    /// `true` when the full rendered template has zero lint errors.
    pub lint_passed: bool,
    /// Number of error-level lint findings across the full rendered template.
    pub lint_errors: usize,
    /// Number of warning-level lint findings across the full rendered template.
    pub lint_warnings: usize,
    /// Rendered files included in this preview, in deterministic order.
    pub files: Vec<TemplatePreviewFile>,
}

impl TemplatePreview {
    /// Render the preview as human-readable text.
    ///
    /// When `include_contents` is `false`, only the summary header and file
    /// list (with line and byte counts) are emitted. When `true`, each file's
    /// rendered contents are appended below a `--- <path> ---` header.
    #[must_use]
    pub fn render_text(&self, include_contents: bool) -> String {
        let lint_status = if self.lint_passed { "pass" } else { "fail" };
        let mut out = format!(
            "template preview: {} ({} file(s), {} bytes, lint: {})\n",
            self.name, self.file_count, self.total_bytes, lint_status
        );
        for file in &self.files {
            let _ = writeln!(
                out,
                "  {} ({} lines, {} bytes)",
                file.path, file.lines, file.bytes
            );
        }
        if include_contents {
            for file in &self.files {
                let _ = writeln!(out, "\n--- {} ---", file.path);
                out.push_str(&file.contents);
                if !file.contents.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
        out
    }

    /// Serialize the preview as pretty-printed JSON.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| ToolkitError::ExecutionError(format!("serialize template preview: {e}")))
    }
}

/// Renders and writes Soroban contract projects from the built-in template.
pub struct Scaffolder {
    options: ScaffoldOptions,
}

impl Scaffolder {
    #[must_use]
    pub fn new(options: ScaffoldOptions) -> Self {
        Self { options }
    }

    /// Renders the template file set (without touching the filesystem).
    #[must_use]
    pub fn render(&self) -> Vec<GeneratedFile> {
        let mut files = vec![
            GeneratedFile {
                path: "Cargo.toml".to_string(),
                contents: self.manifest(),
            },
            GeneratedFile {
                path: "src/lib.rs".to_string(),
                contents: CONTRACT_LIB.to_string(),
            },
            GeneratedFile {
                path: "README.md".to_string(),
                contents: self.readme(),
            },
            GeneratedFile {
                path: ".gitignore".to_string(),
                contents: GITIGNORE.to_string(),
            },
        ];
        if self.options.include_tests {
            files.insert(
                2,
                GeneratedFile {
                    path: "src/test.rs".to_string(),
                    contents: CONTRACT_TEST.to_string(),
                },
            );
        }
        files
    }

    /// Renders the template and lints the result.
    #[must_use]
    pub fn render_and_lint(&self) -> (Vec<GeneratedFile>, LintReport) {
        let files = self.render();
        let report = lint_template(&files);
        (files, report)
    }

    /// Builds a read-only [`TemplatePreview`] without writing to disk (issue #316).
    ///
    /// Validates `options.name` via [`validate_template_name`] and, when
    /// `file_filter` is `Some`, validates that the filter is a safe relative
    /// path matching one of the rendered template files.
    ///
    /// # Errors
    ///
    /// Returns [`ToolkitError::ExecutionError`] if the template name is invalid,
    /// `file_filter` is empty or unsafe (absolute or contains `..`), or
    /// `file_filter` does not match any rendered file.
    pub fn preview(&self, file_filter: Option<&str>) -> Result<TemplatePreview> {
        validate_template_name(&self.options.name)?;

        let (rendered, report) = self.render_and_lint();

        let selected: Vec<GeneratedFile> = match file_filter {
            None => rendered,
            Some(raw_filter) => {
                validate_preview_file_filter(raw_filter)?;
                let available: Vec<&str> = rendered.iter().map(|f| f.path.as_str()).collect();
                let matched: Vec<GeneratedFile> = rendered
                    .into_iter()
                    .filter(|f| f.path == raw_filter)
                    .collect();
                if matched.is_empty() {
                    return Err(ToolkitError::ExecutionError(format!(
                        "template file '{raw_filter}' not found in preview (available: {})",
                        available.join(", ")
                    )));
                }
                matched
            }
        };

        let files: Vec<TemplatePreviewFile> = selected
            .into_iter()
            .map(|f| {
                let bytes = f.contents.len();
                let lines = f.contents.lines().count();
                TemplatePreviewFile {
                    path: f.path,
                    bytes,
                    lines,
                    contents: f.contents,
                }
            })
            .collect();

        let total_bytes = files.iter().map(|f| f.bytes).sum();
        Ok(TemplatePreview {
            name: self.options.name.clone(),
            file_count: files.len(),
            total_bytes,
            lint_passed: report.passed(),
            lint_errors: report.errors(),
            lint_warnings: report.warnings(),
            files,
        })
    }

    /// Writes the rendered template below `root`, refusing to clobber files
    /// unless `force` is set. Validates the template name before creating any
    /// directories or files. Returns the paths that were written.
    pub fn write(&self, root: &Path, force: bool) -> Result<Vec<PathBuf>> {
        validate_template_name(&self.options.name)?;
        write_files(root, &self.render(), force)
    }

    fn manifest(&self) -> String {
        let edition = TEMPLATE_EDITION;
        format!(
            r#"[package]
name = "{name}"
version = "0.1.0"
edition = "{edition}"
description = "{description}"
authors = ["{author}"]
license = "MIT"
publish = false

[lib]
crate-type = ["cdylib", "rlib"]
doctest = false

[dependencies]
soroban-sdk = "21.4.0"

[dev-dependencies]
soroban-sdk = {{ version = "21.4.0", features = ["testutils"] }}

[features]
default = []
testutils = ["soroban-sdk/testutils"]
"#,
            name = sanitize(&self.options.name),
            description = sanitize(&self.options.description),
            author = sanitize(&self.options.author),
        )
    }

    fn readme(&self) -> String {
        format!(
            r"# {name}

{description}

Generated with `stellar-toolkit scaffold new {name}`.

## Build

```bash
cargo build --target wasm32-unknown-unknown --release
```

## Test

```bash
cargo test
```

## Lint the template

The project layout is validated by the scaffolder linter, which can be used as a
CI gate because it exits non-zero on error level findings:

```bash
stellar-toolkit scaffold lint --dir .
```
",
            name = sanitize(&self.options.name),
            description = sanitize(&self.options.description),
        )
    }
}

fn validate_preview_file_filter(filter: &str) -> Result<()> {
    if filter.trim().is_empty() || filter.trim() != filter {
        return Err(ToolkitError::ExecutionError(format!(
            "invalid preview file filter '{filter}': must be a non-empty relative path without leading or trailing whitespace"
        )));
    }
    if filter.contains('\\') || filter.contains('\0') {
        return Err(ToolkitError::ExecutionError(format!(
            "invalid preview file filter '{filter}': backslashes and null bytes are not allowed"
        )));
    }
    let rel = Path::new(filter);
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(ToolkitError::ExecutionError(format!(
            "invalid preview file filter '{filter}': must be a safe relative path"
        )));
    }
    Ok(())
}

/// Writes rendered files below `root`, creating parent directories as needed.
///
/// Validates all relative paths and checks for existing files (when `force` is
/// `false`) before creating any directories or writing any files, preventing
/// partial state updates on failure.
pub fn write_files(root: &Path, files: &[GeneratedFile], force: bool) -> Result<Vec<PathBuf>> {
    use std::path::Component;

    let mut targets = Vec::with_capacity(files.len());
    for file in files {
        let rel = Path::new(&file.path);
        if file.path.is_empty()
            || rel.is_absolute()
            || rel.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(ToolkitError::ExecutionError(format!(
                "invalid template file path '{}': must be a safe relative path",
                file.path
            )));
        }
        let path = root.join(rel);
        if path.exists() && !force {
            return Err(ToolkitError::ExecutionError(format!(
                "{} already exists (pass --force to overwrite)",
                path.display()
            )));
        }
        targets.push((path, &file.contents));
    }

    let mut written = Vec::with_capacity(targets.len());
    for (path, contents) in targets {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, contents)?;
        written.push(path);
    }
    Ok(written)
}

/// Severity of a single lint finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LintSeverity {
    Error,
    Warning,
}

/// A single template lint finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintFinding {
    pub severity: LintSeverity,
    /// Machine readable rule id, e.g. `crate-type`.
    pub rule: String,
    /// Template path the finding applies to (`-` for project wide rules).
    pub file: String,
    pub message: String,
}

/// Result of linting a template file set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintReport {
    pub files_checked: usize,
    pub findings: Vec<LintFinding>,
}

impl LintReport {
    /// `true` when no error level finding was reported.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.errors() == 0
    }

    #[must_use]
    pub fn errors(&self) -> usize {
        self.count(LintSeverity::Error)
    }

    #[must_use]
    pub fn warnings(&self) -> usize {
        self.count(LintSeverity::Warning)
    }

    fn count(&self, severity: LintSeverity) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count()
    }

    #[must_use]
    pub fn render(&self) -> String {
        let mut out = format!(
            "template lint: {} file(s) checked, {} error(s), {} warning(s)\n",
            self.files_checked,
            self.errors(),
            self.warnings()
        );
        for finding in &self.findings {
            let level = match finding.severity {
                LintSeverity::Error => "error",
                LintSeverity::Warning => "warning",
            };
            let _ = writeln!(
                out,
                "  {level} [{}] {}: {}",
                finding.rule, finding.file, finding.message
            );
        }
        if self.findings.is_empty() {
            out.push_str("  ok: template satisfies every rule\n");
        }
        out
    }
}

/// Lints an already scaffolded project directory, so the same rules can be run
/// in CI against a checked out project.
pub fn lint_directory(root: &Path) -> Result<LintReport> {
    let mut files = Vec::new();
    for relative in REQUIRED_FILES
        .iter()
        .copied()
        .chain(OPTIONAL_FILES.iter().copied())
    {
        let path = root.join(relative);
        if !path.exists() {
            continue;
        }
        let contents = if path.is_dir() {
            collect_rust_files(&path)?
        } else {
            std::fs::read_to_string(&path)?
        };
        if !contents.trim().is_empty() {
            files.push(GeneratedFile {
                path: relative.to_string(),
                contents,
            });
        }
    }
    if files.is_empty() {
        return Err(ToolkitError::ExecutionError(format!(
            "no scaffoldable project found in {}",
            root.display()
        )));
    }
    Ok(lint_template(&files))
}

/// Lints a rendered template file set.
#[must_use]
pub fn lint_template(files: &[GeneratedFile]) -> LintReport {
    let mut findings = Vec::new();

    for required in REQUIRED_FILES {
        if !files.iter().any(|file| file.path == required) {
            findings.push(error(
                "required-file",
                required,
                "required template file is missing",
            ));
        }
    }

    let manifest = contents_of(files, "Cargo.toml");
    let name = manifest_value(&manifest, "name");
    if !is_valid_crate_name(&name) {
        findings.push(error(
            "package-name",
            "Cargo.toml",
            format!("package name '{name}' is not a valid kebab-case crate name"),
        ));
    }
    let edition_ok = manifest_value(&manifest, "edition") == TEMPLATE_EDITION
        || manifest.contains("edition.workspace = true");
    if !edition_ok {
        findings.push(error(
            "edition",
            "Cargo.toml",
            format!("Soroban contracts must use edition {TEMPLATE_EDITION}"),
        ));
    }
    if !manifest.contains("crate-type") || !manifest.contains("cdylib") {
        findings.push(error(
            "crate-type",
            "Cargo.toml",
            "contract crates need crate-type = [\"cdylib\", \"rlib\"] to build to wasm",
        ));
    }
    if !manifest.contains("soroban-sdk") {
        findings.push(error(
            "soroban-sdk-dependency",
            "Cargo.toml",
            "soroban-sdk dependency is missing",
        ));
    }

    let lib = contents_of(files, "src/lib.rs");
    if !lib.contains("#![no_std]") {
        findings.push(error(
            "no-std",
            "src/lib.rs",
            "Soroban contracts must be compiled with #![no_std]",
        ));
    }

    let has_tests = files
        .iter()
        .any(|file| file.path.starts_with("src/test") || file.path.starts_with("tests"));
    if !has_tests {
        findings.push(warning(
            "tests",
            "src/test.rs",
            "no test module found: add src/test.rs or a tests/ directory",
        ));
    }

    let readme = contents_of(files, "README.md");
    if !readme.starts_with("# ") {
        findings.push(error(
            "readme-heading",
            "README.md",
            "README must start with a level one heading",
        ));
    }
    if !readme.contains("cargo build") {
        findings.push(warning(
            "readme-build-command",
            "README.md",
            "README does not document how to build the contract",
        ));
    }

    for file in files {
        for (index, line) in file.contents.lines().enumerate() {
            if line.len() != line.trim_end().len() {
                findings.push(warning(
                    "trailing-whitespace",
                    &file.path,
                    format!("line {} has trailing whitespace", index + 1),
                ));
            }
        }
        if !file.contents.ends_with('\n') {
            findings.push(warning(
                "final-newline",
                &file.path,
                "file does not end with a newline",
            ));
        } else if file.contents.ends_with("\n\n") {
            findings.push(warning(
                "final-newline",
                &file.path,
                "file ends with a blank line",
            ));
        }
    }

    LintReport {
        files_checked: files.len(),
        findings,
    }
}

/// Maximum allowed length for a scaffolded crate/template name.
pub const MAX_TEMPLATE_NAME_LEN: usize = 64;

/// Validates a scaffold template/crate name before any files are created.
///
/// A valid name must:
/// - be non-empty and at most [`MAX_TEMPLATE_NAME_LEN`] (64) characters long
/// - not contain path separators (`/`, `\`), parent traversal (`..`), or null bytes
/// - contain only lowercase ASCII letters (`a-z`), ASCII digits (`0-9`), and `-`
/// - not start or end with `-`, and not contain consecutive `--`
///
/// # Compatibility
///
/// Matches the kebab-case naming rules enforced by `lint_template` (`package-name`
/// rule), rejecting invalid or unsafe names explicitly before disk writes occur.
pub fn validate_template_name(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(ToolkitError::ExecutionError(
            "invalid template name '': name must not be empty; use kebab-case such as 'amm-pool'"
                .to_string(),
        ));
    }
    if name.len() > MAX_TEMPLATE_NAME_LEN {
        return Err(ToolkitError::ExecutionError(format!(
            "invalid template name '{name}': length {} exceeds maximum of {MAX_TEMPLATE_NAME_LEN} characters",
            name.len()
        )));
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") || name.contains('\0') {
        return Err(ToolkitError::ExecutionError(format!(
            "invalid template name '{name}': path separators and traversal segments are not allowed"
        )));
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
    {
        return Err(ToolkitError::ExecutionError(format!(
            "invalid template name '{name}': use only lowercase ASCII letters, digits, and hyphens (e.g. 'amm-pool')"
        )));
    }
    if name.starts_with('-') || name.ends_with('-') || name.contains("--") {
        return Err(ToolkitError::ExecutionError(format!(
            "invalid template name '{name}': hyphens cannot appear at the start, end, or consecutively"
        )));
    }
    Ok(())
}

/// Crate names must be kebab-case so they can be used as Cargo targets and
/// turned into wasm file names.
#[must_use]
pub fn is_valid_crate_name(name: &str) -> bool {
    validate_template_name(name).is_ok()
}

fn contents_of(files: &[GeneratedFile], path: &str) -> String {
    match files.iter().find(|file| file.path == path) {
        Some(file) => file.contents.clone(),
        None => String::new(),
    }
}

/// Reads a `key = "value"` entry out of a Cargo manifest.
fn manifest_value(manifest: &str, key: &str) -> String {
    for line in manifest.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(key) {
            if let Some(value) = rest.trim_start().strip_prefix('=') {
                return value.trim().trim_matches('"').to_string();
            }
        }
    }
    String::new()
}

fn collect_rust_files(dir: &Path) -> Result<String> {
    let mut out = String::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in std::fs::read_dir(&current)? {
            let path = entry?.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push_str(&std::fs::read_to_string(&path)?);
            }
        }
    }
    Ok(out)
}

fn sanitize(value: &str) -> String {
    value.replace('"', "'").trim().to_string()
}

fn error(rule: &str, file: &str, message: impl Into<String>) -> LintFinding {
    LintFinding {
        severity: LintSeverity::Error,
        rule: rule.to_string(),
        file: file.to_string(),
        message: message.into(),
    }
}

fn warning(rule: &str, file: &str, message: impl Into<String>) -> LintFinding {
    LintFinding {
        severity: LintSeverity::Warning,
        rule: rule.to_string(),
        file: file.to_string(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rendered() -> Vec<GeneratedFile> {
        Scaffolder::new(ScaffoldOptions::new("amm-pool")).render()
    }

    #[test]
    fn test_template_renders_expected_files() {
        let files = rendered();
        let paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
        let expected = "Cargo.toml src/lib.rs src/test.rs README.md .gitignore";
        assert_eq!(paths.join(" "), expected);
        let manifest = contents_of(&files, "Cargo.toml");
        assert!(manifest.contains("name = \"amm-pool\""));
        assert!(manifest.contains("crate-type = [\"cdylib\", \"rlib\"]"));
        assert!(manifest.contains("soroban-sdk = \"21.4.0\""));
    }

    #[test]
    fn test_default_template_passes_lint() {
        let (_, report) = Scaffolder::new(ScaffoldOptions::new("amm-pool")).render_and_lint();
        assert!(report.passed(), "unexpected findings: {report:?}");
        assert!(report.warnings() == 0, "unexpected warnings: {report:?}");
        assert!(report
            .render()
            .contains("ok: template satisfies every rule"));
    }

    #[test]
    fn test_lint_flags_missing_crate_type_and_no_std() {
        let mut files = rendered();
        for file in &mut files {
            if file.path == "Cargo.toml" {
                file.contents = file.contents.replace("crate-type", "unused-key");
            }
            if file.path == "src/lib.rs" {
                file.contents = file.contents.replace("#![no_std]", "");
            }
        }
        let report = lint_template(&files);
        assert!(!report.passed());
        let rules: Vec<&str> = report
            .findings
            .iter()
            .map(|finding| finding.rule.as_str())
            .collect();
        assert!(rules.contains(&"crate-type"));
        assert!(rules.contains(&"no-std"));
        assert_eq!(report.errors(), 2);
    }

    #[test]
    fn test_lint_flags_missing_files_and_missing_tests() {
        let files: Vec<GeneratedFile> = rendered()
            .into_iter()
            .filter(|file| file.path != "README.md" && file.path != "src/test.rs")
            .collect();
        let report = lint_template(&files);
        assert!(!report.passed());
        let rules: Vec<&str> = report
            .findings
            .iter()
            .map(|finding| finding.rule.as_str())
            .collect();
        assert!(rules.contains(&"required-file"));
        assert!(rules.contains(&"readme-heading"));
        assert!(rules.contains(&"tests"));
    }

    #[test]
    fn test_lint_flags_whitespace_hygiene() {
        let mut files = rendered();
        for file in &mut files {
            if file.path == "src/lib.rs" {
                let trimmed = file.contents.trim_end().to_string();
                file.contents = format!("{trimmed}   ");
            }
        }
        let report = lint_template(&files);
        let rules: Vec<&str> = report
            .findings
            .iter()
            .map(|finding| finding.rule.as_str())
            .collect();
        assert!(rules.contains(&"trailing-whitespace"));
        assert!(rules.contains(&"final-newline"));
        assert!(report.passed(), "whitespace findings are warnings only");
    }

    #[test]
    fn test_lint_accepts_workspace_manifests() {
        let mut files = rendered();
        for file in &mut files {
            if file.path == "Cargo.toml" {
                file.contents = file
                    .contents
                    .replace("edition = \"2021\"", "edition.workspace = true");
            }
        }
        let report = lint_template(&files);
        assert!(report.passed(), "workspace edition should be accepted");
    }

    #[test]
    fn test_crate_name_validation() {
        assert!(is_valid_crate_name("amm-pool"));
        assert!(is_valid_crate_name("pool2"));
        assert!(!is_valid_crate_name(""));
        assert!(!is_valid_crate_name("Amm Pool"));
        assert!(!is_valid_crate_name("amm_pool"));
        assert!(!is_valid_crate_name("-amm"));
        assert!(!is_valid_crate_name("amm--pool"));
    }

    #[test]
    fn test_write_files_creates_project_and_guards_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let scaffolder = Scaffolder::new(ScaffoldOptions::new("amm-pool").with_tests(false));
        let written = scaffolder.write(dir.path(), false).unwrap();
        assert_eq!(written.len(), 4);
        assert!(dir.path().join("src/lib.rs").exists());

        let err = scaffolder.write(dir.path(), false).unwrap_err();
        assert!(err.to_string().contains("already exists"));

        let forced = scaffolder.write(dir.path(), true).unwrap();
        assert_eq!(forced.len(), 4);
    }

    #[test]
    fn test_lint_directory_reads_project_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let scaffolder = Scaffolder::new(ScaffoldOptions::new("amm-pool"));
        scaffolder.write(dir.path(), false).unwrap();
        let report = lint_directory(dir.path()).unwrap();
        assert!(report.passed(), "unexpected findings: {report:?}");
    }

    #[test]
    fn test_validate_template_name_normal_and_boundary_cases() {
        assert!(validate_template_name("a").is_ok());
        assert!(validate_template_name("amm-pool").is_ok());
        assert!(validate_template_name("pool2").is_ok());

        let max_len = "a".repeat(MAX_TEMPLATE_NAME_LEN);
        assert!(validate_template_name(&max_len).is_ok());

        let too_long = "a".repeat(MAX_TEMPLATE_NAME_LEN + 1);
        let err = validate_template_name(&too_long).unwrap_err();
        assert!(err.to_string().contains("exceeds maximum"));
    }

    #[test]
    fn test_validate_template_name_rejects_invalid_and_unsafe_inputs() {
        for bad in [
            "",
            "   ",
            "../evil",
            "foo/bar",
            r"foo\bar",
            "foo\0bar",
            "AmmPool",
            "amm_pool",
            "amm pool",
            "-amm",
            "amm-",
            "amm--pool",
        ] {
            assert!(
                validate_template_name(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn test_scaffolder_write_rejects_invalid_name_before_creating_files() {
        let dir = tempfile::tempdir().unwrap();
        let scaffolder = Scaffolder::new(ScaffoldOptions::new("../escape"));
        let err = scaffolder.write(dir.path(), false).unwrap_err();
        assert!(err.to_string().contains("invalid template name"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn test_write_files_prevents_partial_writes_when_later_file_exists() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("README.md"), "existing").unwrap();

        let files = vec![
            GeneratedFile {
                path: "Cargo.toml".to_string(),
                contents: "[package]\nname = \"amm-pool\"\n".to_string(),
            },
            GeneratedFile {
                path: "README.md".to_string(),
                contents: "# amm-pool\n".to_string(),
            },
        ];

        let err = write_files(dir.path(), &files, false).unwrap_err();
        assert!(err.to_string().contains("already exists"));
        assert!(!dir.path().join("Cargo.toml").exists());
    }

    #[test]
    fn test_preview_renders_full_template_and_single_file_filter() {
        let scaffolder = Scaffolder::new(
            ScaffoldOptions::new("amm-pool")
                .with_description("Previewable AMM pool")
                .with_author("Alice <alice@example.com>"),
        );

        let full = scaffolder.preview(None).expect("full preview succeeds");
        assert_eq!(full.name, "amm-pool");
        assert_eq!(full.file_count, 5);
        assert!(full.total_bytes > 0);
        assert!(full.lint_passed);
        assert_eq!(full.lint_errors, 0);

        let text = full.render_text(true);
        assert!(text.contains("template preview: amm-pool (5 file(s)"));
        assert!(text.contains("--- Cargo.toml ---"));
        assert!(text.contains("Previewable AMM pool"));

        let list_only = full.render_text(false);
        assert!(list_only.contains("Cargo.toml ("));
        assert!(!list_only.contains("--- Cargo.toml ---"));

        let single = scaffolder
            .preview(Some("Cargo.toml"))
            .expect("single-file preview succeeds");
        assert_eq!(single.file_count, 1);
        assert_eq!(single.files[0].path, "Cargo.toml");
        assert!(single.files[0].contents.contains("Alice <alice@example.com>"));

        let json = single.to_json().expect("preview serializes to JSON");
        let parsed: TemplatePreview = serde_json::from_str(&json).expect("valid preview JSON");
        assert_eq!(parsed, single);
    }

    #[test]
    fn test_preview_without_tests_omits_test_module() {
        let scaffolder = Scaffolder::new(ScaffoldOptions::new("amm-pool").with_tests(false));
        let preview = scaffolder.preview(None).expect("preview without tests");
        assert_eq!(preview.file_count, 4);
        assert!(preview.lint_passed);
        assert_eq!(preview.lint_warnings, 1);

        let err = scaffolder
            .preview(Some("src/test.rs"))
            .expect_err("src/test.rs is not rendered when include_tests=false");
        assert!(err.to_string().contains("not found in preview"));
    }

    #[test]
    fn test_preview_rejects_invalid_name_and_unsafe_or_unknown_file_filters() {
        let bad_name = Scaffolder::new(ScaffoldOptions::new("../evil"));
        assert!(bad_name
            .preview(None)
            .unwrap_err()
            .to_string()
            .contains("invalid template name"));

        let scaffolder = Scaffolder::new(ScaffoldOptions::new("amm-pool"));
        for bad_filter in ["", "   ", " Cargo.toml", "../Cargo.toml", "/etc/passwd", r"src\lib.rs"] {
            let err = scaffolder.preview(Some(bad_filter)).unwrap_err();
            assert!(
                err.to_string().contains("invalid preview file filter"),
                "unexpected error for '{bad_filter}': {err}"
            );
        }

        let missing = scaffolder.preview(Some("src/missing.rs")).unwrap_err();
        assert!(missing.to_string().contains("available:"));
    }
}
