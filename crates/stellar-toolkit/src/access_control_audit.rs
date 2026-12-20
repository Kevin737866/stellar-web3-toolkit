//! Heuristic audit of public Soroban contract entrypoints for visible authorization.
//!
//! The report is a review aid rather than a proof: authorization delegated to a
//! helper is recognized only for conventional `require_*`/`authorize_*` names.

use serde::Serialize;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub path: PathBuf,
    pub line: usize,
    pub function: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AuditReport {
    pub scanned_files: usize,
    pub findings: Vec<Finding>,
}

impl AuditReport {
    pub fn passed(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut output = String::new();
        let _ = writeln!(
            output,
            "access-control audit: {} Rust file(s) scanned, {} entrypoint(s) need review",
            self.scanned_files,
            self.findings.len()
        );
        for finding in &self.findings {
            let _ = writeln!(
                output,
                "  {}:{}: {} — {}",
                finding.path.display(),
                finding.line,
                finding.function,
                finding.message
            );
        }
        output
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("serializing access-control audit report")
    }
}

/// Recursively scan Rust files under the requested files and directories.
pub fn scan_paths(paths: &[PathBuf]) -> io::Result<AuditReport> {
    let mut report = AuditReport::default();
    for path in paths {
        scan_path(path, &mut report)?;
    }
    Ok(report)
}

fn scan_path(path: &Path, report: &mut AuditReport) -> io::Result<()> {
    let metadata = fs::metadata(path)?;
    if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && matches!(
                    entry.file_name().to_str(),
                    Some("target" | "node_modules" | ".git")
                )
            {
                continue;
            }
            scan_path(&entry.path(), report)?;
        }
    } else if metadata.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
        let source = fs::read_to_string(path)?;
        report.scanned_files += 1;
        audit_source(path, &source, report);
    }
    Ok(())
}

fn audit_source(path: &Path, source: &str, report: &mut AuditReport) {
    let mut pending_contract_impl = false;
    let mut in_contract_impl = false;
    let mut in_tests = false;
    let mut impl_depth = 0i32;
    let mut current: Option<(String, usize, String, i32)> = None;

    for (index, line) in source.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("#[cfg(test)]") {
            in_tests = true;
        }
        if in_tests {
            continue;
        }
        if trimmed.starts_with("#[contractimpl]") {
            pending_contract_impl = true;
        }
        if pending_contract_impl && trimmed.starts_with("impl ") {
            pending_contract_impl = false;
            in_contract_impl = true;
            impl_depth = brace_delta(line);
            continue;
        }
        if !in_contract_impl {
            continue;
        }

        if current.is_none() && trimmed.starts_with("pub fn ") {
            let rest = &trimmed["pub fn ".len()..];
            let Some(paren) = rest.find('(') else {
                continue;
            };
            let function = rest[..paren].trim().to_string();
            current = Some((function, index + 1, String::new(), 0));
        }

        if let Some((_, _, body, depth)) = current.as_mut() {
            body.push_str(line);
            body.push('\n');
            *depth += brace_delta(line);
            if *depth == 0 && body.contains('{') {
                let (function, line, body, _) = current.take().expect("active entrypoint");
                if !looks_read_only(&function) && !has_auth_check(&body) {
                    report.findings.push(Finding {
                        path: path.to_path_buf(),
                        line,
                        function: format!("{function}()"),
                        message: "no direct or conventional authorization check is visible; \
                                  review this entrypoint"
                            .to_string(),
                    });
                }
            }
        }

        impl_depth += brace_delta(line);
        if impl_depth <= 0 {
            in_contract_impl = false;
            pending_contract_impl = false;
        }
    }
}

fn brace_delta(line: &str) -> i32 {
    line.chars().fold(0, |depth, character| match character {
        '{' => depth + 1,
        '}' => depth - 1,
        _ => depth,
    })
}

fn looks_read_only(function: &str) -> bool {
    [
        "get_",
        "has_",
        "is_",
        "query_",
        "preview_",
        "calculate_",
        "quote_",
        "balance",
        "total_supply",
        "allowance",
    ]
    .iter()
    .any(|prefix| function.starts_with(prefix))
        || matches!(
            function,
            "owner" | "admin" | "config" | "proposal" | "count" | "name" | "symbol"
        )
}

fn has_auth_check(body: &str) -> bool {
    let code = strip_comments_and_strings(body);
    code.contains("require_auth(")
        || code.contains("require_") && code.contains('(')
        || code.contains("authorize_") && code.contains('(')
        || code.contains("assert_admin(")
        || code.contains("assert_owner(")
        || code.contains("ensure_authorized(")
        || code.contains("only_admin(")
}

fn strip_comments_and_strings(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index..].starts_with(b"//") {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
        } else if bytes[index..].starts_with(b"/*") {
            index += 2;
            let mut depth = 1u32;
            while index < bytes.len() && depth > 0 {
                if bytes[index..].starts_with(b"/*") {
                    depth += 1;
                    index += 2;
                } else if bytes[index..].starts_with(b"*/") {
                    depth -= 1;
                    index += 2;
                } else {
                    if bytes[index] == b'\n' {
                        output.push(b'\n');
                    }
                    index += 1;
                }
            }
        } else if bytes[index] == b'"' {
            output.push(b' ');
            index += 1;
            while index < bytes.len() {
                if bytes[index] == b'\\' {
                    index = (index + 2).min(bytes.len());
                } else if bytes[index] == b'"' {
                    index += 1;
                    break;
                } else {
                    if bytes[index] == b'\n' {
                        output.push(b'\n');
                    }
                    index += 1;
                }
            }
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(output).expect("comment and string stripping preserves UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(source: &str) -> AuditReport {
        let mut report = AuditReport::default();
        audit_source(Path::new("fixture.rs"), source, &mut report);
        report
    }

    #[test]
    fn reports_mutating_entrypoints_without_a_visible_guard() {
        let result = report(
            r#"
#[contractimpl]
impl Example {
    pub fn set_value(env: Env) {
        env.storage().instance().set(&KEY, &1);
    }
    pub fn get_value(env: Env) -> u32 {
        1
    }
}
"#,
        );
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].function, "set_value()");
        assert_eq!(result.findings[0].line, 4);
    }

    #[test]
    fn accepts_direct_and_conventional_authorization_helpers() {
        let result = report(
            r#"
#[contractimpl]
impl Example {
    pub fn set_value(env: Env, caller: Address) {
        caller.require_auth();
    }
    pub fn transfer(env: Env, caller: Address) {
        require_collection_admin(&env, &caller);
    }
}
"#,
        );
        assert!(result.passed(), "{:?}", result.findings);
    }

    #[test]
    fn ignores_public_helpers_outside_contractimpl_blocks() {
        let result = report(
            r#"
pub fn dangerous_helper() {}
#[contractimpl]
impl Example {
    pub fn get_state(env: Env) -> u32 { 0 }
}
"#,
        );
        assert!(result.passed());
    }

    #[test]
    fn skips_test_only_contract_fixtures() {
        let result = report(
            r#"
#[contractimpl]
impl Example {
    pub fn get_state(env: Env) -> u32 { 0 }
}
#[cfg(test)]
mod tests {
    #[contractimpl]
    impl Fixture {
        pub fn mutate(env: Env) {}
    }
}
"#,
        );
        assert!(result.passed());
    }

    #[test]
    fn comments_and_string_literals_do_not_satisfy_the_auth_check() {
        let result = report(
            r#"
#[contractimpl]
impl Example {
    pub fn mutate(env: Env) {
        // require_auth();
        let note = "require_owner(&caller)";
        env.storage().instance().set(&KEY, &note);
    }
}
"#,
        );
        assert_eq!(result.findings.len(), 1);
    }
}
