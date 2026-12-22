//! DID URL parsing and structured errors for unsupported parameters (issue #341).
//!
//! Per [W3C DID Core §3.2](https://www.w3.org/TR/did-core/#did-url-syntax), a
//! DID URL extends a bare DID with an optional path, query parameters, and
//! fragment:
//!
//! ```text
//! did-url = did path-abempty [ "?" query ] [ "#" fragment ]
//! ```
//!
//! Resolvers must not silently ignore unrecognized or unsupported DID URL
//! parameters or fall back to default resolution behavior. Instead, this module:
//!
//! * validates DID URL syntax and query parameter grammar explicitly;
//! * rejects duplicate parameters, empty/malformed parameters, and unsupported
//!   parameters with structured [`DidUrlError`] variants;
//! * renders deterministic W3C DID Resolution error envelopes via
//!   [`DidUrlError::to_resolution_error_value`] and
//!   [`DidUrlError::to_resolution_error_json`] with `didDocument: null` and
//!   structured `didResolutionMetadata` details;
//! * preserves existing behavior for callers that use bare DIDs or the
//!   existing [`crate::conformance`] and [`crate::service`] APIs.
//!
//! # Supported Parameters
//!
//! By default, [`SUPPORTED_DID_URL_PARAMETERS`] accepts the standard W3C DID
//! Core parameters `service`, `relativeRef`, `versionId`, and `versionTime`.
//! Callers with a narrower or custom parameter set can use
//! [`DidUrl::parse_with_supported_params`].

use crate::conformance::{resolution_json, DID_CORE_CONTEXT};
use crate::service::DidDocument;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Default W3C DID Core URL parameters accepted by [`DidUrl::parse`].
pub const SUPPORTED_DID_URL_PARAMETERS: &[&str] =
    &["relativeRef", "service", "versionId", "versionTime"];

/// Structured detail for a single unsupported DID URL parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedParameterDetail {
    /// The unrecognized or unsupported parameter name.
    pub name: String,
    /// The raw value supplied for the parameter, if `=value` was present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Structured errors returned when parsing or resolving a DID URL (issue #341).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum DidUrlError {
    /// The input is not a syntactically valid DID URL.
    #[error("malformed DID URL `{input}`: {reason}")]
    MalformedDidUrl { input: String, reason: String },

    /// A query parameter segment violates DID URL parameter syntax.
    #[error("malformed DID URL parameter `{raw_parameter}` in `{input}`: {reason}")]
    MalformedParameter {
        input: String,
        raw_parameter: String,
        reason: String,
    },

    /// The same DID URL parameter name appears more than once.
    #[error("duplicate DID URL parameter `{parameter}` in `{input}`")]
    DuplicateParameter { input: String, parameter: String },

    /// One or more DID URL parameters are not supported by the resolver.
    #[error(
        "unsupported DID URL parameter(s) [{}] in `{input}` (supported: [{}])",
        format_unsupported_names(.unsupported),
        .supported_parameters.join(", ")
    )]
    UnsupportedParameters {
        input: String,
        unsupported: Vec<UnsupportedParameterDetail>,
        supported_parameters: Vec<String>,
    },

    /// A supported DID URL parameter carried an invalid or empty value.
    #[error("invalid value `{value}` for DID URL parameter `{parameter}` in `{input}`: {reason}")]
    InvalidParameterValue {
        input: String,
        parameter: String,
        value: String,
        reason: String,
    },

    /// Caller-supplied supported parameter configuration is invalid.
    #[error("invalid supported parameter configuration `{parameter}`: {reason}")]
    InvalidSupportedParameterConfig { parameter: String, reason: String },

    /// The DID in the URL does not match the target document's `id`.
    #[error("DID URL subject `{requested_did}` does not match document `{document_did}`")]
    DidMismatch {
        requested_did: String,
        document_did: String,
    },

    /// The `service` parameter referenced a service ID not present in the document.
    #[error("service `{service_id}` not found in DID document `{did}`")]
    ServiceNotFound { did: String, service_id: String },
}

fn format_unsupported_names(items: &[UnsupportedParameterDetail]) -> String {
    items
        .iter()
        .map(|item| item.name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

impl DidUrlError {
    /// Stable W3C DID Resolution error code string for `didResolutionMetadata.error`.
    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::UnsupportedParameters { .. } => "unsupportedDidUrlParameter",
            Self::DidMismatch { .. } | Self::ServiceNotFound { .. } => "notFound",
            Self::MalformedDidUrl { .. }
            | Self::MalformedParameter { .. }
            | Self::DuplicateParameter { .. }
            | Self::InvalidParameterValue { .. }
            | Self::InvalidSupportedParameterConfig { .. } => "invalidDidUrl",
        }
    }

    /// Build a deterministic W3C DID Resolution error envelope as a JSON value.
    ///
    /// Always sets `didDocument` to `null` and `didDocumentMetadata` to `{}` so
    /// failed resolution never emits a partial DID document.
    #[must_use]
    pub fn to_resolution_error_value(&self) -> Value {
        let mut details = Map::new();
        details.insert("code".to_string(), Value::String(self.error_code().to_string()));
        match self {
            Self::MalformedDidUrl { input, reason } => {
                details.insert("input".to_string(), Value::String(input.clone()));
                details.insert("reason".to_string(), Value::String(reason.clone()));
            }
            Self::MalformedParameter {
                input,
                raw_parameter,
                reason,
            } => {
                details.insert("input".to_string(), Value::String(input.clone()));
                details.insert(
                    "rawParameter".to_string(),
                    Value::String(raw_parameter.clone()),
                );
                details.insert("reason".to_string(), Value::String(reason.clone()));
            }
            Self::DuplicateParameter { input, parameter } => {
                details.insert("input".to_string(), Value::String(input.clone()));
                details.insert("parameter".to_string(), Value::String(parameter.clone()));
            }
            Self::UnsupportedParameters {
                input,
                unsupported,
                supported_parameters,
            } => {
                details.insert("input".to_string(), Value::String(input.clone()));
                details.insert(
                    "supportedParameters".to_string(),
                    Value::Array(
                        supported_parameters
                            .iter()
                            .cloned()
                            .map(Value::String)
                            .collect(),
                    ),
                );
                details.insert(
                    "unsupportedParameters".to_string(),
                    Value::Array(
                        unsupported
                            .iter()
                            .map(|item| {
                                let mut entry = Map::new();
                                entry.insert("name".to_string(), Value::String(item.name.clone()));
                                if let Some(val) = &item.value {
                                    entry.insert("value".to_string(), Value::String(val.clone()));
                                }
                                Value::Object(entry)
                            })
                            .collect(),
                    ),
                );
            }
            Self::InvalidParameterValue {
                input,
                parameter,
                value,
                reason,
            } => {
                details.insert("input".to_string(), Value::String(input.clone()));
                details.insert("parameter".to_string(), Value::String(parameter.clone()));
                details.insert("reason".to_string(), Value::String(reason.clone()));
                details.insert("value".to_string(), Value::String(value.clone()));
            }
            Self::InvalidSupportedParameterConfig { parameter, reason } => {
                details.insert("parameter".to_string(), Value::String(parameter.clone()));
                details.insert("reason".to_string(), Value::String(reason.clone()));
            }
            Self::DidMismatch {
                requested_did,
                document_did,
            } => {
                details.insert(
                    "documentDid".to_string(),
                    Value::String(document_did.clone()),
                );
                details.insert(
                    "requestedDid".to_string(),
                    Value::String(requested_did.clone()),
                );
            }
            Self::ServiceNotFound { did, service_id } => {
                details.insert("did".to_string(), Value::String(did.clone()));
                details.insert("serviceId".to_string(), Value::String(service_id.clone()));
            }
        }

        let mut resolution_metadata = Map::new();
        resolution_metadata.insert("details".to_string(), Value::Object(details));
        resolution_metadata.insert(
            "error".to_string(),
            Value::String(self.error_code().to_string()),
        );
        resolution_metadata.insert("errorMessage".to_string(), Value::String(self.to_string()));

        let mut root = Map::new();
        root.insert(
            "@context".to_string(),
            Value::String(DID_CORE_CONTEXT.to_string()),
        );
        root.insert("didDocument".to_string(), Value::Null);
        root.insert("didDocumentMetadata".to_string(), Value::Object(Map::new()));
        root.insert(
            "didResolutionMetadata".to_string(),
            Value::Object(resolution_metadata),
        );
        Value::Object(root)
    }

    /// Serialize the W3C DID Resolution error envelope as compact, deterministic JSON.
    #[must_use]
    pub fn to_resolution_error_json(&self) -> String {
        serde_json::to_string(&self.to_resolution_error_value())
            .expect("DidUrlError JSON value is always serializable")
    }
}

/// Parsed, validated W3C DID URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidUrl {
    /// Base DID (`did:<method>:<method-specific-id>`).
    pub did: String,
    /// DID method name (e.g. `"stellar"`).
    pub method: String,
    /// Method-specific identifier (e.g. `"testnet:GABC"`).
    pub method_specific_id: String,
    /// Optional path component beginning with `/` (e.g. `"/path/to/resource"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Validated, supported DID URL query parameters in deterministic key order.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    /// Optional fragment component (without leading `#`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment: Option<String>,
}

impl DidUrl {
    /// Parse and validate a DID URL against [`SUPPORTED_DID_URL_PARAMETERS`].
    ///
    /// # Errors
    ///
    /// Returns a structured [`DidUrlError`] if the DID URL is malformed,
    /// contains malformed or duplicate parameters, carries invalid parameter
    /// values, or specifies any unsupported DID URL parameter.
    pub fn parse(input: &str) -> Result<Self, DidUrlError> {
        Self::parse_with_supported_params(input, SUPPORTED_DID_URL_PARAMETERS)
    }

    /// Parse and validate a DID URL against an explicit list of supported
    /// parameter names.
    ///
    /// # Errors
    ///
    /// Returns [`DidUrlError::InvalidSupportedParameterConfig`] if `supported`
    /// contains an empty or syntactically invalid parameter name, or the
    /// relevant [`DidUrlError`] variant for malformed/unsupported inputs.
    pub fn parse_with_supported_params(
        input: &str,
        supported: &[&str],
    ) -> Result<Self, DidUrlError> {
        let mut allowed = BTreeSet::new();
        for &param in supported {
            if param.is_empty() || !is_valid_param_name(param) {
                return Err(DidUrlError::InvalidSupportedParameterConfig {
                    parameter: param.to_string(),
                    reason: "supported parameter name must be non-empty and match DID Core param-name syntax".to_string(),
                });
            }
            allowed.insert(param.to_string());
        }

        if input.is_empty() {
            return Err(DidUrlError::MalformedDidUrl {
                input: input.to_string(),
                reason: "DID URL must not be empty".to_string(),
            });
        }
        if input.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(DidUrlError::MalformedDidUrl {
                input: input.to_string(),
                reason: "DID URL must not contain whitespace or control characters".to_string(),
            });
        }

        // Split fragment (`#...`) first.
        let (before_fragment, fragment) = match input.split_once('#') {
            Some((head, frag)) => {
                if frag.is_empty() {
                    return Err(DidUrlError::MalformedDidUrl {
                        input: input.to_string(),
                        reason: "fragment after `#` must not be empty".to_string(),
                    });
                }
                if frag.contains('#') {
                    return Err(DidUrlError::MalformedDidUrl {
                        input: input.to_string(),
                        reason: "DID URL must not contain multiple `#` delimiters".to_string(),
                    });
                }
                (head, Some(frag.to_string()))
            }
            None => (input, None),
        };

        // Split query (`?...`) next.
        let (before_query, query) = match before_fragment.split_once('?') {
            Some((head, q)) => (head, Some(q)),
            None => (before_fragment, None),
        };

        // Split optional path (`/...`) from the base DID.
        let (did_part, path) = match before_query.find('/') {
            Some(idx) => (&before_query[..idx], Some(before_query[idx..].to_string())),
            None => (before_query, None),
        };

        let (method, method_specific_id) = parse_did_core(did_part, input)?;

        let mut params = BTreeMap::new();
        let mut unsupported = Vec::new();
        let mut seen_names = BTreeSet::new();

        if let Some(raw_query) = query {
            if raw_query.is_empty() {
                return Err(DidUrlError::MalformedParameter {
                    input: input.to_string(),
                    raw_parameter: String::new(),
                    reason: "query string after `?` must not be empty".to_string(),
                });
            }

            for segment in raw_query.split('&') {
                if segment.is_empty() {
                    return Err(DidUrlError::MalformedParameter {
                        input: input.to_string(),
                        raw_parameter: segment.to_string(),
                        reason: "empty parameter segment in query string".to_string(),
                    });
                }

                let (name, value) = match segment.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (segment, None),
                };

                if name.is_empty() {
                    return Err(DidUrlError::MalformedParameter {
                        input: input.to_string(),
                        raw_parameter: segment.to_string(),
                        reason: "parameter name must not be empty".to_string(),
                    });
                }
                if !is_valid_param_name(name) {
                    return Err(DidUrlError::MalformedParameter {
                        input: input.to_string(),
                        raw_parameter: segment.to_string(),
                        reason: format!(
                            "parameter name `{name}` contains characters outside DID Core param-name syntax"
                        ),
                    });
                }
                if let Some(val) = value {
                    if !is_valid_param_value(val) {
                        return Err(DidUrlError::MalformedParameter {
                            input: input.to_string(),
                            raw_parameter: segment.to_string(),
                            reason: format!(
                                "parameter value `{val}` contains invalid percent-encoding or disallowed characters"
                            ),
                        });
                    }
                }
                if !seen_names.insert(name.to_string()) {
                    return Err(DidUrlError::DuplicateParameter {
                        input: input.to_string(),
                        parameter: name.to_string(),
                    });
                }

                if !allowed.contains(name) {
                    unsupported.push(UnsupportedParameterDetail {
                        name: name.to_string(),
                        value: value.map(ToOwned::to_owned),
                    });
                    continue;
                }

                let val = value.unwrap_or("");
                if val.is_empty() {
                    return Err(DidUrlError::InvalidParameterValue {
                        input: input.to_string(),
                        parameter: name.to_string(),
                        value: val.to_string(),
                        reason: format!("parameter `{name}` requires a non-empty value"),
                    });
                }
                params.insert(name.to_string(), val.to_string());
            }
        }

        if !unsupported.is_empty() {
            return Err(DidUrlError::UnsupportedParameters {
                input: input.to_string(),
                unsupported,
                supported_parameters: allowed.into_iter().collect(),
            });
        }

        Ok(Self {
            did: did_part.to_string(),
            method,
            method_specific_id,
            path,
            params,
            fragment,
        })
    }

    /// Look up a validated query parameter by name.
    #[must_use]
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name).map(String::as_str)
    }

    /// Returns `true` when the DID URL carried one or more query parameters.
    #[must_use]
    pub fn has_params(&self) -> bool {
        !self.params.is_empty()
    }
}

/// Resolve a DID URL against `doc` and emit stable DID Core resolution JSON.
///
/// Validates all DID URL parameters first, returning a structured [`DidUrlError`]
/// (convertible to a W3C DID Resolution error JSON envelope via
/// [`DidUrlError::to_resolution_error_json`]) without mutating `doc`.
///
/// # Errors
///
/// Returns [`DidUrlError`] on malformed DID URLs, unsupported parameters,
/// mismatched DID subjects, missing referenced services, or non-conformant
/// documents.
pub fn resolve_did_url_json(did_url: &str, doc: &DidDocument) -> Result<String, DidUrlError> {
    resolve_did_url_json_with_supported_params(did_url, doc, SUPPORTED_DID_URL_PARAMETERS)
}

/// Variant of [`resolve_did_url_json`] that validates parameters against an
/// explicit `supported` allowlist.
pub fn resolve_did_url_json_with_supported_params(
    did_url: &str,
    doc: &DidDocument,
    supported: &[&str],
) -> Result<String, DidUrlError> {
    let parsed = DidUrl::parse_with_supported_params(did_url, supported)?;
    if parsed.did != doc.id {
        return Err(DidUrlError::DidMismatch {
            requested_did: parsed.did,
            document_did: doc.id.clone(),
        });
    }

    if let Some(service_param) = parsed.param("service") {
        let matched = doc.service.iter().any(|svc| {
            svc.id == service_param
                || svc.id == format!("{}#{service_param}", doc.id)
                || svc.id == format!("#{service_param}")
        });
        if !matched {
            return Err(DidUrlError::ServiceNotFound {
                did: doc.id.clone(),
                service_id: service_param.to_string(),
            });
        }
    }

    resolution_json(doc).map_err(|e| DidUrlError::MalformedDidUrl {
        input: did_url.to_string(),
        reason: e.to_string(),
    })
}

fn parse_did_core(did_part: &str, full_input: &str) -> Result<(String, String), DidUrlError> {
    let Some(rest) = did_part.strip_prefix("did:") else {
        return Err(DidUrlError::MalformedDidUrl {
            input: full_input.to_string(),
            reason: "DID URL must start with `did:`".to_string(),
        });
    };
    let Some((method, method_specific_id)) = rest.split_once(':') else {
        return Err(DidUrlError::MalformedDidUrl {
            input: full_input.to_string(),
            reason: "DID must have format `did:<method>:<method-specific-id>`".to_string(),
        });
    };
    if method.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(DidUrlError::MalformedDidUrl {
            input: full_input.to_string(),
            reason: format!("invalid DID method `{method}`"),
        });
    }
    if method_specific_id.is_empty()
        || method_specific_id.split(':').any(str::is_empty)
    {
        return Err(DidUrlError::MalformedDidUrl {
            input: full_input.to_string(),
            reason: "method-specific identifier must be non-empty with no empty segments"
                .to_string(),
        });
    }
    Ok((method.to_string(), method_specific_id.to_string()))
}

/// Validates DID Core `param-name = 1*param-char` where
/// `param-char = ALPHA / DIGIT / "." / "-" / "_" / ":" / pct-encoded`.
fn is_valid_param_name(name: &str) -> bool {
    !name.is_empty() && is_valid_param_chars(name, false)
}

/// Validates DID Core `param-value = *param-char` (also allowing `/` for `relativeRef`).
fn is_valid_param_value(value: &str) -> bool {
    is_valid_param_chars(value, true)
}

fn is_valid_param_chars(input: &str, allow_slash: bool) -> bool {
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
            continue;
        }
        let ok = b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'-' | b'_' | b':')
            || (allow_slash && b == b'/');
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::{Service, ServiceEndpoint};

    fn sample_doc() -> DidDocument {
        let ep = ServiceEndpoint::uri("https://hub.example.com").expect("valid endpoint");
        let svc = Service::new("did:stellar:testnet:GABC#hub", "LinkedDomains", ep)
            .expect("valid service");
        let mut doc = DidDocument::new("did:stellar:testnet:GABC");
        doc.add_service(svc).expect("valid add");
        doc
    }

    // ── Normal cases ─────────────────────────────────────────────────────────

    #[test]
    fn parses_bare_did_and_supported_parameters() {
        let bare = DidUrl::parse("did:stellar:testnet:GABC").expect("valid bare DID");
        assert_eq!(bare.did, "did:stellar:testnet:GABC");
        assert_eq!(bare.method, "stellar");
        assert_eq!(bare.method_specific_id, "testnet:GABC");
        assert!(!bare.has_params());
        assert_eq!(bare.path, None);
        assert_eq!(bare.fragment, None);

        let full = DidUrl::parse(
            "did:stellar:testnet:GABC/docs?service=hub&versionId=3&relativeRef=/v1/profile#key-1",
        )
        .expect("valid DID URL with supported params");
        assert_eq!(full.path.as_deref(), Some("/docs"));
        assert_eq!(full.param("service"), Some("hub"));
        assert_eq!(full.param("versionId"), Some("3"));
        assert_eq!(full.param("relativeRef"), Some("/v1/profile"));
        assert_eq!(full.fragment.as_deref(), Some("key-1"));
    }

    // ── Boundary cases ───────────────────────────────────────────────────────

    #[test]
    fn custom_empty_supported_list_rejects_any_parameter_but_allows_bare_did() {
        let bare = DidUrl::parse_with_supported_params("did:stellar:testnet:GABC", &[])
            .expect("bare DID has no parameters");
        assert!(!bare.has_params());

        let err =
            DidUrl::parse_with_supported_params("did:stellar:testnet:GABC?versionId=1", &[])
                .expect_err("versionId is not in empty allowlist");
        assert_eq!(err.error_code(), "unsupportedDidUrlParameter");
        assert!(matches!(
            err,
            DidUrlError::UnsupportedParameters {
                ref unsupported,
                ref supported_parameters,
                ..
            } if unsupported.len() == 1
                && unsupported[0].name == "versionId"
                && supported_parameters.is_empty()
        ));
    }

    #[test]
    fn percent_encoded_supported_parameter_values_are_accepted() {
        let parsed =
            DidUrl::parse("did:stellar:testnet:GABC?versionTime=2026-01-01T00%3A00%3A00Z")
                .expect("valid percent-encoded value");
        assert_eq!(parsed.param("versionTime"), Some("2026-01-01T00%3A00%3A00Z"));
    }

    // ── Failure cases ────────────────────────────────────────────────────────

    #[test]
    fn unsupported_parameters_return_structured_error_and_stable_resolution_json() {
        let input = "did:stellar:testnet:GABC?hl=zQmHash&stellar:custom=foo&versionId=2";
        let err = DidUrl::parse(input).expect_err("unsupported params must fail");

        assert_eq!(err.error_code(), "unsupportedDidUrlParameter");
        match &err {
            DidUrlError::UnsupportedParameters {
                unsupported,
                supported_parameters,
                ..
            } => {
                assert_eq!(
                    unsupported,
                    &vec![
                        UnsupportedParameterDetail {
                            name: "hl".to_string(),
                            value: Some("zQmHash".to_string()),
                        },
                        UnsupportedParameterDetail {
                            name: "stellar:custom".to_string(),
                            value: Some("foo".to_string()),
                        },
                    ]
                );
                assert_eq!(
                    supported_parameters,
                    &vec![
                        "relativeRef".to_string(),
                        "service".to_string(),
                        "versionId".to_string(),
                        "versionTime".to_string(),
                    ]
                );
            }
            other => panic!("expected UnsupportedParameters, got {other:?}"),
        }

        let json_a = err.to_resolution_error_json();
        let json_b = err.to_resolution_error_json();
        assert_eq!(json_a, json_b, "error JSON must be byte-for-byte stable");

        let parsed: Value = serde_json::from_str(&json_a).expect("valid JSON");
        assert_eq!(parsed["@context"], DID_CORE_CONTEXT);
        assert_eq!(parsed["didDocument"], Value::Null);
        assert_eq!(
            parsed["didResolutionMetadata"]["error"],
            "unsupportedDidUrlParameter"
        );
        assert_eq!(
            parsed["didResolutionMetadata"]["details"]["unsupportedParameters"][0]["name"],
            "hl"
        );
    }

    #[test]
    fn rejects_malformed_duplicate_and_empty_value_parameters() {
        assert!(matches!(
            DidUrl::parse("did:stellar:testnet:GABC?"),
            Err(DidUrlError::MalformedParameter { .. })
        ));
        assert!(matches!(
            DidUrl::parse("did:stellar:testnet:GABC?=value"),
            Err(DidUrlError::MalformedParameter { .. })
        ));
        assert!(matches!(
            DidUrl::parse("did:stellar:testnet:GABC?versionId=1&&service=hub"),
            Err(DidUrlError::MalformedParameter { .. })
        ));
        assert!(matches!(
            DidUrl::parse("did:stellar:testnet:GABC?versionId=1&versionId=2"),
            Err(DidUrlError::DuplicateParameter { ref parameter, .. }) if parameter == "versionId"
        ));
        assert!(matches!(
            DidUrl::parse("did:stellar:testnet:GABC?versionId="),
            Err(DidUrlError::InvalidParameterValue { ref parameter, .. }) if parameter == "versionId"
        ));
        assert!(matches!(
            DidUrl::parse("did:stellar:testnet:GABC?versionId=%ZZ"),
            Err(DidUrlError::MalformedParameter { .. })
        ));
    }

    #[test]
    fn rejects_malformed_dids_and_invalid_supported_config() {
        for bad in [
            "",
            "https://example.com",
            "did:STELLAR:GABC",
            "did:stellar:",
            "did:stellar:testnet:GABC#",
            "did:stellar:testnet:GABC?service=hub with space",
        ] {
            assert!(
                matches!(DidUrl::parse(bad), Err(DidUrlError::MalformedDidUrl { .. })),
                "expected MalformedDidUrl for `{bad}`"
            );
        }

        assert!(matches!(
            DidUrl::parse_with_supported_params("did:stellar:testnet:GABC", &[""]),
            Err(DidUrlError::InvalidSupportedParameterConfig { .. })
        ));
    }

    #[test]
    fn resolve_did_url_json_validates_params_and_service_without_mutating_doc() {
        let doc = sample_doc();
        let ok = resolve_did_url_json("did:stellar:testnet:GABC?service=hub", &doc)
            .expect("supported service resolves");
        assert!(ok.contains("did:stellar:testnet:GABC#hub"));

        let unsupported = resolve_did_url_json("did:stellar:testnet:GABC?unknown=1", &doc)
            .expect_err("unsupported param must fail");
        assert_eq!(unsupported.error_code(), "unsupportedDidUrlParameter");

        let missing_svc = resolve_did_url_json("did:stellar:testnet:GABC?service=missing", &doc)
            .expect_err("unknown service must fail");
        assert_eq!(missing_svc.error_code(), "notFound");
    }
}
