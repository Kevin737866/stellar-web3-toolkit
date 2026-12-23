//! Integration tests for structured errors on unsupported DID URL parameters (issue #341).

use serde_json::Value;
use stellar_did::{
    resolution_json, resolve_did_url_json, resolve_did_url_json_with_supported_params, DidDocument,
    DidUrl, DidUrlError, Service, ServiceEndpoint, DID_CORE_CONTEXT,
};

fn build_document() -> DidDocument {
    let endpoint = ServiceEndpoint::uri("https://hub.example.com").expect("valid endpoint");
    let service = Service::new("did:stellar:testnet:GABC#hub", "LinkedDomains", endpoint)
        .expect("valid service");
    let mut doc = DidDocument::new("did:stellar:testnet:GABC");
    doc.add_service(service).expect("valid add");
    doc
}

#[test]
fn did_url_resolution_workflow_accepts_supported_params_and_preserves_stable_output() {
    let doc = build_document();

    let resolved_bare = resolve_did_url_json("did:stellar:testnet:GABC", &doc)
        .expect("bare DID URL resolves");
    let resolved_with_params =
        resolve_did_url_json("did:stellar:testnet:GABC?service=hub&versionId=1", &doc)
            .expect("supported DID URL parameters resolve");

    let expected = resolution_json(&doc).expect("conformant resolution");
    assert_eq!(resolved_bare, expected);
    assert_eq!(resolved_with_params, expected);
}

#[test]
fn did_url_resolution_workflow_returns_structured_error_for_unsupported_parameters() {
    let doc = build_document();
    let before = resolution_json(&doc).expect("valid before");

    let err = resolve_did_url_json(
        "did:stellar:testnet:GABC?service=hub&transform-keys=jwks&hl=zQm123",
        &doc,
    )
    .expect_err("unsupported DID URL parameters must be rejected");

    assert_eq!(err.error_code(), "unsupportedDidUrlParameter");
    assert!(matches!(
        err,
        DidUrlError::UnsupportedParameters { ref unsupported, .. }
            if unsupported.len() == 2
                && unsupported[0].name == "transform-keys"
                && unsupported[1].name == "hl"
    ));

    let error_json = err.to_resolution_error_json();
    assert_eq!(
        error_json,
        err.to_resolution_error_json(),
        "resolver error envelope must be deterministic"
    );

    let parsed: Value = serde_json::from_str(&error_json).expect("valid error JSON");
    assert_eq!(parsed["@context"], DID_CORE_CONTEXT);
    assert_eq!(parsed["didDocument"], Value::Null);
    assert_eq!(parsed["didDocumentMetadata"], serde_json::json!({}));
    assert_eq!(
        parsed["didResolutionMetadata"]["error"],
        "unsupportedDidUrlParameter"
    );
    assert_eq!(
        parsed["didResolutionMetadata"]["details"]["unsupportedParameters"][0]["name"],
        "transform-keys"
    );
    assert_eq!(
        parsed["didResolutionMetadata"]["details"]["unsupportedParameters"][1]["name"],
        "hl"
    );

    // Document was never mutated.
    assert_eq!(resolution_json(&doc).expect("valid after"), before);
}

#[test]
fn custom_parameter_allowlist_and_malformed_url_errors() {
    let doc = build_document();

    let err = resolve_did_url_json_with_supported_params(
        "did:stellar:testnet:GABC?versionTime=2026-01-01T00:00:00Z",
        &doc,
        &["service"],
    )
    .expect_err("versionTime excluded from custom allowlist");
    assert_eq!(err.error_code(), "unsupportedDidUrlParameter");

    let dup = DidUrl::parse("did:stellar:testnet:GABC?service=hub&service=other")
        .expect_err("duplicate parameter must fail");
    assert_eq!(dup.error_code(), "invalidDidUrl");
}
