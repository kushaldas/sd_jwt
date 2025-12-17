//! Cross-language interoperability tests between Python and Rust SD-JWT implementations
//!
//! These tests verify that SD-JWTs created in one language can be verified in the other,
//! ensuring RFC 9901 compliance across implementations.

use sd_jwt::{
    holder::HolderSdJwt,
    issuer::issue_sd_jwt,
    types::SdJwtConfig,
    verifier::verify_sd_jwt,
};
use serde_json::{json, Value};
use std::process::Command;

/// Path to Python in the virtualenv
const PYTHON: &str = ".venv/bin/python3";

/// Helper to get the issuer key
fn get_issuer_key() -> Vec<u8> {
    std::fs::read("./issuer.pem").expect("Need issuer.pem for tests")
}

/// Test: Python creates SD-JWT, Rust verifies it
///
/// This test verifies that an SD-JWT created by the Python sd-jwt library
/// can be correctly verified by the Rust implementation.
#[test]
fn test_py_rust_interop() {
    // Run Python script to create SD-JWT
    let output = Command::new(PYTHON)
        .arg("tests/helpers/create_sd_jwt.py")
        .output()
        .expect("Failed to execute Python script");

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("Python script failed: {}", stderr);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.trim().lines().collect();
    
    // Parse the output: first line is the SD-JWT, second line is expected claims JSON
    assert!(lines.len() >= 2, "Expected at least 2 lines of output from Python script");
    
    let sd_jwt_serialized = lines[0].trim();
    let expected_claims: Value = serde_json::from_str(lines[1].trim())
        .expect("Failed to parse expected claims JSON");

    println!("Received SD-JWT from Python (truncated): {}...", &sd_jwt_serialized[..100.min(sd_jwt_serialized.len())]);

    // Parse the SD-JWT in Rust
    let holder_jwt = HolderSdJwt::parse(sd_jwt_serialized)
        .expect("Failed to parse SD-JWT from Python");

    println!("Parsed {} disclosures from Python SD-JWT", holder_jwt.sd_jwt.disclosures.len());

    // Get available claims
    let disclosable = holder_jwt.disclosable_claims();
    println!("Disclosable claims: {:?}", disclosable);

    // Create presentation with all disclosures
    let presentation = holder_jwt
        .create_presentation(&disclosable.iter().map(|s| s.as_str()).collect::<Vec<_>>())
        .expect("Failed to create presentation");

    // Verify in Rust
    let issuer_key = get_issuer_key();
    let verified = verify_sd_jwt(
        &presentation.serialize(),
        &issuer_key,
        "https://example.com/issuer",
    )
    .expect("Failed to verify SD-JWT from Python");

    println!("Verified claims: {}", serde_json::to_string_pretty(&verified).unwrap());

    // Check expected claims are present
    if let Some(expected_sub) = expected_claims.get("sub") {
        assert_eq!(verified.get("sub"), Some(expected_sub), "sub claim mismatch");
    }
    if let Some(expected_name) = expected_claims.get("given_name") {
        assert_eq!(verified.get("given_name"), Some(expected_name), "given_name claim mismatch");
    }
    if let Some(expected_family) = expected_claims.get("family_name") {
        assert_eq!(verified.get("family_name"), Some(expected_family), "family_name claim mismatch");
    }

    println!("✓ Python -> Rust interop test passed!");
}

/// Test: Rust creates SD-JWT, Python verifies it
///
/// This test verifies that an SD-JWT created by the Rust implementation
/// can be correctly verified by the Python sd-jwt library.
#[test]
fn test_rust_py_interop() {
    let issuer_key = get_issuer_key();

    // Create SD-JWT in Rust
    let claims = json!({
        "sub": "rust_user_123",
        "given_name": "Alice",
        "family_name": "Smith",
        "email": "alice@example.com",
        "birthdate": "1985-06-15"
    });

    let sd_claims = ["given_name", "family_name", "email", "birthdate"];

    let issued = issue_sd_jwt(
        &issuer_key,
        "https://example.com/issuer",
        claims.clone(),
        &sd_claims,
        &SdJwtConfig::default(),
        None,
        Some(1893456000), // Far future expiration
    )
    .expect("Failed to create SD-JWT in Rust");

    // Create presentation with selected disclosures
    let holder_jwt = HolderSdJwt::parse(&issued.serialized)
        .expect("Failed to parse own SD-JWT");

    // Disclose given_name and family_name only
    let presentation = holder_jwt
        .create_presentation(&["given_name", "family_name"])
        .expect("Failed to create presentation");

    let presentation_serialized = presentation.serialize();

    println!("Created SD-JWT in Rust (truncated): {}...", &presentation_serialized[..100.min(presentation_serialized.len())]);

    // Pass to Python for verification
    let output = Command::new(PYTHON)
        .arg("tests/helpers/verify_sd_jwt.py")
        .arg(&presentation_serialized)
        .output()
        .expect("Failed to execute Python verification script");

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("Python verification failed: {}", stderr);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let verified: Value = serde_json::from_str(stdout.trim())
        .expect("Failed to parse verified claims from Python");

    println!("Python verified claims: {}", serde_json::to_string_pretty(&verified).unwrap());

    // Check that Python correctly verified the disclosed claims
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("rust_user_123"), "sub mismatch");
    assert_eq!(verified.get("given_name").and_then(|v| v.as_str()), Some("Alice"), "given_name mismatch");
    assert_eq!(verified.get("family_name").and_then(|v| v.as_str()), Some("Smith"), "family_name mismatch");

    // Email and birthdate should NOT be present (not disclosed)
    assert!(verified.get("email").is_none(), "email should not be disclosed");
    assert!(verified.get("birthdate").is_none(), "birthdate should not be disclosed");

    println!("✓ Rust -> Python interop test passed!");
}

/// Test: Full round-trip Python -> Rust -> Python
///
/// Python creates, Rust processes and re-presents, Python verifies
#[test]
fn test_full_roundtrip() {
    // Step 1: Python creates SD-JWT
    let output = Command::new(PYTHON)
        .arg("tests/helpers/create_sd_jwt.py")
        .output()
        .expect("Failed to execute Python script");

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("Python script failed: {}", stderr);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.trim().lines().collect();
    let sd_jwt_from_python = lines[0].trim();

    println!("Step 1: Python created SD-JWT");

    // Step 2: Rust parses and creates a new presentation (selecting subset of claims)
    let holder_jwt = HolderSdJwt::parse(sd_jwt_from_python)
        .expect("Failed to parse SD-JWT from Python");

    // Only disclose given_name
    let presentation = holder_jwt
        .create_presentation(&["given_name"])
        .expect("Failed to create presentation in Rust");

    let rust_presentation = presentation.serialize();
    println!("Step 2: Rust created presentation with only given_name");

    // Step 3: Python verifies the Rust-modified presentation
    let output = Command::new(PYTHON)
        .arg("tests/helpers/verify_sd_jwt.py")
        .arg(&rust_presentation)
        .output()
        .expect("Failed to execute Python verification script");

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("Python verification failed: {}", stderr);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let verified: Value = serde_json::from_str(stdout.trim())
        .expect("Failed to parse verified claims from Python");

    println!("Step 3: Python verified: {}", serde_json::to_string_pretty(&verified).unwrap());

    // given_name should be present
    assert_eq!(verified.get("given_name").and_then(|v| v.as_str()), Some("John"));
    
    // family_name should NOT be present (not disclosed in Rust presentation)
    assert!(verified.get("family_name").is_none(), "family_name should not be in limited presentation");

    println!("✓ Full round-trip test passed!");
}
