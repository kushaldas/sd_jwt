//! Simple example demonstrating the RFC 9901 compliant SD-JWT API
//!
//! This example shows:
//! 1. Issuer creates an SD-JWT with selectively disclosable claims
//! 2. Holder creates a presentation with selected disclosures
//! 3. Verifier verifies the presentation

use sd_jwt::{
    holder::HolderSdJwt,
    issuer::issue_sd_jwt,
    types::SdJwtConfig,
    verifier::verify_sd_jwt,
};
use serde_json::json;

fn main() {
    println!("=== SD-JWT Simple Example (RFC 9901) ===\n");

    // User claims - some will be selectively disclosable
    let user_claims = json!({
        "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
        "given_name": "John",
        "family_name": "Doe",
        "email": "johndoe@example.com",
        "phone_number": "+1-202-555-0101",
        "address": {
            "street_address": "123 Main St",
            "locality": "Anytown",
            "region": "Anystate",
            "country": "US",
        },
        "birthdate": "1940-01-01",
    });

    // Claims to make selectively disclosable
    let sd_claims = ["given_name", "family_name", "email", "phone_number", "birthdate", "address"];

    let issuer_url = "https://example.com/issuer";

    // Read the PEM files for keys
    let issuer_key = std::fs::read("./issuer.pem").unwrap();

    // === ISSUER: Create the SD-JWT ===
    println!("--- Step 1: Issuer creates SD-JWT ---\n");

    let issued = issue_sd_jwt(
        &issuer_key,
        issuer_url,
        user_claims,
        &sd_claims,
        &SdJwtConfig::default(),
        None,  // No holder key binding
        Some(1893456000),  // Expiration
    )
    .unwrap();

    println!("Created SD-JWT with {} disclosures:", issued.disclosures.len());
    for disclosure in &issued.disclosures {
        if let Some(ref name) = disclosure.claim_name {
            println!("  - {}: {}", name, disclosure.claim_value);
        }
    }
    println!("\nSerialized SD-JWT:\n{}\n", issued.serialized);

    // === HOLDER: Create a presentation ===
    println!("--- Step 2: Holder creates presentation ---\n");

    // Holder parses the received SD-JWT
    let holder_jwt = HolderSdJwt::parse(&issued.serialized).unwrap();

    // Holder decides which claims to disclose
    let claims_to_disclose = ["given_name", "family_name"];
    println!("Disclosing only: {:?}\n", claims_to_disclose);

    let presentation = holder_jwt.create_presentation(&claims_to_disclose).unwrap();
    let presentation_serialized = presentation.serialize();

    println!(
        "Presentation has {} disclosures (out of {} available)",
        presentation.disclosures.len(),
        holder_jwt.sd_jwt.disclosures.len()
    );
    println!("\nSerialized presentation:\n{}\n", presentation_serialized);

    // === VERIFIER: Verify the presentation ===
    println!("--- Step 3: Verifier verifies presentation ---\n");

    let verified = verify_sd_jwt(
        &presentation_serialized,
        &issuer_key,
        issuer_url,
    )
    .unwrap();

    println!("Verification successful!\n");
    println!("Verified claims:");
    println!("{}", serde_json::to_string_pretty(&verified).unwrap());

    // Show what was disclosed vs hidden
    println!("\n--- Summary ---");
    println!("✓ Disclosed: sub, given_name, family_name");
    println!("✗ Hidden: email, phone_number, birthdate, address (not in presentation)");

    assert!(verified.get("given_name").is_some());
    assert!(verified.get("family_name").is_some());
    assert!(verified.get("address").is_none());
    assert!(verified.get("email").is_none());
    assert!(verified.get("phone_number").is_none());
    assert!(verified.get("birthdate").is_none());

    println!("\n=== Example completed successfully! ===");
}
