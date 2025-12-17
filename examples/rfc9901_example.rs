//! Example demonstrating the RFC 9901 compliant SD-JWT API
//!
//! This example shows the complete flow:
//! 1. Issuer creates an SD-JWT with selectively disclosable claims
//! 2. Holder receives the SD-JWT and creates a presentation with selected disclosures
//! 3. Verifier validates the presentation

use sd_jwt::{
    holder::HolderSdJwt,
    issuer::issue_sd_jwt,
    types::SdJwtConfig,
    verifier::verify_sd_jwt,
};
use serde_json::json;

fn main() {
    println!("=== SD-JWT RFC 9901 Example ===\n");

    // Read the PEM files for keys
    let issuer_key = std::fs::read("./issuer.pem").expect("Need issuer.pem");
    let _holder_key = std::fs::read("./holder.pem").expect("Need holder.pem");

    // === ISSUER: Create the SD-JWT ===
    println!("--- ISSUER: Creating SD-JWT ---\n");

    let user_claims = json!({
        "sub": "user_42",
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
        "birthdate": "1990-01-01",
    });

    // Claims to make selectively disclosable
    let sd_claims = ["given_name", "family_name", "email", "phone_number", "birthdate"];

    let config = SdJwtConfig {
        add_decoy_digests: true,
        decoy_count: 2,
        ..Default::default()
    };

    let issued = issue_sd_jwt(
        &issuer_key,
        "https://example.com/issuer",
        user_claims,
        &sd_claims,
        &config,
        None, // No holder key binding for this example
        Some(1893456000), // exp: Jan 1, 2030
    )
    .expect("Failed to create SD-JWT");

    println!("Created SD-JWT with {} disclosures", issued.disclosures.len());
    println!("\nDisclosures:");
    for (i, d) in issued.disclosures.iter().enumerate() {
        if let Some(ref name) = d.claim_name {
            println!("  {}: {} = {}", i + 1, name, d.claim_value);
        }
    }

    println!("\nSerialized SD-JWT (truncated):");
    let serialized = &issued.serialized;
    if serialized.len() > 200 {
        println!("  {}...", &serialized[..200]);
    } else {
        println!("  {}", serialized);
    }

    // === HOLDER: Create a presentation ===
    println!("\n--- HOLDER: Creating Presentation ---\n");

    // Holder parses the received SD-JWT
    let holder_jwt = HolderSdJwt::parse(&issued.serialized).expect("Failed to parse SD-JWT");

    println!("Available claims to disclose: {:?}", holder_jwt.disclosable_claims());

    // Holder decides to only disclose given_name and family_name
    let claims_to_disclose = ["given_name", "family_name"];
    println!("\nDisclosing only: {:?}", claims_to_disclose);

    let presentation = holder_jwt
        .create_presentation(&claims_to_disclose)
        .expect("Failed to create presentation");

    println!(
        "\nPresentation has {} disclosures (out of {} available)",
        presentation.disclosures.len(),
        holder_jwt.sd_jwt.disclosures.len()
    );

    let presentation_serialized = presentation.serialize();
    println!("\nSerialized presentation (truncated):");
    if presentation_serialized.len() > 200 {
        println!("  {}...", &presentation_serialized[..200]);
    } else {
        println!("  {}", presentation_serialized);
    }

    // === VERIFIER: Verify the presentation ===
    println!("\n--- VERIFIER: Verifying Presentation ---\n");

    let verified = verify_sd_jwt(
        &presentation_serialized,
        &issuer_key,
        "https://example.com/issuer",
    )
    .expect("Failed to verify SD-JWT");

    println!("Verification successful!");
    println!("\nVerified claims:");
    println!("{}", serde_json::to_string_pretty(&verified).unwrap());

    // Show that non-disclosed claims are not visible
    println!("\nNote: The following claims were NOT disclosed:");
    println!("  - email");
    println!("  - phone_number");
    println!("  - birthdate");

    assert!(verified.get("email").is_none());
    assert!(verified.get("phone_number").is_none());
    assert!(verified.get("birthdate").is_none());

    // But disclosed claims are present
    assert_eq!(verified.get("given_name").unwrap(), "John");
    assert_eq!(verified.get("family_name").unwrap(), "Doe");
    // sub was never SD, so it's always present
    assert_eq!(verified.get("sub").unwrap(), "user_42");
    // address was not in sd_claims, so it's always present
    assert!(verified.get("address").is_some());

    println!("\n=== Example completed successfully! ===");
}
