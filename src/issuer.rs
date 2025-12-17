//! Issuer functionality for SD-JWT RFC 9901
//!
//! This module implements the Issuer's role in creating SD-JWTs per RFC 9901 Section 5.

use crate::disclosure::{generate_decoy_digest, Disclosure};
use crate::types::{SdJwt, SdJwtConfig, SD_ALG_CLAIM, SD_CLAIM, ARRAY_DIGEST_KEY};
use crate::SDError;
use josekit::{
    jwk::Jwk,
    jws::{JwsHeader, ES256, RS256},
    jwt::{self, JwtPayload},
};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::time::SystemTime;

/// Marker for claims that should be selectively disclosable
///
/// Used to indicate which claims should be made selectively disclosable
/// when creating an SD-JWT.
#[derive(Debug, Clone)]
pub enum ClaimValue {
    /// A regular, always-disclosed claim
    Plain(Value),
    /// A selectively disclosable claim
    Sd(Value),
    /// An array with some elements selectively disclosable
    SdArray(Vec<ArrayElement>),
}

/// Represents an array element that may be selectively disclosable
#[derive(Debug, Clone)]
pub enum ArrayElement {
    /// A regular, always-disclosed array element
    Plain(Value),
    /// A selectively disclosable array element
    Sd(Value),
}

/// Result of SD-JWT issuance
#[derive(Debug, Clone)]
pub struct IssuedSdJwt {
    /// The SD-JWT
    pub sd_jwt: SdJwt,
    /// All disclosures (for sending to holder)
    pub disclosures: Vec<Disclosure>,
    /// The serialized SD-JWT
    pub serialized: String,
}

/// Create an SD-JWT with the specified selectively disclosable claims
///
/// # Arguments
/// * `issuer_key` - Issuer's private key in PEM format
/// * `issuer_url` - The issuer URL (iss claim)
/// * `claims` - The claims to include (use nested structure to mark SD claims)
/// * `sd_claim_names` - Names of top-level claims to make selectively disclosable
/// * `config` - SD-JWT configuration
/// * `holder_public_key` - Optional holder's public key for key binding (cnf claim)
/// * `exp` - Optional expiration timestamp
///
/// # Returns
/// An IssuedSdJwt containing the SD-JWT, disclosures, and serialized form
pub fn issue_sd_jwt(
    issuer_key: &[u8],
    issuer_url: &str,
    claims: Value,
    sd_claim_names: &[&str],
    config: &SdJwtConfig,
    holder_public_key: Option<&Jwk>,
    exp: Option<u64>,
) -> Result<IssuedSdJwt, SDError> {
    let mut all_disclosures: Vec<Disclosure> = Vec::new();
    let mut payload_claims = Map::new();
    let mut sd_digests: Vec<String> = Vec::new();

    // Convert claims to object
    let claims_obj = claims.as_object().ok_or(SDError::MissingValueError)?;
    let sd_claim_set: HashSet<&str> = sd_claim_names.iter().copied().collect();

    // Process each claim
    for (key, value) in claims_obj.iter() {
        // Check for reserved claim names
        if key == SD_CLAIM || key == ARRAY_DIGEST_KEY {
            return Err(SDError::ReservedClaimName(key.clone()));
        }

        if sd_claim_set.contains(key.as_str()) {
            // Create disclosure for this claim
            let disclosure = Disclosure::new_for_object(key, value.clone());
            sd_digests.push(disclosure.digest().to_string());
            all_disclosures.push(disclosure);
        } else {
            // Regular claim - include directly
            payload_claims.insert(key.clone(), value.clone());
        }
    }

    // Add decoy digests if configured
    if config.add_decoy_digests && config.decoy_count > 0 {
        for _ in 0..config.decoy_count {
            sd_digests.push(generate_decoy_digest());
        }
    }

    // Add _sd array if there are any SD claims
    if !sd_digests.is_empty() {
        payload_claims.insert(
            SD_CLAIM.to_string(),
            Value::Array(sd_digests.into_iter().map(Value::String).collect()),
        );
    }

    // Add _sd_alg claim (always include for clarity, even for default sha-256)
    payload_claims.insert(
        SD_ALG_CLAIM.to_string(),
        Value::String(config.hash_algorithm.as_str().to_string()),
    );

    // Add holder's public key as cnf claim per RFC 7800
    if let Some(holder_key) = holder_public_key {
        let jwk_value: Map<String, Value> = holder_key.clone().into();
        payload_claims.insert(
            "cnf".to_string(),
            json!({ "jwk": Value::Object(jwk_value) }),
        );
    }

    // Build JWT payload
    let mut header = JwsHeader::new();
    if let Some(ref typ) = config.explicit_type {
        header.set_token_type(typ);
    } else {
        header.set_token_type("sd+jwt");
    }

    let mut payload = JwtPayload::new();
    payload.set_issuer(issuer_url);
    payload.set_issued_at(&SystemTime::now());

    if let Some(exp_value) = exp {
        payload.set_claim("exp", Some(exp_value.into()))?;
    }

    // Add all claims to payload
    for (key, value) in payload_claims {
        payload.set_claim(&key, Some(value))?;
    }

    // Sign the JWT
    let jwt = sign_jwt(&payload, &header, issuer_key)?;

    let sd_jwt = SdJwt::new(jwt, all_disclosures.clone());
    let serialized = sd_jwt.serialize();

    Ok(IssuedSdJwt {
        sd_jwt,
        disclosures: all_disclosures,
        serialized,
    })
}

/// Create an SD-JWT with nested selective disclosure
///
/// This function supports creating SD-JWTs with claims at any nesting level
/// being selectively disclosable.
///
/// # Arguments
/// * `issuer_key` - Issuer's private key in PEM format
/// * `issuer_url` - The issuer URL (iss claim)
/// * `claims` - Map of claim names to ClaimValue (marking SD claims)
/// * `config` - SD-JWT configuration
/// * `holder_public_key` - Optional holder's public key for key binding
/// * `exp` - Optional expiration timestamp
pub fn issue_sd_jwt_with_nested(
    issuer_key: &[u8],
    issuer_url: &str,
    claims: Vec<(String, ClaimValue)>,
    config: &SdJwtConfig,
    holder_public_key: Option<&Jwk>,
    exp: Option<u64>,
) -> Result<IssuedSdJwt, SDError> {
    let mut all_disclosures: Vec<Disclosure> = Vec::new();
    let mut payload_claims = Map::new();
    let mut sd_digests: Vec<String> = Vec::new();

    for (key, claim_value) in claims {
        // Check for reserved claim names
        if key == SD_CLAIM || key == ARRAY_DIGEST_KEY {
            return Err(SDError::ReservedClaimName(key));
        }

        match claim_value {
            ClaimValue::Plain(value) => {
                payload_claims.insert(key, value);
            }
            ClaimValue::Sd(value) => {
                let disclosure = Disclosure::new_for_object(&key, value);
                sd_digests.push(disclosure.digest().to_string());
                all_disclosures.push(disclosure);
            }
            ClaimValue::SdArray(elements) => {
                let (array_value, array_disclosures) = process_sd_array(elements)?;
                payload_claims.insert(key, array_value);
                all_disclosures.extend(array_disclosures);
            }
        }
    }

    // Add decoy digests if configured
    if config.add_decoy_digests && config.decoy_count > 0 {
        for _ in 0..config.decoy_count {
            sd_digests.push(generate_decoy_digest());
        }
    }

    // Add _sd array if there are any SD claims
    if !sd_digests.is_empty() {
        payload_claims.insert(
            SD_CLAIM.to_string(),
            Value::Array(sd_digests.into_iter().map(Value::String).collect()),
        );
    }

    // Add _sd_alg claim
    payload_claims.insert(
        SD_ALG_CLAIM.to_string(),
        Value::String(config.hash_algorithm.as_str().to_string()),
    );

    // Add holder's public key as cnf claim
    if let Some(holder_key) = holder_public_key {
        let jwk_value: Map<String, Value> = holder_key.clone().into();
        payload_claims.insert(
            "cnf".to_string(),
            json!({ "jwk": Value::Object(jwk_value) }),
        );
    }

    // Build JWT
    let mut header = JwsHeader::new();
    if let Some(ref typ) = config.explicit_type {
        header.set_token_type(typ);
    } else {
        header.set_token_type("sd+jwt");
    }

    let mut payload = JwtPayload::new();
    payload.set_issuer(issuer_url);
    payload.set_issued_at(&SystemTime::now());

    if let Some(exp_value) = exp {
        payload.set_claim("exp", Some(exp_value.into()))?;
    }

    for (key, value) in payload_claims {
        payload.set_claim(&key, Some(value))?;
    }

    let jwt = sign_jwt(&payload, &header, issuer_key)?;

    let sd_jwt = SdJwt::new(jwt, all_disclosures.clone());
    let serialized = sd_jwt.serialize();

    Ok(IssuedSdJwt {
        sd_jwt,
        disclosures: all_disclosures,
        serialized,
    })
}

/// Process an array with selectively disclosable elements
fn process_sd_array(elements: Vec<ArrayElement>) -> Result<(Value, Vec<Disclosure>), SDError> {
    let mut array_values: Vec<Value> = Vec::new();
    let mut disclosures: Vec<Disclosure> = Vec::new();

    for element in elements {
        match element {
            ArrayElement::Plain(value) => {
                array_values.push(value);
            }
            ArrayElement::Sd(value) => {
                let disclosure = Disclosure::new_for_array(value);
                // Add as {"...": "digest"} per RFC 9901 Section 5.2.3
                array_values.push(json!({ ARRAY_DIGEST_KEY: disclosure.digest() }));
                disclosures.push(disclosure);
            }
        }
    }

    Ok((Value::Array(array_values), disclosures))
}

/// Sign a JWT using the provided key
fn sign_jwt(payload: &JwtPayload, header: &JwsHeader, key: &[u8]) -> Result<String, SDError> {
    // Try RS256 first, then ES256
    if let Ok(signer) = RS256.signer_from_pem(key) {
        return Ok(jwt::encode_with_signer(payload, header, &signer)?);
    }

    if let Ok(signer) = ES256.signer_from_pem(key) {
        return Ok(jwt::encode_with_signer(payload, header, &signer)?);
    }

    Err(SDError::JWTError("Unable to create signer from key".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Helper to create a test RSA key pair
    fn get_test_issuer_key() -> Vec<u8> {
        std::fs::read("./issuer.pem").expect("Need issuer.pem for tests")
    }

    #[test]
    fn test_issue_simple_sd_jwt() {
        let issuer_key = get_test_issuer_key();
        let claims = json!({
            "sub": "user123",
            "given_name": "John",
            "family_name": "Doe",
            "email": "john@example.com"
        });

        let config = SdJwtConfig::default();
        let result = issue_sd_jwt(
            &issuer_key,
            "https://example.com/issuer",
            claims,
            &["given_name", "email"],
            &config,
            None,
            None,
        );

        assert!(result.is_ok());
        let issued = result.unwrap();

        // Should have 2 disclosures (given_name and email)
        assert_eq!(issued.disclosures.len(), 2);

        // Serialized should have the right format
        assert!(issued.serialized.contains("~"));
        assert!(issued.serialized.ends_with("~"));
    }

    #[test]
    fn test_issue_sd_jwt_with_decoys() {
        let issuer_key = get_test_issuer_key();
        let claims = json!({
            "sub": "user123",
            "given_name": "John"
        });

        let config = SdJwtConfig {
            add_decoy_digests: true,
            decoy_count: 3,
            ..Default::default()
        };

        let result = issue_sd_jwt(
            &issuer_key,
            "https://example.com/issuer",
            claims,
            &["given_name"],
            &config,
            None,
            None,
        );

        assert!(result.is_ok());
        let issued = result.unwrap();

        // Should have 1 disclosure (given_name only, decoys are not disclosures)
        assert_eq!(issued.disclosures.len(), 1);

        // The JWT payload should contain the _sd array with 1 + 3 = 4 digests
        let sd_jwt = issued.sd_jwt;
        let jwt_parts: Vec<&str> = sd_jwt.issuer_jwt.split('.').collect();
        let payload_bytes = base64_url::decode(jwt_parts[1]).unwrap();
        let payload: Value = serde_json::from_slice(&payload_bytes).unwrap();

        let sd_array = payload.get("_sd").unwrap().as_array().unwrap();
        assert_eq!(sd_array.len(), 4); // 1 real + 3 decoys
    }

    #[test]
    fn test_reserved_claim_name_rejected() {
        let issuer_key = get_test_issuer_key();
        let claims = json!({
            "_sd": "should_fail"
        });

        let result = issue_sd_jwt(
            &issuer_key,
            "https://example.com/issuer",
            claims,
            &[],
            &SdJwtConfig::default(),
            None,
            None,
        );

        assert!(matches!(result, Err(SDError::ReservedClaimName(_))));
    }

    #[test]
    fn test_issue_sd_jwt_with_array_elements() {
        let issuer_key = get_test_issuer_key();
        
        let claims = vec![
            ("sub".to_string(), ClaimValue::Plain(json!("user123"))),
            (
                "nationalities".to_string(),
                ClaimValue::SdArray(vec![
                    ArrayElement::Sd(json!("DE")),
                    ArrayElement::Sd(json!("US")),
                ]),
            ),
        ];

        let result = issue_sd_jwt_with_nested(
            &issuer_key,
            "https://example.com/issuer",
            claims,
            &SdJwtConfig::default(),
            None,
            None,
        );

        assert!(result.is_ok());
        let issued = result.unwrap();

        // Should have 2 disclosures for array elements
        assert_eq!(issued.disclosures.len(), 2);

        // Both should be array element disclosures
        assert!(issued.disclosures[0].is_array_element());
        assert!(issued.disclosures[1].is_array_element());
    }

    #[test]
    fn test_sd_jwt_can_be_parsed() {
        let issuer_key = get_test_issuer_key();
        let claims = json!({
            "sub": "user123",
            "name": "Alice"
        });

        let issued = issue_sd_jwt(
            &issuer_key,
            "https://example.com/issuer",
            claims,
            &["name"],
            &SdJwtConfig::default(),
            None,
            None,
        ).unwrap();

        // Parse the serialized form
        let parsed = SdJwt::parse(&issued.serialized).unwrap();
        
        assert_eq!(parsed.issuer_jwt, issued.sd_jwt.issuer_jwt);
        assert_eq!(parsed.disclosures.len(), 1);
    }
}
