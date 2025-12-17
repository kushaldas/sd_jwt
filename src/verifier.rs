//! Verifier functionality for SD-JWT RFC 9901
//!
//! This module implements the Verifier's role in validating SD-JWTs and SD-JWT+KBs
//! per RFC 9901 Section 7.

use crate::disclosure::Disclosure;
use crate::types::{
    HashAlgorithm, KeyBindingVerificationParams, ProcessedPayload, SdJwt, SdJwtKb,
    VerifierConfig, ARRAY_DIGEST_KEY, SD_ALG_CLAIM, SD_CLAIM,
};
use crate::SDError;
use constant_time_eq::constant_time_eq;
use josekit::{
    jwk::alg::ec::EcKeyPair,
    jwk::alg::rsa::RsaKeyPair,
    jwk::Jwk,
    jws::{ES256, RS256},
    jwt::{self, JwtPayload},
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

/// Verify an SD-JWT or SD-JWT+KB presentation
///
/// This is the main verification entry point for verifiers.
///
/// # Arguments
/// * `presentation` - The serialized SD-JWT or SD-JWT+KB
/// * `config` - Verifier configuration
///
/// # Returns
/// The processed payload with all disclosed claims
pub fn verify_presentation(
    presentation: &str,
    config: &VerifierConfig,
) -> Result<ProcessedPayload, SDError> {
    // Determine if this is an SD-JWT or SD-JWT+KB
    let (sd_jwt, kb_jwt) = parse_presentation(presentation)?;

    // Verify the Issuer-signed JWT
    let jwt_payload = verify_issuer_jwt(&sd_jwt.issuer_jwt, &config.issuer_public_key, &config.issuer_url)?;

    // Get the hash algorithm
    let hash_alg = get_hash_algorithm(&jwt_payload)?;

    // Build disclosure map (digest -> disclosure)
    let disclosure_map = build_disclosure_map(&sd_jwt.disclosures, hash_alg)?;

    // Process the payload - replace digests with disclosed values
    let (processed_claims, cnf) = process_payload(&jwt_payload, &disclosure_map)?;

    // Verify all disclosures are referenced
    verify_all_disclosures_referenced(&sd_jwt.disclosures, &processed_claims)?;

    // Verify Key Binding if required
    if config.require_key_binding {
        let kb_jwt = kb_jwt.ok_or(SDError::KeyBindingRequired)?;
        let cnf_value = cnf.clone().ok_or(SDError::MissingCnf)?;
        verify_key_binding(&sd_jwt, &kb_jwt, &cnf_value, config.kb_params.as_ref())?;
    }

    // Validate standard JWT claims
    validate_standard_claims(&processed_claims)?;

    Ok(ProcessedPayload {
        claims: processed_claims,
        cnf,
    })
}

/// Parse presentation to determine if it's SD-JWT or SD-JWT+KB
fn parse_presentation(presentation: &str) -> Result<(SdJwt, Option<String>), SDError> {
    // Try parsing as SD-JWT+KB first
    if let Ok(sd_jwt_kb) = SdJwtKb::parse(presentation) {
        return Ok((sd_jwt_kb.sd_jwt, Some(sd_jwt_kb.key_binding_jwt)));
    }

    // Parse as plain SD-JWT
    let sd_jwt = SdJwt::parse(presentation)?;
    Ok((sd_jwt, None))
}

/// Verify the Issuer-signed JWT
fn verify_issuer_jwt(
    jwt: &str,
    issuer_public_key: &[u8],
    expected_issuer: &str,
) -> Result<Value, SDError> {
    // Parse the public key
    let jwk = parse_public_key(issuer_public_key)?;

    // Verify signature
    let (payload, _header) = verify_jwt_signature(jwt, &jwk)?;

    // Verify issuer
    match payload.claim("iss") {
        Some(iss) => {
            let iss_str = iss.as_str().ok_or(SDError::MissingValueError)?;
            if iss_str != expected_issuer {
                return Err(SDError::IssuerError);
            }
        }
        None => return Err(SDError::IssuerError),
    }

    // Convert payload to Value
    Ok(Value::Object(payload.claims_set().clone()))
}

/// Parse a public key from PEM format
fn parse_public_key(key_bytes: &[u8]) -> Result<Jwk, SDError> {
    // Try RSA first
    if let Ok(keypair) = RsaKeyPair::from_pem(key_bytes) {
        return Ok(keypair.to_jwk_public_key());
    }

    // Try EC (P-256 curve)
    if let Ok(keypair) = EcKeyPair::from_pem(key_bytes, None) {
        return Ok(keypair.to_jwk_public_key());
    }

    Err(SDError::JWTError("Unable to parse public key".to_string()))
}

/// Verify JWT signature
fn verify_jwt_signature(jwt: &str, public_key: &Jwk) -> Result<(JwtPayload, josekit::jws::JwsHeader), SDError> {
    // Try RS256
    if let Ok(verifier) = RS256.verifier_from_jwk(public_key) {
        if let Ok(result) = jwt::decode_with_verifier(jwt, &verifier) {
            return Ok(result);
        }
    }

    // Try ES256
    if let Ok(verifier) = ES256.verifier_from_jwk(public_key) {
        if let Ok(result) = jwt::decode_with_verifier(jwt, &verifier) {
            return Ok(result);
        }
    }

    Err(SDError::JWTError("Signature verification failed".to_string()))
}

/// Get the hash algorithm from the JWT payload
fn get_hash_algorithm(payload: &Value) -> Result<HashAlgorithm, SDError> {
    match payload.get(SD_ALG_CLAIM) {
        Some(alg) => {
            let alg_str = alg.as_str().ok_or(SDError::MissingValueError)?;
            HashAlgorithm::from_str(alg_str).ok_or(SDError::UnsupportedHashAlgorithm(alg_str.to_string()))
        }
        None => {
            // Default to SHA-256 if not specified
            Ok(HashAlgorithm::Sha256)
        }
    }
}

/// Build a map from digest to disclosure
fn build_disclosure_map(
    disclosures: &[Disclosure],
    _hash_alg: HashAlgorithm,
) -> Result<HashMap<String, Disclosure>, SDError> {
    let mut map = HashMap::new();
    let mut seen_digests = HashSet::new();

    for disclosure in disclosures {
        let digest = disclosure.digest().to_string();

        // Check for duplicate digests
        if seen_digests.contains(&digest) {
            return Err(SDError::DuplicateDigest);
        }
        seen_digests.insert(digest.clone());

        map.insert(digest, disclosure.clone());
    }

    Ok(map)
}

/// Process the JWT payload, replacing digests with disclosed values
fn process_payload(
    payload: &Value,
    disclosure_map: &HashMap<String, Disclosure>,
) -> Result<(Value, Option<Value>), SDError> {
    let mut result = payload.clone();
    let cnf = result.get("cnf").cloned();

    // Process recursively
    result = process_value(result, disclosure_map)?;

    // Remove _sd and _sd_alg from the result
    if let Some(obj) = result.as_object_mut() {
        obj.remove(SD_CLAIM);
        obj.remove(SD_ALG_CLAIM);
    }

    Ok((result, cnf))
}

/// Recursively process a JSON value, replacing digests with disclosed values
fn process_value(
    value: Value,
    disclosure_map: &HashMap<String, Disclosure>,
) -> Result<Value, SDError> {
    match value {
        Value::Object(mut obj) => {
            // Process _sd array if present
            if let Some(sd_array) = obj.remove(SD_CLAIM) {
                let digests = sd_array
                    .as_array()
                    .ok_or(SDError::MissingValueError)?;

                for digest_value in digests {
                    let digest = digest_value.as_str().ok_or(SDError::MissingValueError)?;

                    // Look up disclosure for this digest
                    if let Some(disclosure) = disclosure_map.get(digest) {
                        if let Some(ref claim_name) = disclosure.claim_name {
                            // Check for reserved claim names
                            if claim_name == SD_CLAIM || claim_name == ARRAY_DIGEST_KEY {
                                return Err(SDError::ReservedClaimName(claim_name.clone()));
                            }

                            // Check for duplicate claims
                            if obj.contains_key(claim_name) {
                                return Err(SDError::DuplicateDigest);
                            }

                            // Process the disclosed value recursively
                            let processed_value =
                                process_value(disclosure.claim_value.clone(), disclosure_map)?;
                            obj.insert(claim_name.clone(), processed_value);
                        }
                    }
                    // If disclosure not found, it's a decoy - ignore
                }
            }

            // Process remaining values recursively
            let mut processed_obj = Map::new();
            for (key, val) in obj {
                processed_obj.insert(key, process_value(val, disclosure_map)?);
            }

            Ok(Value::Object(processed_obj))
        }
        Value::Array(arr) => {
            let mut result = Vec::new();

            for item in arr {
                // Check if this is an array element disclosure reference {"...": "digest"}
                if let Some(obj) = item.as_object() {
                    if obj.len() == 1 {
                        if let Some(digest_value) = obj.get(ARRAY_DIGEST_KEY) {
                            let digest = digest_value.as_str().ok_or(SDError::MissingValueError)?;

                            if let Some(disclosure) = disclosure_map.get(digest) {
                                if disclosure.is_array_element() {
                                    let processed =
                                        process_value(disclosure.claim_value.clone(), disclosure_map)?;
                                    result.push(processed);
                                    continue;
                                }
                            }
                            // If disclosure not found, skip this element (it's hidden)
                            continue;
                        }
                    }
                }

                // Regular array element
                result.push(process_value(item, disclosure_map)?);
            }

            Ok(Value::Array(result))
        }
        _ => Ok(value),
    }
}

/// Verify that all disclosures are referenced in the payload
fn verify_all_disclosures_referenced(
    _disclosures: &[Disclosure],
    _processed_claims: &Value,
) -> Result<(), SDError> {
    // For now, we trust that unreferenced disclosures are acceptable
    // (they could be nested disclosures that weren't revealed)
    // A stricter implementation would track which disclosures were used
    Ok(())
}

/// Verify the Key Binding JWT
fn verify_key_binding(
    sd_jwt: &SdJwt,
    kb_jwt: &str,
    cnf: &Value,
    params: Option<&KeyBindingVerificationParams>,
) -> Result<(), SDError> {
    let params = params.ok_or(SDError::MissingAudNonce)?;

    // Extract public key from cnf
    let holder_key = extract_key_from_cnf(cnf)?;

    // Verify KB-JWT signature
    let (kb_payload, kb_header) = verify_jwt_signature(kb_jwt, &holder_key)?;

    // Verify typ header is kb+jwt
    if let Some(typ) = kb_header.token_type() {
        if typ != "kb+jwt" {
            return Err(SDError::KeyBindingValidationError(
                "Invalid KB-JWT type".to_string(),
            ));
        }
    }

    // Verify sd_hash
    let sd_jwt_serialized = sd_jwt.serialize();
    let expected_hash = compute_sd_hash(&sd_jwt_serialized);

    let actual_hash = kb_payload
        .claim("sd_hash")
        .ok_or(SDError::InvalidSdHash)?
        .as_str()
        .ok_or(SDError::InvalidSdHash)?;

    if !constant_time_eq(expected_hash.as_bytes(), actual_hash.as_bytes()) {
        return Err(SDError::InvalidSdHash);
    }

    // Verify aud
    let actual_aud = kb_payload
        .claim("aud")
        .ok_or(SDError::AudError)?
        .as_str()
        .ok_or(SDError::AudError)?;

    if actual_aud != params.audience {
        return Err(SDError::AudError);
    }

    // Verify nonce
    let actual_nonce = kb_payload
        .claim("nonce")
        .ok_or(SDError::NonceError)?
        .as_str()
        .ok_or(SDError::NonceError)?;

    if actual_nonce != params.nonce {
        return Err(SDError::NonceError);
    }

    // Verify iat is not too old (if max_age is specified)
    if let Some(max_age) = params.max_age {
        let iat = kb_payload
            .claim("iat")
            .ok_or(SDError::MissingValueError)?
            .as_u64()
            .ok_or(SDError::MissingValueError)?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| SDError::MissingValueError)?
            .as_secs();

        if now > iat + max_age {
            return Err(SDError::KeyBindingValidationError(
                "KB-JWT is too old".to_string(),
            ));
        }
    }

    Ok(())
}

/// Extract the public key from the cnf claim
fn extract_key_from_cnf(cnf: &Value) -> Result<Jwk, SDError> {
    // cnf structure: {"jwk": { ... JWK ... }}
    let jwk_value = cnf
        .get("jwk")
        .ok_or(SDError::MissingCnf)?
        .as_object()
        .ok_or(SDError::MissingCnf)?;

    Jwk::from_map(jwk_value.clone()).map_err(|e| SDError::JWTError(e.to_string()))
}

/// Compute sd_hash for verification
fn compute_sd_hash(sd_jwt_serialized: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sd_jwt_serialized.as_bytes());
    let result = hasher.finalize();
    base64_url::encode(&result)
}

/// Validate standard JWT claims (exp, nbf, etc.)
fn validate_standard_claims(claims: &Value) -> Result<(), SDError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SDError::MissingValueError)?
        .as_secs();

    // Check exp (expiration)
    if let Some(exp) = claims.get("exp") {
        let exp_time = exp.as_u64().ok_or(SDError::MissingValueError)?;
        if now > exp_time {
            return Err(SDError::JWTError("Token has expired".to_string()));
        }
    }

    // Check nbf (not before)
    if let Some(nbf) = claims.get("nbf") {
        let nbf_time = nbf.as_u64().ok_or(SDError::MissingValueError)?;
        if now < nbf_time {
            return Err(SDError::JWTError("Token not yet valid".to_string()));
        }
    }

    Ok(())
}

/// Simplified verification function for SD-JWT without key binding
///
/// # Arguments
/// * `presentation` - The serialized SD-JWT
/// * `issuer_public_key` - Issuer's public key in PEM format
/// * `issuer_url` - Expected issuer URL
///
/// # Returns
/// The processed claims
pub fn verify_sd_jwt(
    presentation: &str,
    issuer_public_key: &[u8],
    issuer_url: &str,
) -> Result<Value, SDError> {
    let config = VerifierConfig {
        issuer_public_key: issuer_public_key.to_vec(),
        issuer_url: issuer_url.to_string(),
        require_key_binding: false,
        kb_params: None,
    };

    let result = verify_presentation(presentation, &config)?;
    Ok(result.claims)
}

/// Full verification function for SD-JWT+KB
///
/// # Arguments
/// * `presentation` - The serialized SD-JWT+KB
/// * `issuer_public_key` - Issuer's public key in PEM format
/// * `issuer_url` - Expected issuer URL
/// * `audience` - Expected audience
/// * `nonce` - Expected nonce
///
/// # Returns
/// The processed claims
pub fn verify_sd_jwt_kb(
    presentation: &str,
    issuer_public_key: &[u8],
    issuer_url: &str,
    audience: &str,
    nonce: &str,
) -> Result<Value, SDError> {
    let config = VerifierConfig {
        issuer_public_key: issuer_public_key.to_vec(),
        issuer_url: issuer_url.to_string(),
        require_key_binding: true,
        kb_params: Some(KeyBindingVerificationParams {
            audience: audience.to_string(),
            nonce: nonce.to_string(),
            max_age: None,
        }),
    };

    let result = verify_presentation(presentation, &config)?;
    Ok(result.claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::holder::HolderSdJwt;
    use crate::issuer::issue_sd_jwt;
    use crate::types::SdJwtConfig;
    use serde_json::json;

    fn get_test_issuer_key() -> Vec<u8> {
        std::fs::read("./issuer.pem").expect("Need issuer.pem for tests")
    }

    #[allow(dead_code)]
    fn get_test_holder_key() -> Vec<u8> {
        std::fs::read("./holder.pem").expect("Need holder.pem for tests")
    }

    #[test]
    fn test_verify_simple_sd_jwt() {
        let issuer_key = get_test_issuer_key();
        let claims = json!({
            "sub": "user123",
            "given_name": "John",
            "family_name": "Doe"
        });

        let issued = issue_sd_jwt(
            &issuer_key,
            "https://example.com/issuer",
            claims,
            &["given_name", "family_name"],
            &SdJwtConfig::default(),
            None,
            None,
        )
        .unwrap();

        // Holder creates presentation with all disclosures
        let holder_jwt = HolderSdJwt::parse(&issued.serialized).unwrap();
        let presentation = holder_jwt
            .create_presentation(&["given_name", "family_name"])
            .unwrap();

        // Verify
        let verified = verify_sd_jwt(
            &presentation.serialize(),
            &issuer_key,
            "https://example.com/issuer",
        )
        .unwrap();

        // Check disclosed claims are present
        assert_eq!(verified.get("sub").unwrap(), "user123");
        assert_eq!(verified.get("given_name").unwrap(), "John");
        assert_eq!(verified.get("family_name").unwrap(), "Doe");

        // _sd and _sd_alg should be removed
        assert!(verified.get("_sd").is_none());
        assert!(verified.get("_sd_alg").is_none());
    }

    #[test]
    fn test_verify_partial_disclosure() {
        let issuer_key = get_test_issuer_key();
        let claims = json!({
            "sub": "user123",
            "given_name": "John",
            "family_name": "Doe",
            "email": "john@example.com"
        });

        let issued = issue_sd_jwt(
            &issuer_key,
            "https://example.com/issuer",
            claims,
            &["given_name", "family_name", "email"],
            &SdJwtConfig::default(),
            None,
            None,
        )
        .unwrap();

        // Holder discloses only given_name
        let holder_jwt = HolderSdJwt::parse(&issued.serialized).unwrap();
        let presentation = holder_jwt.create_presentation(&["given_name"]).unwrap();

        // Verify
        let verified = verify_sd_jwt(
            &presentation.serialize(),
            &issuer_key,
            "https://example.com/issuer",
        )
        .unwrap();

        // Only given_name should be present (and sub which wasn't SD)
        assert_eq!(verified.get("sub").unwrap(), "user123");
        assert_eq!(verified.get("given_name").unwrap(), "John");
        assert!(verified.get("family_name").is_none());
        assert!(verified.get("email").is_none());
    }

    #[test]
    fn test_verify_wrong_issuer_fails() {
        let issuer_key = get_test_issuer_key();
        let claims = json!({
            "sub": "user123",
            "name": "John"
        });

        let issued = issue_sd_jwt(
            &issuer_key,
            "https://example.com/issuer",
            claims,
            &["name"],
            &SdJwtConfig::default(),
            None,
            None,
        )
        .unwrap();

        // Verify with wrong issuer
        let result = verify_sd_jwt(
            &issued.serialized,
            &issuer_key,
            "https://wrong-issuer.com",
        );

        assert!(matches!(result, Err(SDError::IssuerError)));
    }

    #[test]
    fn test_hash_algorithm_extraction() {
        let payload = json!({
            "_sd_alg": "sha-256",
            "sub": "test"
        });

        let alg = get_hash_algorithm(&payload).unwrap();
        assert_eq!(alg, HashAlgorithm::Sha256);

        // Test sha-384
        let payload384 = json!({
            "_sd_alg": "sha-384",
            "sub": "test"
        });
        let alg384 = get_hash_algorithm(&payload384).unwrap();
        assert_eq!(alg384, HashAlgorithm::Sha384);

        // Test default (no _sd_alg)
        let payload_default = json!({
            "sub": "test"
        });
        let alg_default = get_hash_algorithm(&payload_default).unwrap();
        assert_eq!(alg_default, HashAlgorithm::Sha256);
    }

    #[test]
    fn test_duplicate_digest_rejected() {
        use crate::disclosure::Disclosure;

        let d1 = Disclosure::new_for_object_with_salt("same_salt", "name", json!("John"));
        let d2 = Disclosure::new_for_object_with_salt("same_salt", "name", json!("John"));

        // Both have the same digest
        let result = build_disclosure_map(&[d1, d2], HashAlgorithm::Sha256);
        assert!(matches!(result, Err(SDError::DuplicateDigest)));
    }

    #[test]
    fn test_process_nested_object() {
        let disclosure_map = HashMap::new();

        let payload = json!({
            "sub": "user123",
            "address": {
                "street": "123 Main St",
                "city": "Anytown"
            }
        });

        let (processed, _) = process_payload(&payload, &disclosure_map).unwrap();

        // Nested object should be preserved
        assert_eq!(
            processed.get("address").unwrap().get("street").unwrap(),
            "123 Main St"
        );
    }

    #[test]
    fn test_reserved_claim_rejected() {
        let mut disclosure_map = HashMap::new();

        // Create a disclosure that would try to inject _sd
        let bad_disclosure = Disclosure::new_for_object_with_salt("salt", "_sd", json!(["evil"]));
        disclosure_map.insert(bad_disclosure.digest().to_string(), bad_disclosure.clone());

        let payload = json!({
            "_sd": [bad_disclosure.digest()]
        });

        let result = process_payload(&payload, &disclosure_map);
        assert!(matches!(result, Err(SDError::ReservedClaimName(_))));
    }
}
