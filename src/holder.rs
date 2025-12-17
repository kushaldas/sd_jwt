//! Holder functionality for SD-JWT RFC 9901
//!
//! This module implements the Holder's role in processing and presenting SD-JWTs
//! per RFC 9901 Section 6.

use crate::disclosure::Disclosure;
use crate::types::{
    KeyBindingParams, SdJwt, SdJwtKb,
};
use crate::SDError;
use josekit::{
    jws::{JwsHeader, ES256, RS256},
    jwt::{self, JwtPayload},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Parsed SD-JWT with resolved disclosure mappings
#[derive(Debug, Clone)]
pub struct HolderSdJwt {
    /// The original SD-JWT
    pub sd_jwt: SdJwt,
    /// Map from digest to disclosure for easy lookup
    pub disclosure_map: HashMap<String, Disclosure>,
    /// The decoded JWT payload
    pub payload: Value,
}

impl HolderSdJwt {
    /// Parse an SD-JWT from its serialized form
    ///
    /// This is typically called when the holder receives an SD-JWT from the issuer.
    ///
    /// # Arguments
    /// * `serialized` - The serialized SD-JWT string
    ///
    /// # Returns
    /// A HolderSdJwt with the parsed components
    pub fn parse(serialized: &str) -> Result<Self, SDError> {
        let sd_jwt = SdJwt::parse(serialized)?;

        // Build disclosure map
        let mut disclosure_map = HashMap::new();
        for disclosure in &sd_jwt.disclosures {
            disclosure_map.insert(disclosure.digest().to_string(), disclosure.clone());
        }

        // Decode the JWT payload (without verification - holder trusts issuer)
        let jwt_parts: Vec<&str> = sd_jwt.issuer_jwt.split('.').collect();
        if jwt_parts.len() != 3 {
            return Err(SDError::InvalidFormat);
        }

        let payload_bytes = base64_url::decode(jwt_parts[1]).map_err(|_| SDError::Base64Error)?;
        let payload: Value =
            serde_json::from_slice(&payload_bytes).map_err(|e| SDError::JsonError(e.to_string()))?;

        Ok(Self {
            sd_jwt,
            disclosure_map,
            payload,
        })
    }

    /// Get all claim names that can be disclosed
    pub fn disclosable_claims(&self) -> Vec<String> {
        self.sd_jwt
            .disclosures
            .iter()
            .filter_map(|d| d.claim_name.clone())
            .collect()
    }

    /// Get all array element indices that can be disclosed
    pub fn disclosable_array_elements(&self) -> Vec<(String, usize)> {
        // This would require parsing the payload to find arrays with {...} elements
        // For now, return empty - can be enhanced later
        Vec::new()
    }

    /// Create a presentation with selected disclosures
    ///
    /// # Arguments
    /// * `claims_to_disclose` - Names of claims to disclose (for object properties)
    ///
    /// # Returns
    /// A new SdJwt with only the selected disclosures
    pub fn create_presentation(&self, claims_to_disclose: &[&str]) -> Result<SdJwt, SDError> {
        let selected_disclosures: Vec<Disclosure> = self
            .sd_jwt
            .disclosures
            .iter()
            .filter(|d| {
                if let Some(ref name) = d.claim_name {
                    claims_to_disclose.contains(&name.as_str())
                } else {
                    // Array elements - include if their digest is requested
                    // For simplicity, include all array element disclosures
                    true
                }
            })
            .cloned()
            .collect();

        Ok(SdJwt::new(
            self.sd_jwt.issuer_jwt.clone(),
            selected_disclosures,
        ))
    }

    /// Create a presentation with Key Binding JWT
    ///
    /// # Arguments
    /// * `claims_to_disclose` - Names of claims to disclose
    /// * `kb_params` - Key binding parameters (holder's key, audience, nonce)
    ///
    /// # Returns
    /// Serialized SD-JWT+KB
    pub fn create_presentation_with_kb(
        &self,
        claims_to_disclose: &[&str],
        kb_params: &KeyBindingParams,
    ) -> Result<String, SDError> {
        let presentation = self.create_presentation(claims_to_disclose)?;
        let kb_jwt = create_key_binding_jwt(&presentation, kb_params)?;

        let sd_jwt_kb = SdJwtKb::new(presentation, kb_jwt);
        Ok(sd_jwt_kb.serialize())
    }

    /// Create a presentation with specific disclosure indices
    ///
    /// # Arguments
    /// * `disclosure_indices` - Indices of disclosures to include
    ///
    /// # Returns
    /// A new SdJwt with only the selected disclosures
    pub fn create_presentation_by_indices(
        &self,
        disclosure_indices: &[usize],
    ) -> Result<SdJwt, SDError> {
        let selected_disclosures: Vec<Disclosure> = disclosure_indices
            .iter()
            .filter_map(|&i| self.sd_jwt.disclosures.get(i).cloned())
            .collect();

        Ok(SdJwt::new(
            self.sd_jwt.issuer_jwt.clone(),
            selected_disclosures,
        ))
    }
}

/// Create a Key Binding JWT per RFC 9901 Section 4.3
///
/// The KB-JWT proves that the holder possesses the private key corresponding
/// to the public key in the `cnf` claim.
///
/// # Arguments
/// * `sd_jwt` - The SD-JWT to bind to
/// * `params` - Key binding parameters
///
/// # Returns
/// The serialized KB-JWT
pub fn create_key_binding_jwt(sd_jwt: &SdJwt, params: &KeyBindingParams) -> Result<String, SDError> {
    // Compute sd_hash over the SD-JWT (without KB-JWT)
    let sd_jwt_serialized = sd_jwt.serialize();
    let sd_hash = compute_sd_hash(&sd_jwt_serialized);

    // Create KB-JWT header
    let mut header = JwsHeader::new();
    header.set_token_type("kb+jwt");

    // Create KB-JWT payload
    let mut payload = JwtPayload::new();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SDError::MissingValueError)?
        .as_secs();

    payload.set_claim("iat", Some(now.into()))?;
    payload.set_claim("aud", Some(Value::String(params.audience.clone())))?;
    payload.set_claim("nonce", Some(Value::String(params.nonce.clone())))?;
    payload.set_claim("sd_hash", Some(Value::String(sd_hash)))?;

    // Sign with holder's private key
    sign_kb_jwt(&payload, &header, &params.holder_key)
}

/// Compute sd_hash for Key Binding JWT per RFC 9901 Section 4.3
///
/// The sd_hash is computed over the ASCII representation of the SD-JWT
/// (including all disclosures and the final ~)
fn compute_sd_hash(sd_jwt_serialized: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sd_jwt_serialized.as_bytes());
    let result = hasher.finalize();
    base64_url::encode(&result)
}

/// Sign the KB-JWT using the holder's key
fn sign_kb_jwt(payload: &JwtPayload, header: &JwsHeader, key: &[u8]) -> Result<String, SDError> {
    // Try ES256 first (more common for key binding), then RS256
    if let Ok(signer) = ES256.signer_from_pem(key) {
        return Ok(jwt::encode_with_signer(payload, header, &signer)?);
    }

    if let Ok(signer) = RS256.signer_from_pem(key) {
        return Ok(jwt::encode_with_signer(payload, header, &signer)?);
    }

    Err(SDError::JWTError(
        "Unable to create signer from holder key".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::issuer::issue_sd_jwt;
    use crate::types::SdJwtConfig;
    use serde_json::json;

    fn get_test_issuer_key() -> Vec<u8> {
        std::fs::read("./issuer.pem").expect("Need issuer.pem for tests")
    }

    fn get_test_holder_key() -> Vec<u8> {
        std::fs::read("./holder.pem").expect("Need holder.pem for tests")
    }

    #[test]
    fn test_holder_parse_sd_jwt() {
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

        // Holder receives and parses the SD-JWT
        let holder_jwt = HolderSdJwt::parse(&issued.serialized).unwrap();

        assert_eq!(holder_jwt.sd_jwt.disclosures.len(), 2);
        assert_eq!(holder_jwt.disclosure_map.len(), 2);

        // Check disclosable claims
        let disclosable = holder_jwt.disclosable_claims();
        assert!(disclosable.contains(&"given_name".to_string()));
        assert!(disclosable.contains(&"family_name".to_string()));
    }

    #[test]
    fn test_holder_create_presentation() {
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

        let holder_jwt = HolderSdJwt::parse(&issued.serialized).unwrap();

        // Create presentation with only given_name disclosed
        let presentation = holder_jwt.create_presentation(&["given_name"]).unwrap();

        // Should have only 1 disclosure
        assert_eq!(presentation.disclosures.len(), 1);
        assert_eq!(
            presentation.disclosures[0].claim_name,
            Some("given_name".to_string())
        );

        // JWT should be the same
        assert_eq!(presentation.issuer_jwt, holder_jwt.sd_jwt.issuer_jwt);
    }

    #[test]
    fn test_holder_create_presentation_multiple_claims() {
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

        let holder_jwt = HolderSdJwt::parse(&issued.serialized).unwrap();

        // Create presentation with given_name and email
        let presentation = holder_jwt
            .create_presentation(&["given_name", "email"])
            .unwrap();

        assert_eq!(presentation.disclosures.len(), 2);

        let claim_names: Vec<_> = presentation
            .disclosures
            .iter()
            .filter_map(|d| d.claim_name.clone())
            .collect();

        assert!(claim_names.contains(&"given_name".to_string()));
        assert!(claim_names.contains(&"email".to_string()));
    }

    #[test]
    fn test_holder_create_presentation_with_kb() {
        let issuer_key = get_test_issuer_key();
        let holder_key = get_test_holder_key();

        let claims = json!({
            "sub": "user123",
            "given_name": "John"
        });

        let issued = issue_sd_jwt(
            &issuer_key,
            "https://example.com/issuer",
            claims,
            &["given_name"],
            &SdJwtConfig::default(),
            None,
            None,
        )
        .unwrap();

        let holder_jwt = HolderSdJwt::parse(&issued.serialized).unwrap();

        let kb_params = KeyBindingParams {
            holder_key,
            audience: "https://verifier.example.com".to_string(),
            nonce: "test-nonce-12345".to_string(),
        };

        let presentation_with_kb = holder_jwt
            .create_presentation_with_kb(&["given_name"], &kb_params)
            .unwrap();

        // Should be parseable as SD-JWT+KB
        let parsed = SdJwtKb::parse(&presentation_with_kb).unwrap();
        assert_eq!(parsed.sd_jwt.disclosures.len(), 1);
        assert!(!parsed.key_binding_jwt.is_empty());

        // KB-JWT should have the right format
        let kb_parts: Vec<&str> = parsed.key_binding_jwt.split('.').collect();
        assert_eq!(kb_parts.len(), 3);
    }

    #[test]
    fn test_sd_hash_computation() {
        // Test that sd_hash is computed correctly
        let sd_jwt = SdJwt::new(
            "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig".to_string(),
            vec![],
        );

        let serialized = sd_jwt.serialize();
        let sd_hash = compute_sd_hash(&serialized);

        // sd_hash should be a valid base64url string
        assert!(!sd_hash.is_empty());
        assert!(base64_url::decode(&sd_hash).is_ok());

        // Same input should produce same hash
        let sd_hash2 = compute_sd_hash(&serialized);
        assert_eq!(sd_hash, sd_hash2);
    }

    #[test]
    fn test_empty_presentation() {
        let issuer_key = get_test_issuer_key();
        let claims = json!({
            "sub": "user123",
            "given_name": "John"
        });

        let issued = issue_sd_jwt(
            &issuer_key,
            "https://example.com/issuer",
            claims,
            &["given_name"],
            &SdJwtConfig::default(),
            None,
            None,
        )
        .unwrap();

        let holder_jwt = HolderSdJwt::parse(&issued.serialized).unwrap();

        // Create presentation without disclosing anything
        let presentation = holder_jwt.create_presentation(&[]).unwrap();

        // Should have no disclosures
        assert_eq!(presentation.disclosures.len(), 0);

        // But should still have the JWT
        assert_eq!(presentation.issuer_jwt, holder_jwt.sd_jwt.issuer_jwt);
    }
}
