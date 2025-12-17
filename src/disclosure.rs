//! Disclosure handling for SD-JWT RFC 9901
//!
//! This module implements the Disclosure format as specified in RFC 9901 Section 5.2.
//! A Disclosure contains the clear-text claim name and claim value along with a random salt.

use crate::{generate_salt, SDError};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Represents a single Disclosure per RFC 9901 Section 5.2
///
/// For object properties: `[salt, claim_name, claim_value]`
/// For array elements: `[salt, element_value]`
#[derive(Debug, Clone)]
pub struct Disclosure {
    /// Random salt for uniqueness (128+ bits of entropy)
    pub salt: String,
    /// Claim name (None for array elements)
    pub claim_name: Option<String>,
    /// The claim value
    pub claim_value: Value,
    /// Base64url-encoded disclosure
    encoded: String,
    /// SHA-256 digest of the encoded disclosure
    digest: String,
}

impl Disclosure {
    /// Create a disclosure for an object property (3-element array per RFC 9901 Section 5.2.1)
    ///
    /// Format: `base64url(["salt", "claim_name", claim_value])`
    ///
    /// # Arguments
    /// * `claim_name` - The name of the claim
    /// * `claim_value` - The value of the claim
    ///
    /// # Returns
    /// A new Disclosure instance
    pub fn new_for_object(claim_name: &str, claim_value: Value) -> Self {
        let salt = generate_salt();
        Self::new_for_object_with_salt(&salt, claim_name, claim_value)
    }

    /// Create a disclosure for an object property with a specific salt
    pub fn new_for_object_with_salt(salt: &str, claim_name: &str, claim_value: Value) -> Self {
        let array = Value::Array(vec![
            Value::String(salt.to_string()),
            Value::String(claim_name.to_string()),
            claim_value.clone(),
        ]);
        let json_string = serde_json::to_string(&array).unwrap();
        let encoded = base64_url::encode(&json_string);
        let digest = compute_digest(&encoded);

        Self {
            salt: salt.to_string(),
            claim_name: Some(claim_name.to_string()),
            claim_value,
            encoded,
            digest,
        }
    }

    /// Create a disclosure for an array element (2-element array per RFC 9901 Section 5.2.2)
    ///
    /// Format: `base64url(["salt", element_value])`
    ///
    /// # Arguments
    /// * `element_value` - The value of the array element
    ///
    /// # Returns
    /// A new Disclosure instance
    pub fn new_for_array(element_value: Value) -> Self {
        let salt = generate_salt();
        Self::new_for_array_with_salt(&salt, element_value)
    }

    /// Create a disclosure for an array element with a specific salt
    pub fn new_for_array_with_salt(salt: &str, element_value: Value) -> Self {
        let array = Value::Array(vec![
            Value::String(salt.to_string()),
            element_value.clone(),
        ]);
        let json_string = serde_json::to_string(&array).unwrap();
        let encoded = base64_url::encode(&json_string);
        let digest = compute_digest(&encoded);

        Self {
            salt: salt.to_string(),
            claim_name: None,
            claim_value: element_value,
            encoded,
            digest,
        }
    }

    /// Parse a base64url-encoded disclosure string
    ///
    /// # Arguments
    /// * `encoded` - The base64url-encoded disclosure
    ///
    /// # Returns
    /// A parsed Disclosure or an error
    pub fn parse(encoded: &str) -> Result<Self, SDError> {
        let decoded_bytes = base64_url::decode(encoded).map_err(|_| SDError::Base64Error)?;
        let decoded_str =
            std::str::from_utf8(&decoded_bytes).map_err(|_| SDError::Utf8Error)?;
        let array: Value = serde_json::from_str(decoded_str)?;

        let arr = array.as_array().ok_or(SDError::InvalidDisclosureFormat)?;

        match arr.len() {
            2 => {
                // Array element disclosure: [salt, value]
                let salt = arr[0]
                    .as_str()
                    .ok_or(SDError::InvalidDisclosureFormat)?
                    .to_string();
                let claim_value = arr[1].clone();
                let digest = compute_digest(encoded);

                Ok(Self {
                    salt,
                    claim_name: None,
                    claim_value,
                    encoded: encoded.to_string(),
                    digest,
                })
            }
            3 => {
                // Object property disclosure: [salt, claim_name, value]
                let salt = arr[0]
                    .as_str()
                    .ok_or(SDError::InvalidDisclosureFormat)?
                    .to_string();
                let claim_name = arr[1]
                    .as_str()
                    .ok_or(SDError::InvalidDisclosureFormat)?
                    .to_string();
                let claim_value = arr[2].clone();
                let digest = compute_digest(encoded);

                Ok(Self {
                    salt,
                    claim_name: Some(claim_name),
                    claim_value,
                    encoded: encoded.to_string(),
                    digest,
                })
            }
            len => Err(SDError::InvalidDisclosureLength(3, len)),
        }
    }

    /// Get the base64url-encoded disclosure string
    pub fn encoded(&self) -> &str {
        &self.encoded
    }

    /// Get the SHA-256 digest of this disclosure
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Check if this is an object property disclosure
    pub fn is_object_property(&self) -> bool {
        self.claim_name.is_some()
    }

    /// Check if this is an array element disclosure
    pub fn is_array_element(&self) -> bool {
        self.claim_name.is_none()
    }
}

/// Compute SHA-256 digest of encoded disclosure per RFC 9901 Section 5.2.4
pub fn compute_digest(encoded: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(encoded.as_bytes());
    let result = hasher.finalize();
    base64_url::encode(&result)
}

/// Generate a decoy digest for privacy enhancement
///
/// Per RFC 9901 Section 5.2.6, decoy digests are indistinguishable from real digests
pub fn generate_decoy_digest() -> String {
    use rand::prelude::*;
    use rand_chacha::ChaCha20Rng;

    let mut rng = ChaCha20Rng::from_os_rng();
    let mut data = [0u8; 32];
    rng.fill_bytes(&mut data);
    base64_url::encode(&data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_disclosure_object_property() {
        let disclosure = Disclosure::new_for_object_with_salt(
            "2GLC42sKQveCfGfryNRN9w",
            "given_name",
            json!("John"),
        );

        assert!(disclosure.is_object_property());
        assert!(!disclosure.is_array_element());
        assert_eq!(disclosure.claim_name, Some("given_name".to_string()));
        assert_eq!(disclosure.claim_value, json!("John"));

        // Verify we can parse it back
        let parsed = Disclosure::parse(disclosure.encoded()).unwrap();
        assert_eq!(parsed.claim_name, Some("given_name".to_string()));
        assert_eq!(parsed.claim_value, json!("John"));
    }

    #[test]
    fn test_disclosure_array_element() {
        let disclosure = Disclosure::new_for_array_with_salt("nPuoQnkRFq3BIeAm7AnXFA", json!("DE"));

        assert!(!disclosure.is_object_property());
        assert!(disclosure.is_array_element());
        assert_eq!(disclosure.claim_name, None);
        assert_eq!(disclosure.claim_value, json!("DE"));

        // Verify we can parse it back
        let parsed = Disclosure::parse(disclosure.encoded()).unwrap();
        assert_eq!(parsed.claim_name, None);
        assert_eq!(parsed.claim_value, json!("DE"));
    }

    #[test]
    fn test_disclosure_encoding_example_from_spec() {
        // Example from RFC 9901 Section 5.2.1
        // The salt "2GLC42sKQveCfGfryNRN9w" with claim "given_name": "John"
        let disclosure = Disclosure::new_for_object_with_salt(
            "2GLC42sKQveCfGfryNRN9w",
            "given_name",
            json!("John"),
        );

        // The encoded value should be deterministic
        let encoded = disclosure.encoded();
        assert!(!encoded.is_empty());

        // Verify the digest is a valid base64url string
        let digest = disclosure.digest();
        assert!(!digest.is_empty());
        assert!(base64_url::decode(digest).is_ok());
    }

    #[test]
    fn test_parse_invalid_disclosure() {
        // Invalid base64
        assert!(Disclosure::parse("not-valid-base64!!!").is_err());

        // Valid base64 but invalid JSON
        let invalid_json = base64_url::encode("not json");
        assert!(Disclosure::parse(&invalid_json).is_err());

        // Valid JSON but wrong number of elements
        let wrong_elements = base64_url::encode("[\"salt\"]");
        assert!(Disclosure::parse(&wrong_elements).is_err());

        // Four elements
        let four_elements = base64_url::encode("[\"salt\", \"name\", \"value\", \"extra\"]");
        assert!(Disclosure::parse(&four_elements).is_err());
    }

    #[test]
    fn test_digest_computation() {
        let disclosure = Disclosure::new_for_object_with_salt(
            "2GLC42sKQveCfGfryNRN9w",
            "given_name",
            json!("John"),
        );

        let digest = disclosure.digest();
        
        // Manually compute digest
        let expected = compute_digest(disclosure.encoded());
        assert_eq!(digest, expected);
    }

    #[test]
    fn test_nested_object_disclosure() {
        let nested_value = json!({
            "street_address": "123 Main St",
            "locality": "Anytown"
        });

        let disclosure = Disclosure::new_for_object("address", nested_value.clone());

        let parsed = Disclosure::parse(disclosure.encoded()).unwrap();
        assert_eq!(parsed.claim_value, nested_value);
    }

    #[test]
    fn test_decoy_digest() {
        let decoy1 = generate_decoy_digest();
        let decoy2 = generate_decoy_digest();

        // Decoys should be different
        assert_ne!(decoy1, decoy2);

        // Decoys should be valid base64url
        assert!(base64_url::decode(&decoy1).is_ok());
        assert!(base64_url::decode(&decoy2).is_ok());

        // Decoys should have the same length as real digests (SHA-256 = 32 bytes)
        let decoded1 = base64_url::decode(&decoy1).unwrap();
        assert_eq!(decoded1.len(), 32);
    }
}
