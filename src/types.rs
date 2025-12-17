//! Core types and structures for SD-JWT RFC 9901
//!
//! This module defines the main data structures used throughout the library.

use crate::disclosure::Disclosure;
use crate::SDError;

use serde_json::Value;

/// SD-JWT reserved claim name for selective disclosure array
pub const SD_CLAIM: &str = "_sd";
/// SD-JWT reserved claim name for hash algorithm
pub const SD_ALG_CLAIM: &str = "_sd_alg";
/// SD-JWT reserved claim for array element digest
pub const ARRAY_DIGEST_KEY: &str = "...";
/// SD-JWT component separator per RFC 9901
pub const SD_JWT_SEPARATOR: char = '~';
/// Default hash algorithm
pub const DEFAULT_HASH_ALG: &str = "sha-256";

/// Supported hash algorithms per RFC 9901
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashAlgorithm {
    #[default]
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlgorithm {
    /// Get the string representation of the hash algorithm
    pub fn as_str(&self) -> &'static str {
        match self {
            HashAlgorithm::Sha256 => "sha-256",
            HashAlgorithm::Sha384 => "sha-384",
            HashAlgorithm::Sha512 => "sha-512",
        }
    }

    /// Parse a hash algorithm from its string representation
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "sha-256" => Some(HashAlgorithm::Sha256),
            "sha-384" => Some(HashAlgorithm::Sha384),
            "sha-512" => Some(HashAlgorithm::Sha512),
            _ => None,
        }
    }
}

/// Configuration for SD-JWT creation
#[derive(Debug, Clone)]
pub struct SdJwtConfig {
    /// Hash algorithm to use (default: SHA-256)
    pub hash_algorithm: HashAlgorithm,
    /// Whether to add decoy digests for privacy
    pub add_decoy_digests: bool,
    /// Number of decoy digests to add (if enabled)
    pub decoy_count: usize,
    /// Explicit JWT type for the header (e.g., "example+sd-jwt")
    pub explicit_type: Option<String>,
}

impl Default for SdJwtConfig {
    fn default() -> Self {
        Self {
            hash_algorithm: HashAlgorithm::Sha256,
            add_decoy_digests: false,
            decoy_count: 0,
            explicit_type: None,
        }
    }
}

/// Represents an SD-JWT (Issuer-signed JWT + Disclosures)
///
/// Per RFC 9901 Section 5, the format is:
/// `<Issuer-signed JWT>~<Disclosure 1>~<Disclosure 2>~...~<Disclosure N>~`
#[derive(Debug, Clone)]
pub struct SdJwt {
    /// The issuer-signed JWT
    pub issuer_jwt: String,
    /// List of disclosures
    pub disclosures: Vec<Disclosure>,
}

impl SdJwt {
    /// Create a new SD-JWT
    pub fn new(issuer_jwt: String, disclosures: Vec<Disclosure>) -> Self {
        Self {
            issuer_jwt,
            disclosures,
        }
    }

    /// Serialize the SD-JWT to the compact format
    ///
    /// Format: `<JWT>~<D.1>~<D.2>~...~<D.N>~`
    pub fn serialize(&self) -> String {
        let mut result = self.issuer_jwt.clone();
        result.push(SD_JWT_SEPARATOR);

        for disclosure in &self.disclosures {
            result.push_str(disclosure.encoded());
            result.push(SD_JWT_SEPARATOR);
        }

        result
    }

    /// Parse an SD-JWT from its compact serialization
    ///
    /// # Arguments
    /// * `serialized` - The serialized SD-JWT string
    ///
    /// # Returns
    /// An SdJwt instance or an error
    pub fn parse(serialized: &str) -> Result<Self, SDError> {
        // Split by the separator
        let parts: Vec<&str> = serialized.split(SD_JWT_SEPARATOR).collect();

        if parts.is_empty() {
            return Err(SDError::InvalidFormat);
        }

        let issuer_jwt = parts[0].to_string();
        if issuer_jwt.is_empty() {
            return Err(SDError::InvalidFormat);
        }

        // Validate that the JWT has the correct structure (3 parts separated by dots)
        let jwt_parts: Vec<&str> = issuer_jwt.split('.').collect();
        if jwt_parts.len() != 3 {
            return Err(SDError::InvalidFormat);
        }

        // Parse disclosures (skip empty strings which can occur due to trailing ~)
        let disclosures = parts[1..]
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| Disclosure::parse(s))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            issuer_jwt,
            disclosures,
        })
    }

    /// Get the number of disclosures
    pub fn disclosure_count(&self) -> usize {
        self.disclosures.len()
    }
}

/// Represents an SD-JWT+KB (SD-JWT with Key Binding JWT)
///
/// Per RFC 9901 Section 5.4, the format is:
/// `<SD-JWT>~<KB-JWT>` (note: no trailing ~ before KB-JWT)
#[derive(Debug, Clone)]
pub struct SdJwtKb {
    /// The SD-JWT component
    pub sd_jwt: SdJwt,
    /// The Key Binding JWT
    pub key_binding_jwt: String,
}

impl SdJwtKb {
    /// Create a new SD-JWT+KB
    pub fn new(sd_jwt: SdJwt, key_binding_jwt: String) -> Self {
        Self {
            sd_jwt,
            key_binding_jwt,
        }
    }

    /// Serialize the SD-JWT+KB to the compact format
    ///
    /// Format: `<JWT>~<D.1>~...~<D.N>~<KB-JWT>`
    pub fn serialize(&self) -> String {
        let sd_jwt_str = self.sd_jwt.serialize();
        // The SD-JWT serialization ends with ~, so we just append the KB-JWT
        format!("{}{}", sd_jwt_str, self.key_binding_jwt)
    }

    /// Parse an SD-JWT+KB from its compact serialization
    ///
    /// # Arguments
    /// * `serialized` - The serialized SD-JWT+KB string
    ///
    /// # Returns
    /// An SdJwtKb instance or an error
    pub fn parse(serialized: &str) -> Result<Self, SDError> {
        // Split by separator
        let parts: Vec<&str> = serialized.split(SD_JWT_SEPARATOR).collect();

        if parts.len() < 2 {
            return Err(SDError::InvalidFormat);
        }

        // The last non-empty part that looks like a JWT is the KB-JWT
        let last_part = parts.last().ok_or(SDError::InvalidFormat)?;
        
        // If the last part is empty, there's no KB-JWT
        if last_part.is_empty() {
            return Err(SDError::KeyBindingRequired);
        }

        // Check if the last part looks like a JWT (has 2 dots)
        if last_part.matches('.').count() != 2 {
            return Err(SDError::InvalidFormat);
        }

        let key_binding_jwt = last_part.to_string();

        // Everything before the last part is the SD-JWT
        let sd_jwt_serialized = parts[..parts.len() - 1].join(&SD_JWT_SEPARATOR.to_string());
        let sd_jwt_with_trailing = format!("{}{}", sd_jwt_serialized, SD_JWT_SEPARATOR);
        let sd_jwt = SdJwt::parse(&sd_jwt_with_trailing)?;

        Ok(Self {
            sd_jwt,
            key_binding_jwt,
        })
    }
}

/// Key Binding JWT payload per RFC 9901 Section 4.3
#[derive(Debug, Clone)]
pub struct KeyBindingJwtPayload {
    /// Issued at timestamp
    pub iat: u64,
    /// Audience
    pub aud: String,
    /// Nonce for freshness
    pub nonce: String,
    /// Hash of the SD-JWT
    pub sd_hash: String,
}

/// Parameters for creating a Key Binding JWT
#[derive(Debug, Clone)]
pub struct KeyBindingParams {
    /// Holder's private key (PEM format)
    pub holder_key: Vec<u8>,
    /// Target audience
    pub audience: String,
    /// Nonce value
    pub nonce: String,
}

/// Parameters for verifying a Key Binding JWT
#[derive(Debug, Clone)]
pub struct KeyBindingVerificationParams {
    /// Expected audience
    pub audience: String,
    /// Expected nonce
    pub nonce: String,
    /// Maximum age of the KB-JWT in seconds (optional)
    pub max_age: Option<u64>,
}

/// Processed SD-JWT payload after verification
#[derive(Debug, Clone)]
pub struct ProcessedPayload {
    /// The reconstructed claims
    pub claims: Value,
    /// The confirmation key (cnf claim) if present
    pub cnf: Option<Value>,
}

/// Issuer configuration
#[derive(Debug, Clone)]
pub struct IssuerConfig {
    /// Issuer's private key (PEM format)
    pub issuer_key: Vec<u8>,
    /// Issuer URL
    pub issuer_url: String,
    /// SD-JWT configuration
    pub sd_config: SdJwtConfig,
}

/// Verifier configuration
#[derive(Debug, Clone)]
pub struct VerifierConfig {
    /// Issuer's public key (PEM format)
    pub issuer_public_key: Vec<u8>,
    /// Expected issuer URL
    pub issuer_url: String,
    /// Whether key binding is required
    pub require_key_binding: bool,
    /// Key binding verification parameters
    pub kb_params: Option<KeyBindingVerificationParams>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_hash_algorithm_conversion() {
        assert_eq!(HashAlgorithm::Sha256.as_str(), "sha-256");
        assert_eq!(HashAlgorithm::Sha384.as_str(), "sha-384");
        assert_eq!(HashAlgorithm::Sha512.as_str(), "sha-512");

        assert_eq!(HashAlgorithm::from_str("sha-256"), Some(HashAlgorithm::Sha256));
        assert_eq!(HashAlgorithm::from_str("SHA-256"), Some(HashAlgorithm::Sha256));
        assert_eq!(HashAlgorithm::from_str("sha-384"), Some(HashAlgorithm::Sha384));
        assert_eq!(HashAlgorithm::from_str("sha-512"), Some(HashAlgorithm::Sha512));
        assert_eq!(HashAlgorithm::from_str("invalid"), None);
    }

    #[test]
    fn test_sd_jwt_config_default() {
        let config = SdJwtConfig::default();
        assert_eq!(config.hash_algorithm, HashAlgorithm::Sha256);
        assert!(!config.add_decoy_digests);
        assert_eq!(config.decoy_count, 0);
        assert!(config.explicit_type.is_none());
    }

    #[test]
    fn test_sd_jwt_serialization() {
        let disclosure = Disclosure::new_for_object_with_salt(
            "test_salt",
            "given_name",
            json!("John"),
        );

        let sd_jwt = SdJwt::new(
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.signature".to_string(),
            vec![disclosure.clone()],
        );

        let serialized = sd_jwt.serialize();
        
        // Should have the format: JWT~disclosure~
        assert!(serialized.starts_with("eyJ"));
        assert!(serialized.contains("~"));
        assert!(serialized.ends_with("~"));

        // Parse it back
        let parsed = SdJwt::parse(&serialized).unwrap();
        assert_eq!(parsed.issuer_jwt, sd_jwt.issuer_jwt);
        assert_eq!(parsed.disclosures.len(), 1);
    }

    #[test]
    fn test_sd_jwt_parse_empty_disclosures() {
        let serialized = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.signature~";
        let parsed = SdJwt::parse(serialized).unwrap();
        
        assert_eq!(parsed.disclosures.len(), 0);
    }

    #[test]
    fn test_sd_jwt_parse_invalid() {
        // Empty string
        assert!(SdJwt::parse("").is_err());

        // Just separators
        assert!(SdJwt::parse("~~~").is_err());

        // Invalid JWT structure
        assert!(SdJwt::parse("not.a.valid.jwt~").is_err());
    }

    #[test]
    fn test_sd_jwt_kb_serialization() {
        let disclosure = Disclosure::new_for_object("name", json!("Alice"));
        
        let sd_jwt = SdJwt::new(
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.issuer_sig".to_string(),
            vec![disclosure],
        );

        let kb_jwt = "eyJ0eXAiOiJrYitqd3QiLCJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJ2ZXJpZmllciJ9.kb_sig".to_string();

        let sd_jwt_kb = SdJwtKb::new(sd_jwt, kb_jwt.clone());
        let serialized = sd_jwt_kb.serialize();

        // Should end with the KB-JWT, not with ~
        assert!(serialized.ends_with(&kb_jwt));
        assert!(!serialized.ends_with("~"));

        // Parse it back
        let parsed = SdJwtKb::parse(&serialized).unwrap();
        assert_eq!(parsed.key_binding_jwt, kb_jwt);
        assert_eq!(parsed.sd_jwt.disclosures.len(), 1);
    }

    #[test]
    fn test_sd_jwt_kb_parse_no_kb() {
        // SD-JWT without KB-JWT should fail when parsing as SD-JWT+KB
        let serialized = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.signature~";
        assert!(SdJwtKb::parse(serialized).is_err());
    }
}
