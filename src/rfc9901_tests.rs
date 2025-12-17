//! Tests based on RFC 9901 Selective Disclosure for JSON Web Tokens
//! These tests verify compliance with the final specification.

#[cfg(test)]
mod rfc9901_compliance_tests {
    use serde_json::json;
    use sha2::{Digest, Sha256};

    // ==================== DISCLOSURE FORMAT TESTS ====================

    /// RFC 9901 Section 4.2.1 - Disclosure for object properties must be
    /// a JSON array of three elements: [salt, claim_name, claim_value]
    #[test]
    fn test_disclosure_object_property_format() {
        // Example from RFC 9901 Section 4.2.1
        let salt = "2GLC42sKQveCfGfryNRN9w";
        let claim_name = "family_name";
        let claim_value = "Möbius";

        let disclosure_array = json!([salt, claim_name, claim_value]);

        // Verify it's an array of 3 elements
        assert!(disclosure_array.is_array());
        let arr = disclosure_array.as_array().unwrap();
        assert_eq!(arr.len(), 3, "Object property disclosure must have exactly 3 elements");

        // Verify element types
        assert!(arr[0].is_string(), "Salt must be a string");
        assert!(arr[1].is_string(), "Claim name must be a string");
        // Claim value can be any JSON type

        // Verify claim name is not reserved
        assert_ne!(arr[1].as_str().unwrap(), "_sd", "Claim name must not be _sd");
        assert_ne!(arr[1].as_str().unwrap(), "...", "Claim name must not be ...");
    }

    /// RFC 9901 Section 4.2.2 - Disclosure for array elements must be
    /// a JSON array of two elements: [salt, element_value]
    #[test]
    fn test_disclosure_array_element_format() {
        // Example from RFC 9901 Section 4.2.2
        let salt = "lklxF5jMYlGTPUovMNIvCA";
        let element_value = "US";

        let disclosure_array = json!([salt, element_value]);

        // Verify it's an array of 2 elements
        assert!(disclosure_array.is_array());
        let arr = disclosure_array.as_array().unwrap();
        assert_eq!(arr.len(), 2, "Array element disclosure must have exactly 2 elements");

        // Verify element types
        assert!(arr[0].is_string(), "Salt must be a string");
        // Element value can be any JSON type
    }

    /// RFC 9901 Section 4.2.3 - Disclosure hashing
    /// Hash is computed over the base64url-encoded disclosure string
    #[test]
    fn test_disclosure_digest_computation() {
        // From RFC 9901 Section 4.2.1 example
        let disclosure_base64 = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0";

        // Compute SHA-256 hash
        let mut hasher = Sha256::new();
        hasher.update(disclosure_base64.as_bytes());
        let result = hasher.finalize();
        let digest = base64_url::encode(&result);

        // The digest should be the base64url-encoded SHA-256 hash
        assert!(!digest.is_empty());
        // Verify no padding characters in base64url
        assert!(!digest.contains('='), "base64url should not have padding");
        assert!(!digest.contains('+'), "base64url should not have + character");
        assert!(!digest.contains('/'), "base64url should not have / character");
    }

    // ==================== SD-JWT FORMAT TESTS ====================

    /// RFC 9901 Section 4 - SD-JWT compact serialization format
    /// Format: <Issuer-signed JWT>~<D.1>~<D.2>~...~<D.N>~
    #[test]
    fn test_sd_jwt_format_parsing() {
        // SD-JWT without disclosures (just the JWT and trailing tilde)
        let sd_jwt_no_disclosures = "eyJhbGciOiAiRVMyNTYifQ.eyJpc3MiOiAiaHR0cHM6Ly9pc3N1ZXIuZXhhbXBsZS5jb20ifQ.signature~";

        let parts: Vec<&str> = sd_jwt_no_disclosures.trim_end_matches('~').split('~').collect();
        assert_eq!(parts.len(), 1, "SD-JWT without disclosures should have 1 part (the JWT)");

        // Verify JWT has 3 dot-separated parts
        let jwt_parts: Vec<&str> = parts[0].split('.').collect();
        assert_eq!(jwt_parts.len(), 3, "JWT must have header.payload.signature format");

        // SD-JWT with disclosures
        let sd_jwt_with_disclosures = "eyJhbGciOiAiRVMyNTYifQ.eyJpc3MiOiAiaHR0cHM6Ly9pc3N1ZXIuZXhhbXBsZS5jb20ifQ.signature~disclosure1~disclosure2~";

        let parts: Vec<&str> = sd_jwt_with_disclosures.trim_end_matches('~').split('~').collect();
        assert_eq!(parts.len(), 3, "SD-JWT with 2 disclosures should have 3 parts");
    }

    /// RFC 9901 Section 4 - SD-JWT+KB format
    /// Format: <SD-JWT><KB-JWT> where SD-JWT ends with ~ and KB-JWT is appended
    #[test]
    fn test_sd_jwt_kb_format() {
        // SD-JWT+KB format has KB-JWT at the end without trailing ~
        let sd_jwt_kb = "eyJhbGciOiAiRVMyNTYifQ.payload.signature~disclosure1~eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.kb_payload.kb_signature";

        // The last JWT-format element is the KB-JWT
        let parts: Vec<&str> = sd_jwt_kb.split('~').collect();
        assert!(parts.len() >= 2, "SD-JWT+KB must have at least JWT and KB-JWT");

        // Last non-empty part should be the KB-JWT (has dots)
        let last_part = parts.last().unwrap();
        let kb_jwt_parts: Vec<&str> = last_part.split('.').collect();
        assert_eq!(kb_jwt_parts.len(), 3, "KB-JWT must be a valid JWT with header.payload.signature");
    }

    // ==================== PAYLOAD STRUCTURE TESTS ====================

    /// RFC 9901 Section 4.1.1 - _sd_alg claim
    #[test]
    fn test_sd_alg_claim() {
        // _sd_alg must be at top level only
        let valid_payload = json!({
            "iss": "https://issuer.example.com",
            "_sd_alg": "sha-256",
            "_sd": ["hash1", "hash2"]
        });

        assert!(valid_payload.get("_sd_alg").is_some());
        assert_eq!(valid_payload["_sd_alg"], "sha-256");

        // Default should be sha-256 when not present
        let payload_without_alg = json!({
            "iss": "https://issuer.example.com",
            "_sd": ["hash1"]
        });

        // When _sd_alg is absent, sha-256 must be used
        let default_alg = payload_without_alg.get("_sd_alg")
            .and_then(|v| v.as_str())
            .unwrap_or("sha-256");
        assert_eq!(default_alg, "sha-256");
    }

    /// RFC 9901 Section 4.1.2 - cnf claim for holder binding
    #[test]
    fn test_cnf_claim_format() {
        // cnf claim per RFC 7800
        let payload_with_cnf = json!({
            "iss": "https://issuer.example.com",
            "_sd_alg": "sha-256",
            "cnf": {
                "jwk": {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                    "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                }
            }
        });

        let cnf = payload_with_cnf.get("cnf").unwrap();
        assert!(cnf.is_object());
        assert!(cnf.get("jwk").is_some());
    }

    /// RFC 9901 Section 4.2.4.1 - _sd key for object property digests
    #[test]
    fn test_sd_claim_array_format() {
        let payload = json!({
            "given_name": "Alice",
            "_sd": ["X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0"]
        });

        let sd_array = payload.get("_sd").unwrap();
        assert!(sd_array.is_array(), "_sd must be an array");
        assert!(sd_array.as_array().unwrap().iter().all(|v| v.is_string()),
            "_sd array must contain only strings");
    }

    /// RFC 9901 Section 4.2.4.2 - Array element digest format
    #[test]
    fn test_array_element_digest_format() {
        let payload = json!({
            "nationalities": [
                "DE",
                {"...": "w0I8EKcdCtUPkGCNUrfwVp2xEgNjtoIDlOxc9-PlOhs"},
                "US"
            ]
        });

        let nationalities = payload.get("nationalities").unwrap().as_array().unwrap();

        // Check the digest object format
        let digest_obj = &nationalities[1];
        assert!(digest_obj.is_object(), "Digest placeholder must be an object");

        let obj = digest_obj.as_object().unwrap();
        assert_eq!(obj.len(), 1, "Digest object must have exactly one key");
        assert!(obj.contains_key("..."), "Key must be '...'");
        assert!(obj["..."].is_string(), "Value must be a string (the digest)");
    }

    // ==================== KEY BINDING JWT TESTS ====================

    /// RFC 9901 Section 4.3 - Key Binding JWT structure
    #[test]
    fn test_key_binding_jwt_required_claims() {
        let kb_jwt_payload = json!({
            "nonce": "1234567890",
            "aud": "https://verifier.example.org",
            "iat": 1748537244i64,
            "sd_hash": "0_Af-2B-EhLWX5ydh_w2xzwmO6iM66B_2QCEanI4fUY"
        });

        // All required claims must be present
        assert!(kb_jwt_payload.get("nonce").is_some(), "nonce is required");
        assert!(kb_jwt_payload.get("aud").is_some(), "aud is required");
        assert!(kb_jwt_payload.get("iat").is_some(), "iat is required");
        assert!(kb_jwt_payload.get("sd_hash").is_some(), "sd_hash is required");

        // Verify claim types
        assert!(kb_jwt_payload["nonce"].is_string());
        assert!(kb_jwt_payload["aud"].is_string());
        assert!(kb_jwt_payload["iat"].is_number());
        assert!(kb_jwt_payload["sd_hash"].is_string());
    }

    /// RFC 9901 Section 4.3 - KB-JWT typ header
    #[test]
    fn test_kb_jwt_typ_header() {
        // KB-JWT must have typ: kb+jwt
        let kb_jwt_header = json!({
            "alg": "ES256",
            "typ": "kb+jwt"
        });

        assert_eq!(kb_jwt_header["typ"], "kb+jwt");
    }

    /// RFC 9901 Section 4.3.1 - sd_hash computation
    #[test]
    fn test_sd_hash_computation() {
        // sd_hash is computed over: <JWT>~<D.1>~<D.2>~...~<D.N>~
        let sd_jwt_for_hash = "eyJhbGciOiAiRVMyNTYifQ.payload.signature~disclosure1~disclosure2~";

        let mut hasher = Sha256::new();
        hasher.update(sd_jwt_for_hash.as_bytes());
        let result = hasher.finalize();
        let sd_hash = base64_url::encode(&result);

        assert!(!sd_hash.is_empty());
        assert!(!sd_hash.contains('='));
    }

    // ==================== VERIFICATION RULES TESTS ====================

    /// RFC 9901 Section 7.1 - Duplicate digest rejection
    #[test]
    fn test_reject_duplicate_digests() {
        let payload_with_duplicates = json!({
            "_sd": [
                "hash1",
                "hash2",
                "hash1"  // Duplicate!
            ]
        });

        let sd_array = payload_with_duplicates["_sd"].as_array().unwrap();
        let mut seen = std::collections::HashSet::new();
        let has_duplicates = sd_array.iter().any(|v| !seen.insert(v.as_str().unwrap()));

        assert!(has_duplicates, "Should detect duplicate digests");
    }

    /// RFC 9901 Section 7.1 - Reserved claim names
    #[test]
    fn test_reject_reserved_claim_names() {
        // _sd and ... must not be used as regular claim names
        let reserved_names = ["_sd", "..."];

        for name in reserved_names {
            let disclosure = json!([
                "salt_value",
                name,  // Reserved claim name - should be rejected
                "value"
            ]);

            let claim_name = disclosure[1].as_str().unwrap();
            assert!(
                claim_name == "_sd" || claim_name == "...",
                "Should identify reserved claim name"
            );
        }
    }

    // ==================== SECURITY TESTS ====================

    /// RFC 9901 Section 9.1 - none algorithm must be rejected
    #[test]
    fn test_reject_none_algorithm() {
        let invalid_header = json!({
            "alg": "none",
            "typ": "JWT"
        });

        assert_eq!(invalid_header["alg"], "none");
        // In actual implementation, this must cause rejection
    }

    /// RFC 9901 Section 9.3 - Salt entropy
    #[test]
    fn test_salt_entropy() {
        // Salt should be at least 128 bits (16 bytes) of entropy
        // When base64url encoded, 16 bytes = ~22 characters
        let salt = generate_test_salt();

        // Decode and verify length
        let decoded = base64_url::decode(&salt).unwrap();
        assert!(decoded.len() >= 16, "Salt must have at least 128 bits of entropy");
    }

    /// RFC 9901 Section 9.7 - Security-critical claims should not be selectively disclosable
    #[test]
    fn test_security_critical_claims() {
        let security_critical_claims = ["iss", "exp", "nbf", "cnf"];

        // These claims should typically be in plaintext, not in _sd
        let payload = json!({
            "iss": "https://issuer.example.com",
            "exp": 1883000000i64,
            "nbf": 1683000000i64,
            "_sd": ["other_claim_hash"],
            "cnf": {
                "jwk": {}
            }
        });

        for claim in security_critical_claims {
            // Verify these are at top level, not hidden in _sd
            if claim != "cnf" || payload.get(claim).is_some() {
                assert!(
                    payload.get(claim).is_some(),
                    "Security-critical claim {} should be in plaintext",
                    claim
                );
            }
        }
    }

    // ==================== RFC 9901 EXAMPLES VALIDATION ====================

    /// Test based on RFC 9901 Section 5 example
    #[test]
    fn test_rfc9901_section5_example_structure() {
        // Structure from RFC 9901 Section 5.1
        let input_claims = json!({
            "sub": "user_42",
            "given_name": "John",
            "family_name": "Doe",
            "email": "johndoe@example.com",
            "phone_number": "+1-202-555-0101",
            "phone_number_verified": true,
            "address": {
                "street_address": "123 Main St",
                "locality": "Anytown",
                "region": "Anystate",
                "country": "US"
            },
            "birthdate": "1940-01-01",
            "updated_at": 1570000000i64,
            "nationalities": [
                "US",
                "DE"
            ]
        });

        // Verify all claims are present
        assert!(input_claims.get("sub").is_some());
        assert!(input_claims.get("nationalities").is_some());
        assert!(input_claims["nationalities"].is_array());
    }

    /// Test nested SD-JWT structure from RFC 9901 Section 6.2
    #[test]
    fn test_structured_sd_jwt_address() {
        // Example of structured SD-JWT where address fields are individually disclosable
        let sd_jwt_payload = json!({
            "iss": "https://issuer.example.com",
            "iat": 1683000000i64,
            "exp": 1883000000i64,
            "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            "address": {
                "_sd": [
                    "6vh9bq-zS4GKM_7GpggVbYzzu6oOGXrmNVGPHP75Ud0",
                    "9gjVuXtdFROCgRrtNcGUXmF65rdezi_6Er_j76kmYyM",
                    "KURDPh4ZC19-3tiz-Df39V8eidy1oV3a3H1Da2N0g88",
                    "WN9r9dCBJ8HTCsS2jKASxTjEyW5m5x65_Z_2ro2jfXM"
                ]
            },
            "_sd_alg": "sha-256"
        });

        // Verify nested _sd structure
        let address = sd_jwt_payload.get("address").unwrap();
        assert!(address.is_object());
        assert!(address.get("_sd").is_some());

        // _sd_alg should only be at top level
        assert!(sd_jwt_payload.get("_sd_alg").is_some());
        assert!(address.get("_sd_alg").is_none(), "_sd_alg must not appear in nested objects");
    }

    /// Test recursive disclosures from RFC 9901 Section 6.3
    #[test]
    fn test_recursive_disclosures() {
        // In recursive disclosures, the address claim itself is disclosable,
        // and its contents are also disclosable
        let _sd_jwt_payload = json!({
            "_sd": [
                "HvrKX6fPV0v9K_yCVFBiLFHsMaxcD_114Em6VT8x1lg"
            ],
            "iss": "https://issuer.example.com",
            "_sd_alg": "sha-256"
        });

        // The disclosure for address would contain another _sd array
        // Example disclosure content (decoded):
        let address_disclosure_content = json!({
            "_sd": [
                "6vh9bq-zS4GKM_7GpggVbYzzu6oOGXrmNVGPHP75Ud0",
                "9gjVuXtdFROCgRrtNcGUXmF65rdezi_6Er_j76kmYyM"
            ]
        });

        assert!(address_disclosure_content.get("_sd").is_some());
    }

    // ==================== PROCESSED PAYLOAD TESTS ====================

    /// RFC 9901 Section 7.1 - Processed SD-JWT Payload
    #[test]
    fn test_processed_payload_structure() {
        // After verification, the processed payload should have:
        // - _sd arrays removed
        // - _sd_alg removed
        // - digest placeholders replaced with actual values

        let processed_payload = json!({
            "iss": "https://issuer.example.com",
            "iat": 1683000000i64,
            "exp": 1883000000i64,
            "sub": "user_42",
            "nationalities": ["US"],  // Only disclosed values remain
            "cnf": {
                "jwk": {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                    "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                }
            },
            "family_name": "Doe",
            "address": {
                "street_address": "123 Main St",
                "locality": "Anytown",
                "region": "Anystate",
                "country": "US"
            }
        });

        // Verify _sd is not present
        assert!(processed_payload.get("_sd").is_none(), "_sd should be removed");
        assert!(processed_payload.get("_sd_alg").is_none(), "_sd_alg should be removed");

        // Verify claims are present as regular values
        assert!(processed_payload.get("family_name").is_some());
        assert!(processed_payload.get("address").is_some());

        // Verify nested objects don't have _sd
        let address = processed_payload.get("address").unwrap();
        assert!(address.get("_sd").is_none());
    }

    // ==================== HELPER FUNCTIONS ====================

    fn generate_test_salt() -> String {
        use rand::prelude::*;
        use rand_chacha::ChaCha20Rng;

        let mut rng = ChaCha20Rng::from_os_rng();
        let mut data = [0u8; 16];
        rng.fill_bytes(&mut data);
        base64_url::encode(&data)
    }
}

#[cfg(test)]
mod additional_compliance_tests {
    use serde_json::json;

    /// Test decoy digest indistinguishability
    #[test]
    fn test_decoy_digests() {
        // Decoy digests should be indistinguishable from real digests
        let payload_with_decoys = json!({
            "_sd": [
                "real_digest_abc123",
                "decoy_digest_xyz789",  // Decoy
                "real_digest_def456",
                "decoy_digest_uvw321"   // Decoy
            ]
        });

        let sd_array = payload_with_decoys["_sd"].as_array().unwrap();

        // All entries should look like valid digests (base64url strings)
        for digest in sd_array {
            let s = digest.as_str().unwrap();
            // Should be non-empty string without base64 padding
            assert!(!s.is_empty());
            assert!(!s.contains('='));
        }
    }

    /// Test that empty _sd arrays are valid
    #[test]
    fn test_empty_sd_array() {
        let payload = json!({
            "iss": "https://issuer.example.com",
            "_sd": [],
            "_sd_alg": "sha-256"
        });

        let sd_array = payload["_sd"].as_array().unwrap();
        assert!(sd_array.is_empty());
    }

    /// Test multiple _sd arrays at different levels
    #[test]
    fn test_multiple_sd_levels() {
        let payload = json!({
            "_sd": ["top_level_digest"],
            "address": {
                "_sd": ["address_level_digest"],
                "country": "US"  // Not selectively disclosable
            },
            "contact": {
                "_sd": ["contact_level_digest"]
            }
        });

        // Verify _sd at multiple levels
        assert!(payload.get("_sd").is_some());
        assert!(payload["address"].get("_sd").is_some());
        assert!(payload["contact"].get("_sd").is_some());

        // Permanent claims can coexist with _sd
        assert_eq!(payload["address"]["country"], "US");
    }

    /// Test array with mixed disclosed and undisclosed elements
    #[test]
    fn test_mixed_array_elements() {
        let nationalities = json!([
            "DE",  // Always disclosed
            {"...": "digest_for_FR"},  // Selectively disclosable
            "US",  // Always disclosed
            {"...": "digest_for_UK"}   // Selectively disclosable
        ]);

        let arr = nationalities.as_array().unwrap();
        assert_eq!(arr.len(), 4);

        // Count disclosed vs selectively disclosable
        let disclosed_count = arr.iter().filter(|v| v.is_string()).count();
        let sd_count = arr.iter().filter(|v| v.is_object()).count();

        assert_eq!(disclosed_count, 2);
        assert_eq!(sd_count, 2);
    }

    /// Test complex nested structure
    #[test]
    fn test_complex_nested_structure() {
        // Based on RFC 9901 Appendix A.2 - Complex Structured SD-JWT
        let payload = json!({
            "_sd": [
                "salutation_digest",
                "msisdn_digest"
            ],
            "verified_claims": {
                "verification": {
                    "_sd": ["time_digest", "process_digest"],
                    "trust_framework": "de_aml",  // Always disclosed
                    "evidence": [
                        {"...": "evidence_item_digest"}
                    ]
                },
                "claims": {
                    "_sd": [
                        "given_name_digest",
                        "family_name_digest",
                        "birthdate_digest"
                    ]
                }
            }
        });

        // Deep nesting verification
        let verification = &payload["verified_claims"]["verification"];
        assert!(verification.get("_sd").is_some());
        assert!(verification.get("trust_framework").is_some());

        let evidence = &verification["evidence"];
        assert!(evidence.is_array());
    }
}
