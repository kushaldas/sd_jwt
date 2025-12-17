#!/usr/bin/env python3
"""
Verify an SD-JWT using the Python sd-jwt library for interop testing.

This script takes a serialized SD-JWT as a command line argument,
verifies it, and outputs the verified claims as JSON.
"""

import json
import sys
import os

# Add the sd-jwt-python source to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'sd-jwt-python', 'src'))

from sd_jwt.verifier import SDJWTVerifier
from jwcrypto import jwk

def load_issuer_key():
    """Load the issuer public key from PEM file."""
    with open('issuer.pem', 'rb') as f:
        pem_data = f.read()
    
    key = jwk.JWK.from_pem(pem_data)
    # Export and re-import to get a clean key
    key_dict = key.export(as_dict=True, private_key=False)
    # Remove kid if present
    if 'kid' in key_dict:
        del key_dict['kid']
    return jwk.JWK(**key_dict)

def get_issuer_public_key_callback(issuer, header):
    """Callback to provide the issuer's public key for verification."""
    # For testing, we just return the issuer key we loaded
    return load_issuer_key()

def main():
    if len(sys.argv) < 2:
        print("Usage: verify_sd_jwt.py <sd_jwt_presentation>", file=sys.stderr)
        sys.exit(1)
    
    sd_jwt_presentation = sys.argv[1]
    
    # Create verifier
    verifier = SDJWTVerifier(
        sd_jwt_presentation=sd_jwt_presentation,
        cb_get_issuer_key=get_issuer_public_key_callback,
        expected_aud=None,  # Not checking audience for this test
        expected_nonce=None,  # Not checking nonce for this test
    )
    
    # Get verified claims
    verified_claims = verifier.get_verified_payload()
    
    # Remove internal claims that aren't needed for comparison
    claims_to_output = {}
    for key, value in verified_claims.items():
        if not key.startswith('_'):  # Skip _sd, _sd_alg etc
            claims_to_output[key] = value
    
    # Output as JSON
    print(json.dumps(claims_to_output))

if __name__ == "__main__":
    main()
