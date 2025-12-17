#!/usr/bin/env python3
"""
Create an SD-JWT using the Python sd-jwt library for interop testing.

This script creates an SD-JWT with selectively disclosable claims and outputs:
- Line 1: The serialized SD-JWT
- Line 2: JSON of the expected disclosed claims
"""

import json
import sys
import os

# Add the sd-jwt-python source to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'sd-jwt-python', 'src'))

from sd_jwt.issuer import SDJWTIssuer
from sd_jwt.common import SDObj
from jwcrypto import jwk

def load_issuer_key():
    """Load the issuer private key from PEM file."""
    with open('issuer.pem', 'rb') as f:
        pem_data = f.read()
    
    # jwcrypto can import from PEM
    key = jwk.JWK.from_pem(pem_data)
    # Export and re-import to get a clean key without kid (if any issue)
    key_dict = key.export(as_dict=True, private_key=True)
    # Remove kid if present to avoid duplicate header issues
    if 'kid' in key_dict:
        del key_dict['kid']
    return jwk.JWK(**key_dict)

def main():
    # Load issuer key
    issuer_key = load_issuer_key()
    
    # Define user claims with selective disclosure markers
    # In this Python implementation, the KEY is wrapped in SDObj to mark it as SD
    user_claims = {
        "sub": "python_user_456",
        "iss": "https://example.com/issuer",
        "iat": 1700000000,
        "exp": 1893456000,
        SDObj("given_name"): "John",
        SDObj("family_name"): "Doe",
        SDObj("email"): "john.doe@example.com",
    }
    
    # Create the SD-JWT
    issuer = SDJWTIssuer(
        user_claims=user_claims,
        issuer_keys=issuer_key,  # Note: issuer_keys (plural)
        holder_key=None,
        sign_alg="RS256",  # Use RS256 since we have an RSA key
        add_decoy_claims=False,
    )
    
    # Get the serialized SD-JWT (issuer format includes all disclosures)
    sd_jwt_issuance = issuer.sd_jwt_issuance
    
    # Output line 1: The SD-JWT
    print(sd_jwt_issuance)
    
    # Output line 2: Expected claims after full disclosure
    expected_claims = {
        "sub": "python_user_456",
        "given_name": "John",
        "family_name": "Doe",
        "email": "john.doe@example.com",
    }
    print(json.dumps(expected_claims))

if __name__ == "__main__":
    main()
