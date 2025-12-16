#!/usr/bin/env python3
"""
Manual testing script for DPoP Lambda Authorizer
Generates valid DPoP proofs and access tokens for testing
"""

import json
import time
import hashlib
import base64
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
import jwt as pyjwt  # PyJWT library


def generate_ec_keypair():
    """Generate EC P-256 key pair"""
    private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
    public_key = private_key.public_key()
    
    return private_key, public_key


def create_jwk_dict(public_key):
    """Create JWK dictionary from EC public key"""
    public_numbers = public_key.public_numbers()
    
    return {
        'kty': 'EC',
        'crv': 'P-256',
        'x': base64.urlsafe_b64encode(
            public_numbers.x.to_bytes(32, byteorder='big')
        ).decode('utf-8').rstrip('='),
        'y': base64.urlsafe_b64encode(
            public_numbers.y.to_bytes(32, byteorder='big')
        ).decode('utf-8').rstrip('=')
    }


def calculate_jwk_thumbprint(jwk_dict):
    """Calculate JWK thumbprint per RFC 7638"""
    canonical = json.dumps({
        'crv': jwk_dict['crv'],
        'kty': jwk_dict['kty'],
        'x': jwk_dict['x'],
        'y': jwk_dict['y']
    }, sort_keys=True, separators=(',', ':'))
    
    hash_bytes = hashlib.sha256(canonical.encode('utf-8')).digest()
    return base64.urlsafe_b64encode(hash_bytes).decode('utf-8').rstrip('=')


def create_access_token(private_key, jkt):
    """Create OAuth 2.0 access token with cnf claim"""
    payload = {
        'iss': 'https://auth.example.com',
        'sub': 'user123',
        'aud': 'api.example.com',
        'client_id': 'client123',
        'exp': int(time.time()) + 3600,
        'iat': int(time.time()),
        'nbf': int(time.time()),
        'cnf': {
            'jkt': jkt
        }
    }
    
    return pyjwt.encode(payload, private_key, algorithm='ES256')


def create_dpop_proof(private_key, jwk_dict, access_token, method, uri):
    """Create DPoP proof JWT"""
    # Calculate access token hash
    token_hash = hashlib.sha256(access_token.encode('utf-8')).digest()
    ath = base64.urlsafe_b64encode(token_hash).decode('utf-8').rstrip('=')
    
    payload = {
        'jti': f'dpop-{int(time.time())}-{hash(access_token)}',
        'htm': method.upper(),
        'htu': uri,
        'iat': int(time.time()),
        'ath': ath
    }
    
    headers = {
        'typ': 'dpop+jwt',
        'alg': 'ES256',
        'jwk': jwk_dict
    }
    
    return pyjwt.encode(payload, private_key, algorithm='ES256', headers=headers)


def create_test_event(access_token, dpop_proof, method='GET', path='/resource'):
    """Create API Gateway Lambda authorizer event"""
    return {
        'type': 'REQUEST',
        'methodArn': 'arn:aws:execute-api:us-east-1:123456789012:abcdef123/prod/GET/resource',
        'httpMethod': method,
        'path': path,
        'queryStringParameters': {},
        'headers': {
            'Host': 'api.example.com',
            'Authorization': f'DPoP {access_token}',
            'DPoP': dpop_proof,
            'X-Forwarded-Proto': 'https'
        }
    }


def main():
    """Generate test tokens and event"""
    print("=" * 80)
    print("DPoP Lambda Authorizer - Manual Test Token Generator")
    print("=" * 80)
    print()
    
    # Configuration
    method = 'GET'
    uri = 'https://api.example.com/resource'
    
    print(f"Generating tokens for:")
    print(f"  Method: {method}")
    print(f"  URI: {uri}")
    print()
    
    # Generate key pair
    print("1. Generating EC P-256 key pair...")
    private_key, public_key = generate_ec_keypair()
    
    # Create JWK
    print("2. Creating JWK dictionary...")
    jwk_dict = create_jwk_dict(public_key)
    jkt = calculate_jwk_thumbprint(jwk_dict)
    print(f"   JWK Thumbprint: {jkt}")
    print()
    
    # Create access token
    print("3. Creating access token with cnf claim...")
    access_token = create_access_token(private_key, jkt)
    print(f"   Access Token: {access_token[:50]}...")
    print()
    
    # Create DPoP proof
    print("4. Creating DPoP proof...")
    dpop_proof = create_dpop_proof(private_key, jwk_dict, access_token, method, uri)
    print(f"   DPoP Proof: {dpop_proof[:50]}...")
    print()
    
    # Create test event
    print("5. Creating API Gateway event...")
    event = create_test_event(access_token, dpop_proof, method)
    print()
    
    # Output results
    print("=" * 80)
    print("TEST EVENT (saved as test_event.json)")
    print("=" * 80)
    print(json.dumps(event, indent=2))
    print()
    
    print("=" * 80)
    print("CURL COMMAND")
    print("=" * 80)
    print(f"curl -X {method} \\")
    print(f"  -H 'Authorization: DPoP {access_token}' \\")
    print(f"  -H 'DPoP: {dpop_proof}' \\")
    print(f"  {uri}")
    print()
    
    print("=" * 80)
    print("POSTMAN SETUP")
    print("=" * 80)
    print("Headers:")
    print(f"  Authorization: DPoP {access_token}")
    print(f"  DPoP: {dpop_proof}")
    print()
    
    # Determine output directory (save in tests/ folder if script is in tests/)
    import os
    script_dir = os.path.dirname(os.path.abspath(__file__))
    
    # Save to file
    output_file = os.path.join(script_dir, 'test_event.json')
    with open(output_file, 'w') as f:
        json.dump(event, f, indent=2)
    
    print(f"✓ Test event saved to {output_file}")
    print()
    
    # Test with invalid scenarios
    print("=" * 80)
    print("INVALID TEST CASES")
    print("=" * 80)
    
    # Wrong method
    print("\n1. Wrong HTTP Method (should fail):")
    wrong_method_proof = create_dpop_proof(private_key, jwk_dict, access_token, 'POST', uri)
    wrong_method_event = create_test_event(access_token, wrong_method_proof, 'GET')
    output_file = os.path.join(script_dir, 'test_event_wrong_method.json')
    with open(output_file, 'w') as f:
        json.dump(wrong_method_event, f, indent=2)
    print(f"   ✓ Saved to {output_file}")
    
    # Wrong URI
    print("\n2. Wrong URI (should fail):")
    wrong_uri_proof = create_dpop_proof(private_key, jwk_dict, access_token, method, 
                                        'https://api.example.com/other')
    wrong_uri_event = create_test_event(access_token, wrong_uri_proof, method)
    output_file = os.path.join(script_dir, 'test_event_wrong_uri.json')
    with open(output_file, 'w') as f:
        json.dump(wrong_uri_event, f, indent=2)
    print(f"   ✓ Saved to {output_file}")
    
    # Missing ath (create DPoP without ath claim)
    print("\n3. Missing ath claim (should fail):")
    payload_no_ath = {
        'jti': f'dpop-{int(time.time())}-noath',
        'htm': method.upper(),
        'htu': uri,
        'iat': int(time.time())
        # No 'ath' claim
    }
    headers_dpop = {
        'typ': 'dpop+jwt',
        'alg': 'ES256',
        'jwk': jwk_dict
    }
    dpop_no_ath = pyjwt.encode(payload_no_ath, private_key, algorithm='ES256', headers=headers_dpop)
    no_ath_event = create_test_event(access_token, dpop_no_ath, method)
    output_file = os.path.join(script_dir, 'test_event_no_ath.json')
    with open(output_file, 'w') as f:
        json.dump(no_ath_event, f, indent=2)
    print(f"   ✓ Saved to {output_file}")
    
    print()
    print("=" * 80)
    print("NEXT STEPS")
    print("=" * 80)
    print("1. Test locally with the Lambda function:")
    print("   python tests/test_local.py")
    print()
    print("2. Run automated tests:")
    print("   python -m pytest tests/test_lambda_dpop.py -v")
    print()
    print("3. Deploy to AWS Lambda and test with API Gateway")
    print()
    print("4. Use generated curl command or Postman to test against deployed API")
    print()


if __name__ == '__main__':
    main()
