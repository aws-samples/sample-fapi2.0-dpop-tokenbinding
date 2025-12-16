"""
FAPI 2.0 DPoP Token Binding Lambda Authorizer
Validates DPoP (Demonstrable Proof of Possession) proofs and OAuth 2.0 access tokens

This Lambda function validates:
- DPoP proof JWT structure and signature
- Required DPoP claims (jti, htm, htu, iat)
- HTTP method and URI matching
- DPoP proof freshness (timestamp validation)
- Access token structure and claims
- Token binding between DPoP proof and access token (cnf claim)
- Nonce uniqueness for replay attack prevention

Returns:
- IAM Allow policy for valid DPoP-bound requests
- IAM Deny policy for invalid requests with detailed error context
"""

import json
import base64
import time
import os
import logging
import hashlib
import uuid
import boto3
from botocore.exceptions import ClientError
from typing import Dict, Any, Optional
import jwt as pyjwt
from jwt.exceptions import InvalidTokenError
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.backends import default_backend

# Configure logging
logger = logging.getLogger()
logger.setLevel(getattr(logging, os.environ.get('LOG_LEVEL', 'INFO')))

# Initialize AWS clients
dynamodb = boto3.resource('dynamodb')
secrets_client = boto3.client('secretsmanager')

# Environment variables
NONCE_TABLE_NAME = os.environ.get('NONCE_TABLE_NAME', 'dpop-nonces')
AUTH_SERVER_SECRET_ARN = os.environ.get('AUTH_SERVER_SECRET_ARN', '')

# FAPI 2.0 DPoP Constants
DPOP_MAX_AGE_SECONDS = 300  # 5 minutes max age for DPoP proof
DPOP_REQUIRED_CLAIMS = ['jti', 'htm', 'htu', 'iat', 'ath']  # ath required for FAPI 2.0
DPOP_REQUIRED_HEADER_FIELDS = ['typ', 'alg', 'jwk']
ALLOWED_DPOP_ALGORITHMS = ['ES256']  # FAPI 2.0 requires ES256 for DPoP


def decode_jwt_without_verification(jwt_token: str) -> Optional[Dict[str, Any]]:
    """
    Decode JWT header and payload without signature verification
    Used for initial inspection before full validation
    """
    try:
        parts = jwt_token.split('.')
        if len(parts) != 3:
            return None
        
        # Decode header and payload
        header_data = base64.urlsafe_b64decode(parts[0] + '==').decode('utf-8')
        payload_data = base64.urlsafe_b64decode(parts[1] + '==').decode('utf-8')
        
        return {
            'header': json.loads(header_data),
            'payload': json.loads(payload_data),
            'signature': parts[2]
        }
    except Exception as e:
        logger.error(f"JWT decode error: {str(e)}")
        return None


def validate_dpop_proof(dpop_jwt: str, http_method: str, http_uri: str, access_token: str, request_id: str) -> Optional[Dict[str, Any]]:
    """
    Validate DPoP proof JWT according to FAPI 2.0 Section 5.2.4
    
    Validates:
    1. JWT structure (header.payload.signature)
    2. Header: typ=dpop+jwt, alg=ES256, jwk present
    3. Payload: required claims (jti, htm, htu, iat, ath)
    4. HTTP method matches (htm claim)
    5. HTTP URI matches (htu claim)
    6. Access token hash matches (ath claim) - FAPI 2.0 requirement
    7. Timestamp freshness (within 5 minutes)
    8. Signature verification using public key from jwk header
    """
    try:
        # Decode JWT structure
        decoded = decode_jwt_without_verification(dpop_jwt)
        if not decoded:
            logger.warning(f"[{request_id}] Invalid DPoP JWT structure")
            return None
        
        header = decoded['header']
        payload = decoded['payload']
        
        # Validate header fields
        if header.get('typ') != 'dpop+jwt':
            logger.warning(f"[{request_id}] Invalid DPoP type header: {header.get('typ')}")
            return None
        
        if header.get('alg') not in ALLOWED_DPOP_ALGORITHMS:
            logger.warning(f"[{request_id}] Invalid DPoP algorithm: {header.get('alg')}")
            return None
        
        if 'jwk' not in header:
            logger.warning(f"[{request_id}] Missing jwk in DPoP header")
            return None
        
        # Validate JWK is a public key with required fields
        jwk = header['jwk']
        if jwk.get('kty') == 'EC':
            required_jwk_fields = ['kty', 'crv', 'x', 'y']
        elif jwk.get('kty') == 'RSA':
            required_jwk_fields = ['kty', 'e', 'n']
        else:
            logger.warning(f"[{request_id}] Unsupported JWK key type: {jwk.get('kty')}")
            return None
        
        missing_jwk_fields = [field for field in required_jwk_fields if field not in jwk]
        if missing_jwk_fields:
            logger.warning(f"[{request_id}] Missing JWK fields: {missing_jwk_fields}")
            return None
        
        # Ensure no private key material is present
        if 'd' in jwk:
            logger.warning(f"[{request_id}] JWK contains private key material")
            return None
        
        # Validate required claims
        missing_claims = [claim for claim in DPOP_REQUIRED_CLAIMS if claim not in payload]
        if missing_claims:
            logger.warning(f"[{request_id}] Missing DPoP claims: {missing_claims}")
            return None
        
        # Validate HTTP method matches
        if payload.get('htm') != http_method.upper():
            logger.warning(f"[{request_id}] HTTP method mismatch: {payload.get('htm')} != {http_method}")
            return None
        
        # Validate HTTP URI matches (normalize for comparison)
        normalized_htu = normalize_uri(payload.get('htu', ''))
        normalized_uri = normalize_uri(http_uri)
        if normalized_htu != normalized_uri:
            logger.warning(f"[{request_id}] HTTP URI mismatch: {normalized_htu} != {normalized_uri}")
            return None
        
        # Validate access token hash (ath claim) - FAPI 2.0 requirement
        token_hash = hashlib.sha256(access_token.encode('utf-8')).digest()
        expected_ath = base64.urlsafe_b64encode(token_hash).decode('utf-8').rstrip('=')
        actual_ath = payload.get('ath', '')
        
        if actual_ath != expected_ath:
            logger.warning(f"[{request_id}] Access token hash mismatch in DPoP proof")
            return None
        
        # Validate timestamp freshness
        current_time = int(time.time())
        dpop_iat = payload.get('iat', 0)
        age_seconds = current_time - dpop_iat
        
        if age_seconds > DPOP_MAX_AGE_SECONDS:
            logger.warning(f"[{request_id}] DPoP proof too old: {age_seconds} seconds")
            return None
        
        if age_seconds < -60:  # Allow 1 minute clock skew for future timestamps
            logger.warning(f"[{request_id}] DPoP proof timestamp in future: {age_seconds} seconds")
            return None
        
        # Verify signature using public key from jwk header
        try:
            # Convert JWK to public key
            from jwcrypto import jwk as jwk_module
            jwk_obj = jwk_module.JWK(**header['jwk'])
            public_key_pem = jwk_obj.export_to_pem()
            
            # Verify and decode JWT
            verified_payload = pyjwt.decode(
                dpop_jwt,
                public_key_pem,
                algorithms=[header['alg']],
                options={"verify_signature": True}
            )
            
            logger.info(f"[{request_id}] DPoP proof validated successfully")
            return {
                'header': header,
                'payload': verified_payload,
                'jti': verified_payload.get('jti'),
                'htm': verified_payload.get('htm'),
                'htu': verified_payload.get('htu'),
                'iat': verified_payload.get('iat')
            }
        except Exception as sig_error:
            logger.error(f"[{request_id}] DPoP signature verification failed: {str(sig_error)}")
            return None
        
    except Exception as e:
        logger.error(f"[{request_id}] DPoP validation error: {str(e)}")
        return None


def check_nonce_replay(jti: str, expiry_time: int, request_id: str) -> bool:
    """
    Check if DPoP nonce (jti) has been used before
    Store nonce in DynamoDB to prevent replay attacks
    
    Returns True if nonce is unique (not replayed), False if replay detected
    """
    try:
        table = dynamodb.Table(NONCE_TABLE_NAME)
        
        # Try to put item with condition that jti doesn't exist
        table.put_item(
            Item={
                'jti': jti,
                'expiry': expiry_time,
                'created_at': int(time.time()),
                'request_id': request_id
            },
            ConditionExpression='attribute_not_exists(jti)'
        )
        
        logger.info(f"[{request_id}] Nonce stored successfully: {jti}")
        return True
        
    except ClientError as e:
        if e.response['Error']['Code'] == 'ConditionalCheckFailedException':
            logger.warning(f"[{request_id}] Replay attack detected: nonce already used: {jti}")
            return False
        else:
            logger.error(f"[{request_id}] DynamoDB error: {str(e)}")
            return False
    except Exception as e:
        logger.error(f"[{request_id}] Nonce check error: {str(e)}")
        # Fail closed - deny request if we can't verify nonce uniqueness
        return False


def validate_access_token(access_token: str, request_id: str) -> Optional[Dict[str, Any]]:
    """
    Validate OAuth 2.0 access token structure and claims
    
    Validates:
    1. JWT structure
    2. Required claims (iss, sub, aud, exp, iat)
    3. Token expiration
    4. Token not-before time
    5. Presence of cnf (confirmation) claim for token binding
    """
    try:
        decoded = decode_jwt_without_verification(access_token)
        if not decoded:
            logger.warning(f"[{request_id}] Invalid access token structure")
            return None
        
        header = decoded['header']
        payload = decoded['payload']
        
        # Validate required claims
        required_claims = ['iss', 'sub', 'aud', 'exp', 'iat']
        missing_claims = [claim for claim in required_claims if claim not in payload]
        if missing_claims:
            logger.warning(f"[{request_id}] Missing access token claims: {missing_claims}")
            return None
        
        # Validate token expiration
        current_time = int(time.time())
        if payload.get('exp', 0) < current_time:
            logger.warning(f"[{request_id}] Access token expired")
            return None
        
        # Validate not-before time
        if payload.get('nbf', 0) > current_time:
            logger.warning(f"[{request_id}] Access token not yet valid")
            return None
        
        # Check for cnf claim (required for DPoP token binding)
        if 'cnf' not in payload:
            logger.warning(f"[{request_id}] Access token missing cnf claim for DPoP binding")
            return None
        
        logger.info(f"[{request_id}] Access token validated successfully")
        return {
            'header': header,
            'payload': payload,
            'iss': payload.get('iss'),
            'sub': payload.get('sub'),
            'aud': payload.get('aud'),
            'client_id': payload.get('client_id'),
            'cnf': payload.get('cnf')
        }
        
    except Exception as e:
        logger.error(f"[{request_id}] Access token validation error: {str(e)}")
        return None


def calculate_jwk_thumbprint(jwk: Dict[str, Any]) -> str:
    """
    Calculate JWK thumbprint according to RFC 7638
    
    Only includes required fields based on key type:
    - EC keys: crv, kty, x, y
    - RSA keys: e, kty, n
    """
    kty = jwk.get('kty')
    
    if kty == 'EC':
        # EC key: include crv, kty, x, y (alphabetically sorted)
        canonical_jwk_dict = {
            'crv': jwk['crv'],
            'kty': jwk['kty'],
            'x': jwk['x'],
            'y': jwk['y']
        }
    elif kty == 'RSA':
        # RSA key: include e, kty, n (alphabetically sorted)
        canonical_jwk_dict = {
            'e': jwk['e'],
            'kty': jwk['kty'],
            'n': jwk['n']
        }
    else:
        raise ValueError(f"Unsupported key type: {kty}")
    
    # Create canonical JSON representation (sorted keys, no whitespace)
    canonical_jwk = json.dumps(canonical_jwk_dict, sort_keys=True, separators=(',', ':'))
    
    # Calculate SHA-256 hash
    jwk_hash = hashlib.sha256(canonical_jwk.encode('utf-8')).digest()
    
    # Base64url encode (without padding)
    return base64.urlsafe_b64encode(jwk_hash).decode('utf-8').rstrip('=')


def validate_token_binding(dpop_proof: Dict[str, Any], access_token: Dict[str, Any], request_id: str) -> bool:
    """
    Validate token binding between DPoP proof and access token
    
    Verifies that the JWK thumbprint in the access token's cnf claim
    matches the public key used in the DPoP proof (RFC 7638 compliant)
    """
    try:
        # Get cnf claim from access token
        cnf = access_token.get('cnf', {})
        if not cnf:
            logger.warning(f"[{request_id}] Missing cnf claim in access token")
            return False
        
        # Get JWK thumbprint from cnf claim
        token_jkt = cnf.get('jkt')
        if not token_jkt:
            logger.warning(f"[{request_id}] Missing jkt in cnf claim")
            return False
        
        # Calculate JWK thumbprint from DPoP proof public key (RFC 7638)
        dpop_jwk = dpop_proof['header']['jwk']
        calculated_jkt = calculate_jwk_thumbprint(dpop_jwk)
        
        # Compare thumbprints
        if token_jkt != calculated_jkt:
            logger.warning(f"[{request_id}] Token binding validation failed: thumbprint mismatch")
            logger.debug(f"[{request_id}] Expected: {token_jkt}, Calculated: {calculated_jkt}")
            return False
        
        logger.info(f"[{request_id}] Token binding validated successfully")
        return True
        
    except Exception as e:
        logger.error(f"[{request_id}] Token binding validation error: {str(e)}")
        return False


def normalize_uri(uri: str) -> str:
    """
    Normalize URI for comparison according to RFC 3986
    - Remove fragment identifiers
    - Remove default ports (443 for https, 80 for http)
    - Normalize path (remove trailing slash for non-root paths)
    """
    if not uri:
        return ''
    
    try:
        # Remove fragment
        if '#' in uri:
            uri = uri.split('#')[0]
        
        # Parse URI components
        from urllib.parse import urlparse, urlunparse
        parsed = urlparse(uri)
        
        # Remove default ports
        netloc = parsed.netloc
        if ':443' in netloc and parsed.scheme == 'https':
            netloc = netloc.replace(':443', '')
        elif ':80' in netloc and parsed.scheme == 'http':
            netloc = netloc.replace(':80', '')
        
        # Normalize path (remove trailing slash except for root)
        path = parsed.path
        if path != '/' and path.endswith('/'):
            path = path.rstrip('/')
        
        # Reconstruct URI
        normalized = urlunparse((
            parsed.scheme,
            netloc,
            path,
            parsed.params,
            parsed.query,
            ''  # No fragment
        ))
        
        return normalized
    except Exception:
        return uri


def build_request_uri(event: Dict[str, Any]) -> str:
    """
    Build the full HTTP URI from API Gateway event
    Format: https://domain/path?query
    """
    headers = event.get('headers', {})
    host = headers.get('Host', headers.get('host', 'unknown'))
    
    # Check for forwarded protocol
    proto = headers.get('X-Forwarded-Proto', headers.get('x-forwarded-proto', 'https'))
    
    path = event.get('path', '/')
    query_string = event.get('queryStringParameters', {})
    
    # Build URI
    uri = f"{proto}://{host}{path}"
    
    # Add query string if present
    if query_string:
        query_parts = [f"{k}={v}" for k, v in sorted(query_string.items())]
        uri += '?' + '&'.join(query_parts)
    
    return uri


def generate_allow_policy(method_arn: str, access_token: Dict[str, Any], request_id: str) -> Dict[str, Any]:
    """
    Generate IAM Allow policy for successful DPoP validation
    """
    payload = access_token['payload']
    
    return {
        "principalId": payload.get('sub', 'unknown'),
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Allow",
                    "Resource": method_arn
                }
            ]
        },
        "context": {
            "userId": payload.get('sub', 'unknown'),
            "clientId": payload.get('client_id', 'unknown'),
            "issuer": payload.get('iss', 'unknown'),
            "dpopValidated": "true",
            "tokenBindingValidated": "true",
            "requestId": request_id,
            "authTime": str(int(time.time()))
        }
    }


def generate_deny_policy(reason: str, request_id: str) -> Dict[str, Any]:
    """
    Generate IAM Deny policy for failed DPoP validation
    """
    logger.warning(f"[{request_id}] Authorization denied: {reason}")
    
    return {
        "principalId": "unauthorized",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Action": "execute-api:Invoke",
                    "Effect": "Deny",
                    "Resource": "*"
                }
            ]
        },
        "context": {
            "reason": reason,
            "requestId": request_id,
            "deniedAt": str(int(time.time()))
        }
    }


def lambda_handler(event: Dict[str, Any], context) -> Dict[str, Any]:
    """
    FAPI 2.0 DPoP Token Binding Lambda Authorizer
    
    Validates DPoP proofs and OAuth 2.0 access tokens with token binding
    """
    request_id = context.aws_request_id if context else str(uuid.uuid4())
    start_time = time.time()
    
    logger.info(f"[{request_id}] DPoP authorization request started")
    
    try:
        # Extract headers (case-insensitive)
        headers = {k.lower(): v for k, v in event.get('headers', {}).items()}
        
        # Extract HTTP method and URI
        http_method = event.get('httpMethod', 'GET')
        http_uri = build_request_uri(event)
        
        logger.info(f"[{request_id}] Request: {http_method} {http_uri}")
        
        # Step 1: Extract Authorization header
        auth_header = headers.get('authorization', '')
        if not auth_header.startswith('DPoP '):
            logger.warning(f"[{request_id}] Missing or invalid Authorization header")
            return generate_deny_policy("Missing or invalid Authorization header", request_id)
        
        access_token = auth_header[5:]  # Remove 'DPoP ' prefix
        
        # Step 2: Extract DPoP header
        dpop_proof_jwt = headers.get('dpop', '')
        if not dpop_proof_jwt:
            logger.warning(f"[{request_id}] Missing DPoP header")
            return generate_deny_policy("Missing DPoP header", request_id)
        
        # Step 3: Validate DPoP proof (includes ath validation)
        dpop_proof = validate_dpop_proof(dpop_proof_jwt, http_method, http_uri, access_token, request_id)
        if not dpop_proof:
            return generate_deny_policy("Invalid DPoP proof", request_id)
        
        # Step 4: Check nonce for replay attack prevention
        jti = dpop_proof['jti']
        expiry_time = int(time.time()) + DPOP_MAX_AGE_SECONDS + 60  # Add buffer for TTL
        
        if not check_nonce_replay(jti, expiry_time, request_id):
            return generate_deny_policy("Replay attack detected", request_id)
        
        # Step 5: Validate access token
        validated_token = validate_access_token(access_token, request_id)
        if not validated_token:
            return generate_deny_policy("Invalid access token", request_id)
        
        # Step 6: Validate token binding
        if not validate_token_binding(dpop_proof, validated_token, request_id):
            return generate_deny_policy("Token binding validation failed", request_id)
        
        # Generate allow policy
        policy = generate_allow_policy(event.get('methodArn', '*'), validated_token, request_id)
        
        processing_time = (time.time() - start_time) * 1000
        logger.info(f"[{request_id}] Authorization successful (processing time: {processing_time:.2f}ms)")
        
        return policy
        
    except Exception as e:
        logger.error(f"[{request_id}] Authorization error: {str(e)}", exc_info=True)
        return generate_deny_policy(f"Authorization error: {str(e)}", request_id)
