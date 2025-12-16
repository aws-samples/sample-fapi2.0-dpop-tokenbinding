"""
Unit tests for FAPI 2.0 DPoP Token Binding Lambda Authorizer
"""

import json
import time
import hashlib
import base64
import unittest
from unittest.mock import Mock, patch, MagicMock
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
import jwt as pyjwt
from jwcrypto import jwk as jwk_module
import lambda_function_dpop as dpop_lambda


class TestDPoPAuthorizer(unittest.TestCase):
    """Test suite for DPoP authorizer"""
    
    def setUp(self):
        """Set up test fixtures"""
        # Generate EC key pair for testing
        self.private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        self.public_key = self.private_key.public_key()
        
        # Get PEM format for JWT library
        private_pem = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        public_pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        self.signing_key = self.private_key
        self.verifying_key = self.public_key
        self.private_pem = private_pem
        self.public_pem = public_pem
        
        # Create JWK dict for DPoP header
        public_numbers = self.public_key.public_numbers()
        self.jwk_dict = {
            'kty': 'EC',
            'crv': 'P-256',
            'x': base64.urlsafe_b64encode(
                public_numbers.x.to_bytes(32, byteorder='big')
            ).decode('utf-8').rstrip('='),
            'y': base64.urlsafe_b64encode(
                public_numbers.y.to_bytes(32, byteorder='big')
            ).decode('utf-8').rstrip('=')
        }
        
        # Calculate JWK thumbprint
        self.jkt = dpop_lambda.calculate_jwk_thumbprint(self.jwk_dict)
        
        # Test data
        self.test_uri = 'https://api.example.com/resource'
        self.test_method = 'GET'
        self.request_id = 'test-request-123'
    
    def create_access_token(self, include_cnf=True):
        """Create a mock access token with cnf claim"""
        payload = {
            'iss': 'https://auth.example.com',
            'sub': 'user123',
            'aud': 'api.example.com',
            'client_id': 'client123',
            'exp': int(time.time()) + 3600,
            'iat': int(time.time()),
            'nbf': int(time.time())
        }
        
        if include_cnf:
            payload['cnf'] = {'jkt': self.jkt}
        
        return pyjwt.encode(payload, self.signing_key, algorithm='ES256')
    
    def create_dpop_proof(self, access_token, method='GET', uri=None, include_ath=True, 
                         custom_claims=None, custom_header=None):
        """Create a DPoP proof JWT"""
        if uri is None:
            uri = self.test_uri
        
        # Calculate access token hash
        token_hash = hashlib.sha256(access_token.encode('utf-8')).digest()
        ath = base64.urlsafe_b64encode(token_hash).decode('utf-8').rstrip('=')
        
        payload = {
            'jti': f'dpop-{int(time.time())}-{hash(access_token)}',
            'htm': method.upper(),
            'htu': uri,
            'iat': int(time.time())
        }
        
        if include_ath:
            payload['ath'] = ath
        
        if custom_claims:
            payload.update(custom_claims)
        
        header = {
            'typ': 'dpop+jwt',
            'alg': 'ES256',
            'jwk': self.jwk_dict
        }
        
        if custom_header:
            header.update(custom_header)
        
        return pyjwt.encode(payload, self.signing_key, algorithm='ES256', headers=header)
    
    def create_api_gateway_event(self, access_token, dpop_proof, method='GET', 
                                 path='/resource', query_params=None):
        """Create a mock API Gateway event"""
        return {
            'type': 'REQUEST',
            'methodArn': 'arn:aws:execute-api:us-east-1:123456789012:abcdef123/prod/GET/resource',
            'httpMethod': method,
            'path': path,
            'queryStringParameters': query_params or {},
            'headers': {
                'Host': 'api.example.com',
                'Authorization': f'DPoP {access_token}',
                'DPoP': dpop_proof,
                'X-Forwarded-Proto': 'https'
            }
        }
    
    @patch('lambda_function_dpop.dynamodb')
    def test_valid_dpop_request(self, mock_dynamodb):
        """Test successful DPoP validation"""
        # Mock DynamoDB
        mock_table = MagicMock()
        mock_dynamodb.Table.return_value = mock_table
        mock_table.put_item.return_value = {}
        
        # Create tokens
        access_token = self.create_access_token()
        dpop_proof = self.create_dpop_proof(access_token)
        
        # Create event
        event = self.create_api_gateway_event(access_token, dpop_proof)
        context = Mock(aws_request_id=self.request_id)
        
        # Execute
        result = dpop_lambda.lambda_handler(event, context)
        
        # Assertions
        self.assertEqual(result['policyDocument']['Statement'][0]['Effect'], 'Allow')
        self.assertEqual(result['context']['dpopValidated'], 'true')
        self.assertEqual(result['context']['tokenBindingValidated'], 'true')
    
    @patch('lambda_function_dpop.dynamodb')
    def test_missing_authorization_header(self, mock_dynamodb):
        """Test missing Authorization header"""
        access_token = self.create_access_token()
        dpop_proof = self.create_dpop_proof(access_token)
        
        event = self.create_api_gateway_event(access_token, dpop_proof)
        del event['headers']['Authorization']
        
        context = Mock(aws_request_id=self.request_id)
        result = dpop_lambda.lambda_handler(event, context)
        
        self.assertEqual(result['policyDocument']['Statement'][0]['Effect'], 'Deny')
        self.assertIn('Authorization header', result['context']['reason'])
    
    @patch('lambda_function_dpop.dynamodb')
    def test_missing_dpop_header(self, mock_dynamodb):
        """Test missing DPoP header"""
        access_token = self.create_access_token()
        dpop_proof = self.create_dpop_proof(access_token)
        
        event = self.create_api_gateway_event(access_token, dpop_proof)
        del event['headers']['DPoP']
        
        context = Mock(aws_request_id=self.request_id)
        result = dpop_lambda.lambda_handler(event, context)
        
        self.assertEqual(result['policyDocument']['Statement'][0]['Effect'], 'Deny')
        self.assertIn('DPoP header', result['context']['reason'])
    
    @patch('lambda_function_dpop.dynamodb')
    def test_missing_ath_claim(self, mock_dynamodb):
        """Test DPoP proof without ath claim"""
        access_token = self.create_access_token()
        dpop_proof = self.create_dpop_proof(access_token, include_ath=False)
        
        event = self.create_api_gateway_event(access_token, dpop_proof)
        context = Mock(aws_request_id=self.request_id)
        
        result = dpop_lambda.lambda_handler(event, context)
        
        self.assertEqual(result['policyDocument']['Statement'][0]['Effect'], 'Deny')
        self.assertIn('Invalid DPoP proof', result['context']['reason'])
    
    @patch('lambda_function_dpop.dynamodb')
    def test_http_method_mismatch(self, mock_dynamodb):
        """Test HTTP method mismatch"""
        access_token = self.create_access_token()
        dpop_proof = self.create_dpop_proof(access_token, method='POST')
        
        event = self.create_api_gateway_event(access_token, dpop_proof, method='GET')
        context = Mock(aws_request_id=self.request_id)
        
        result = dpop_lambda.lambda_handler(event, context)
        
        self.assertEqual(result['policyDocument']['Statement'][0]['Effect'], 'Deny')
    
    @patch('lambda_function_dpop.dynamodb')
    def test_uri_mismatch(self, mock_dynamodb):
        """Test URI mismatch"""
        access_token = self.create_access_token()
        dpop_proof = self.create_dpop_proof(access_token, uri='https://api.example.com/other')
        
        event = self.create_api_gateway_event(access_token, dpop_proof)
        context = Mock(aws_request_id=self.request_id)
        
        result = dpop_lambda.lambda_handler(event, context)
        
        self.assertEqual(result['policyDocument']['Statement'][0]['Effect'], 'Deny')
    
    @patch('lambda_function_dpop.dynamodb')
    def test_expired_dpop_proof(self, mock_dynamodb):
        """Test expired DPoP proof"""
        access_token = self.create_access_token()
        old_iat = int(time.time()) - 400  # 400 seconds ago (> 300 max)
        dpop_proof = self.create_dpop_proof(access_token, custom_claims={'iat': old_iat})
        
        event = self.create_api_gateway_event(access_token, dpop_proof)
        context = Mock(aws_request_id=self.request_id)
        
        result = dpop_lambda.lambda_handler(event, context)
        
        self.assertEqual(result['policyDocument']['Statement'][0]['Effect'], 'Deny')
    
    @patch('lambda_function_dpop.dynamodb')
    def test_token_binding_mismatch(self, mock_dynamodb):
        """Test token binding validation failure"""
        # Create access token with different JKT
        wrong_jkt = 'wrong-thumbprint-value'
        access_token_payload = {
            'iss': 'https://auth.example.com',
            'sub': 'user123',
            'aud': 'api.example.com',
            'client_id': 'client123',
            'exp': int(time.time()) + 3600,
            'iat': int(time.time()),
            'nbf': int(time.time()),
            'cnf': {'jkt': wrong_jkt}
        }
        
        access_token = pyjwt.encode(access_token_payload, self.signing_key, algorithm='ES256')
        dpop_proof = self.create_dpop_proof(access_token)
        
        event = self.create_api_gateway_event(access_token, dpop_proof)
        context = Mock(aws_request_id=self.request_id)
        
        mock_table = MagicMock()
        mock_dynamodb.Table.return_value = mock_table
        mock_table.put_item.return_value = {}
        
        result = dpop_lambda.lambda_handler(event, context)
        
        self.assertEqual(result['policyDocument']['Statement'][0]['Effect'], 'Deny')
        self.assertIn('Token binding', result['context']['reason'])
    
    @patch('lambda_function_dpop.dynamodb')
    def test_replay_attack_detection(self, mock_dynamodb):
        """Test replay attack detection"""
        from botocore.exceptions import ClientError
        
        # Mock DynamoDB to simulate duplicate nonce
        mock_table = MagicMock()
        mock_dynamodb.Table.return_value = mock_table
        mock_table.put_item.side_effect = ClientError(
            {'Error': {'Code': 'ConditionalCheckFailedException'}},
            'PutItem'
        )
        
        access_token = self.create_access_token()
        dpop_proof = self.create_dpop_proof(access_token)
        
        event = self.create_api_gateway_event(access_token, dpop_proof)
        context = Mock(aws_request_id=self.request_id)
        
        result = dpop_lambda.lambda_handler(event, context)
        
        self.assertEqual(result['policyDocument']['Statement'][0]['Effect'], 'Deny')
        self.assertIn('Replay attack', result['context']['reason'])
    
    def test_jwk_thumbprint_calculation(self):
        """Test RFC 7638 compliant JWK thumbprint calculation"""
        # Test EC key
        ec_jwk = {
            'kty': 'EC',
            'crv': 'P-256',
            'x': 'WKn-ZIGevcwGIyyrzFoZNBdaq9_TsqzGl96oc0CWuis',  # nosec - test key only, not a real secret
            'y': 'y77t-RvAHRKTsSGdIYUfweuOvwrvDD-Q3Hv5J0fSKbE'   # nosec - test key only, not a real secret
        }
        
        thumbprint = dpop_lambda.calculate_jwk_thumbprint(ec_jwk)
        
        # Thumbprint should be base64url encoded SHA-256 hash
        self.assertIsInstance(thumbprint, str)
        self.assertGreater(len(thumbprint), 0)
        self.assertNotIn('=', thumbprint)  # No padding
    
    def test_uri_normalization(self):
        """Test URI normalization"""
        # Test default port removal
        uri1 = 'https://api.example.com:443/path'
        normalized1 = dpop_lambda.normalize_uri(uri1)
        self.assertEqual(normalized1, 'https://api.example.com/path')
        
        # Test fragment removal
        uri2 = 'https://api.example.com/path#fragment'
        normalized2 = dpop_lambda.normalize_uri(uri2)
        self.assertEqual(normalized2, 'https://api.example.com/path')
        
        # Test trailing slash removal (non-root)
        uri3 = 'https://api.example.com/path/'
        normalized3 = dpop_lambda.normalize_uri(uri3)
        self.assertEqual(normalized3, 'https://api.example.com/path')
        
        # Test root path keeps trailing slash
        uri4 = 'https://api.example.com/'
        normalized4 = dpop_lambda.normalize_uri(uri4)
        self.assertEqual(normalized4, 'https://api.example.com/')


if __name__ == '__main__':
    unittest.main()
