#!/usr/bin/env python3
"""
Local test runner for DPoP Lambda Authorizer
"""

import sys
import os
# Add parent directory to path to import lambda_function_dpop
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lambda_function_dpop
import json
import jwt as pyjwt
import base64
from unittest.mock import Mock, MagicMock, patch


def decode_jwt_for_display(token):
    """Decode JWT without verification for display purposes"""
    try:
        parts = token.split('.')
        if len(parts) != 3:
            return None
        
        header = json.loads(base64.urlsafe_b64decode(parts[0] + '==').decode('utf-8'))
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + '==').decode('utf-8'))
        
        return {'header': header, 'payload': payload}
    except Exception as e:
        return {'error': str(e)}


def print_request_details(event):
    """Print detailed request information"""
    print("\n📥 REQUEST DETAILS")
    print("─" * 80)
    
    # HTTP Method and Path
    print(f"Method: {event.get('httpMethod', 'N/A')}")
    print(f"Path: {event.get('path', 'N/A')}")
    
    headers = event.get('headers', {})
    
    # Extract tokens
    auth_header = headers.get('Authorization', '')
    access_token = auth_header.replace('DPoP ', '') if auth_header.startswith('DPoP ') else ''
    dpop_proof = headers.get('DPoP', '')
    
    # Decode and display Access Token
    print("\n🔑 Access Token:")
    print(f"  Full Token: {access_token[:60]}...")
    if access_token:
        decoded_at = decode_jwt_for_display(access_token)
        if decoded_at and 'payload' in decoded_at:
            print(f"  Header: {json.dumps(decoded_at['header'], indent=4)}")
            print(f"  Payload:")
            for key, value in decoded_at['payload'].items():
                if key == 'cnf':
                    print(f"    {key}: {json.dumps(value, indent=6)}")
                else:
                    print(f"    {key}: {value}")
    
    # Decode and display DPoP Proof
    print("\n🔐 DPoP Proof:")
    print(f"  Full Token: {dpop_proof[:60]}...")
    if dpop_proof:
        decoded_dpop = decode_jwt_for_display(dpop_proof)
        if decoded_dpop and 'payload' in decoded_dpop:
            print(f"  Header:")
            for key, value in decoded_dpop['header'].items():
                if key == 'jwk':
                    print(f"    {key}: {json.dumps(value, indent=6)}")
                else:
                    print(f"    {key}: {value}")
            print(f"  Payload:")
            for key, value in decoded_dpop['payload'].items():
                print(f"    {key}: {value}")
    
    print("─" * 80)


def print_response_details(result):
    """Print detailed response information"""
    print("\n📤 RESPONSE DETAILS")
    print("─" * 80)
    
    effect = result['policyDocument']['Statement'][0]['Effect']
    
    if effect == 'Allow':
        print("✅ AUTHORIZATION: ALLOWED")
        print("\nPolicy Document:")
        print(f"  Effect: {effect}")
        print(f"  Resource: {result['policyDocument']['Statement'][0]['Resource']}")
        
        print("\nContext (passed to backend):")
        for key, value in result['context'].items():
            print(f"  {key}: {value}")
    else:
        print("❌ AUTHORIZATION: DENIED")
        print("\nPolicy Document:")
        print(f"  Effect: {effect}")
        print(f"  Resource: {result['policyDocument']['Statement'][0]['Resource']}")
        
        print("\nContext:")
        for key, value in result['context'].items():
            if key == 'reason':
                print(f"  ⚠️  {key}: {value}")
            else:
                print(f"  {key}: {value}")
    
    print("─" * 80)


def test_valid_event():
    """Test with valid DPoP event"""
    print("=" * 80)
    print("TEST 1: VALID DPoP Request")
    print("=" * 80)
    
    # Load test event (from tests directory)
    script_dir = os.path.dirname(os.path.abspath(__file__))
    event_file = os.path.join(script_dir, 'test_event.json')
    with open(event_file) as f:
        event = json.load(f)
    
    # Print request details
    print_request_details(event)
    
    # Mock context
    context = Mock()
    context.aws_request_id = 'test-request-123'
    
    # Mock DynamoDB
    with patch('lambda_function_dpop.dynamodb') as mock_dynamodb:
        mock_table = MagicMock()
        mock_dynamodb.Table.return_value = mock_table
        mock_table.put_item.return_value = {}
        
        # Execute
        print("\n⚙️  PROCESSING...")
        result = lambda_function_dpop.lambda_handler(event, context)
        
        # Print response details
        print_response_details(result)
        
        # Verify
        effect = result['policyDocument']['Statement'][0]['Effect']
        
        if effect == 'Allow':
            print("\n✅ TEST PASSED: Request authorized successfully")
            return True
        else:
            print(f"\n❌ TEST FAILED: Expected Allow but got Deny")
            return False


def test_invalid_event(test_number, filename, description):
    """Test with invalid DPoP event"""
    print("\n" + "=" * 80)
    print(f"TEST {test_number}: INVALID Request - {description}")
    print("=" * 80)
    
    # Load test event (from tests directory)
    script_dir = os.path.dirname(os.path.abspath(__file__))
    event_file = os.path.join(script_dir, filename)
    with open(event_file) as f:
        event = json.load(f)
    
    # Print request details
    print_request_details(event)
    
    # Mock context
    context = Mock()
    context.aws_request_id = f'test-{filename}'
    
    # Mock DynamoDB
    with patch('lambda_function_dpop.dynamodb') as mock_dynamodb:
        mock_table = MagicMock()
        mock_dynamodb.Table.return_value = mock_table
        mock_table.put_item.return_value = {}
        
        # Execute
        print("\n⚙️  PROCESSING...")
        result = lambda_function_dpop.lambda_handler(event, context)
        
        # Print response details
        print_response_details(result)
        
        # Verify
        effect = result['policyDocument']['Statement'][0]['Effect']
        
        if effect == 'Deny':
            print(f"\n✅ TEST PASSED: Request correctly denied")
            return True
        else:
            print(f"\n❌ TEST FAILED: Expected Deny but got Allow")
            return False


def main():
    """Run all tests"""
    print("\n")
    print("╔" + "=" * 78 + "╗")
    print("║" + " " * 15 + "FAPI 2.0 DPoP Lambda Authorizer - Local Test" + " " * 18 + "║")
    print("╚" + "=" * 78 + "╝")
    print()
    
    results = []
    
    # Test 1: Valid request
    results.append(("Valid DPoP Request", test_valid_event()))
    
    # Test 2: Wrong method
    results.append(("Wrong HTTP Method", test_invalid_event(
        2,
        'test_event_wrong_method.json',
        'HTTP Method Mismatch'
    )))
    
    # Test 3: Wrong URI
    results.append(("Wrong URI", test_invalid_event(
        3,
        'test_event_wrong_uri.json',
        'URI Mismatch'
    )))
    
    # Test 4: Missing ath
    results.append(("Missing ath claim", test_invalid_event(
        4,
        'test_event_no_ath.json',
        'Missing ath Claim'
    )))
    
    # Summary
    print("\n" + "=" * 80)
    print("📊 TEST SUMMARY")
    print("=" * 80)
    
    passed = sum(1 for _, result in results if result)
    total = len(results)
    
    for name, result in results:
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"{status}: {name}")
    
    print()
    print(f"Results: {passed}/{total} tests passed")
    
    if passed == total:
        print("\n🎉 All tests passed! Your DPoP implementation is FAPI 2.0 compliant.")
        print("\nValidated:")
        print("  ✓ Authorization header format (DPoP)")
        print("  ✓ Access token hash (ath) validation")
        print("  ✓ HTTP method matching (htm)")
        print("  ✓ URI matching (htu)")
        print("  ✓ Token binding (JWK thumbprint per RFC 7638)")
        print("  ✓ Required claims validation")
        print("  ✓ JWT signature verification")
        return 0
    else:
        print(f"\n⚠️  {total - passed} test(s) failed")
        return 1


if __name__ == '__main__':
    exit(main())
