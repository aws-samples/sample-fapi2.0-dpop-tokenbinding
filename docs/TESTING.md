# Testing FAPI 2.0 DPoP Lambda Authorizer

## Quick Start

### 1. Install Dependencies

```bash
pip install -r requirements-test.txt
```

### 2. Run Unit Tests

```bash
# Run all tests
python -m pytest test_lambda_dpop.py -v

# Run with coverage
python -m pytest test_lambda_dpop.py --cov=lambda_function_dpop --cov-report=html

# Run specific test
python -m pytest test_lambda_dpop.py::TestDPoPAuthorizer::test_valid_dpop_request -v
```

### 3. Generate Test Tokens

```bash
python tests/test_manual_dpop.py
```

This will generate:
- `test_event.json` - Valid test event
- `test_event_wrong_method.json` - Invalid method test
- `test_event_wrong_uri.json` - Invalid URI test

## Testing Scenarios

### ✅ Valid Request Test Cases

1. **Valid DPoP request**
   - All claims present and correct
   - Token binding validated
   - Nonce unique
   - Result: Allow policy

### ❌ Invalid Request Test Cases

1. **Missing Authorization header**
   - Result: Deny with "Missing or invalid Authorization header"

2. **Missing DPoP header**
   - Result: Deny with "Missing DPoP header"

3. **Missing `ath` claim**
   - DPoP proof without access token hash
   - Result: Deny with "Invalid DPoP proof"

4. **HTTP method mismatch**
   - DPoP `htm` claim doesn't match request method
   - Result: Deny with "Invalid DPoP proof"

5. **URI mismatch**
   - DPoP `htu` claim doesn't match request URI
   - Result: Deny with "Invalid DPoP proof"

6. **Expired DPoP proof**
   - `iat` timestamp > 300 seconds old
   - Result: Deny with "Invalid DPoP proof"

7. **Token binding failure**
   - JWK thumbprint in access token doesn't match DPoP proof key
   - Result: Deny with "Token binding validation failed"

8. **Replay attack**
   - Same `jti` used twice
   - Result: Deny with "Replay attack detected"

9. **Invalid signature**
   - DPoP proof signed with wrong key
   - Result: Deny with "Invalid DPoP proof"

10. **Missing cnf claim**
    - Access token without `cnf.jkt`
    - Result: Deny with "Invalid access token"

## Local Testing with AWS SAM

### 1. Create SAM Template

```yaml
# template.yaml
AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31

Resources:
  DPoPAuthorizer:
    Type: AWS::Serverless::Function
    Properties:
      Handler: lambda_function_dpop.lambda_handler
      Runtime: python3.11
      Environment:
        Variables:
          NONCE_TABLE_NAME: dpop-nonces-test
          LOG_LEVEL: DEBUG
      Policies:
        - DynamoDBCrudPolicy:
            TableName: dpop-nonces-test

  NonceTable:
    Type: AWS::DynamoDB::Table
    Properties:
      TableName: dpop-nonces-test
      AttributeDefinitions:
        - AttributeName: jti
          AttributeType: S
      KeySchema:
        - AttributeName: jti
          KeyType: HASH
      TimeToLiveSpecification:
        AttributeName: expiry
        Enabled: true
      BillingMode: PAY_PER_REQUEST
```

### 2. Test Locally

```bash
# Start local DynamoDB
docker run -p 8000:8000 amazon/dynamodb-local

# Create table
aws dynamodb create-table \
  --table-name dpop-nonces-test \
  --attribute-definitions AttributeName=jti,AttributeType=S \
  --key-schema AttributeName=jti,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST \
  --endpoint-url http://localhost:8000

# Invoke function locally
sam local invoke DPoPAuthorizer -e test_event.json
```

## Integration Testing with API Gateway

### 1. Deploy to AWS

```bash
sam build
sam deploy --guided
```

### 2. Create API Gateway with Authorizer

```bash
# Get Lambda ARN from deployment
LAMBDA_ARN=$(aws cloudformation describe-stacks \
  --stack-name dpop-authorizer \
  --query 'Stacks[0].Outputs[?OutputKey==`DPoPAuthorizerArn`].OutputValue' \
  --output text)

# Create REST API
API_ID=$(aws apigateway create-rest-api \
  --name "FAPI DPoP Test API" \
  --query 'id' \
  --output text)

# Create authorizer
AUTHORIZER_ID=$(aws apigateway create-authorizer \
  --rest-api-id $API_ID \
  --name DPoPAuthorizer \
  --type REQUEST \
  --authorizer-uri "arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/$LAMBDA_ARN/invocations" \
  --identity-source "method.request.header.Authorization,method.request.header.DPoP" \
  --query 'id' \
  --output text)
```

### 3. Test with curl

```bash
# Generate tokens
python tests/test_manual_dpop.py

# Extract tokens from output
ACCESS_TOKEN="<from output>"
DPOP_PROOF="<from output>"

# Test request
curl -X GET \
  -H "Authorization: DPoP $ACCESS_TOKEN" \
  -H "DPoP: $DPOP_PROOF" \
  https://your-api-id.execute-api.us-east-1.amazonaws.com/prod/resource
```

## Testing with Postman

### 1. Import Collection

Create a Postman collection with:

**Headers:**
```
Authorization: DPoP {{access_token}}
DPoP: {{dpop_proof}}
```

**Pre-request Script:**
```javascript
// Generate DPoP proof (requires crypto library)
// Or use tokens from test_manual_dpop.py
```

### 2. Environment Variables

Set in Postman environment:
- `access_token` - From test_manual_dpop.py
- `dpop_proof` - From test_manual_dpop.py
- `api_url` - Your API Gateway URL

## Monitoring and Debugging

### CloudWatch Logs

```bash
# Tail logs
sam logs -n DPoPAuthorizer --tail

# Search for specific request
aws logs filter-log-events \
  --log-group-name /aws/lambda/dpop-authorizer \
  --filter-pattern "[request_id=test-request-123]"
```

### Key Log Messages

- `DPoP authorization request started` - Request received
- `DPoP proof validated successfully` - DPoP validation passed
- `Token binding validated successfully` - Token binding passed
- `Authorization successful` - Full validation passed
- `Authorization denied: <reason>` - Validation failed

### Metrics to Monitor

1. **Authorization success rate**
   - CloudWatch metric: `AuthorizationSuccess`
   
2. **Average processing time**
   - CloudWatch metric: `Duration`
   
3. **Replay attack attempts**
   - CloudWatch metric: `ReplayAttackDetected`

4. **DynamoDB throttling**
   - CloudWatch metric: `UserErrors`

## Troubleshooting

### Common Issues

1. **"Invalid DPoP proof"**
   - Check `ath` claim is present and correct
   - Verify `htm` and `htu` match request
   - Check timestamp is within 5 minutes

2. **"Token binding validation failed"**
   - Verify JWK thumbprint calculation
   - Ensure access token `cnf.jkt` matches DPoP key
   - Check only required JWK fields are used (crv, kty, x, y)

3. **"Replay attack detected"**
   - Each DPoP proof needs unique `jti`
   - Check DynamoDB table is accessible
   - Verify TTL is configured

4. **DynamoDB errors**
   - Check Lambda has DynamoDB permissions
   - Verify table name in environment variable
   - Check table exists in correct region

## Performance Testing

### Load Test with Artillery

```yaml
# artillery-config.yml
config:
  target: 'https://your-api.execute-api.us-east-1.amazonaws.com'
  phases:
    - duration: 60
      arrivalRate: 10
scenarios:
  - name: "DPoP Authorization"
    flow:
      - get:
          url: "/prod/resource"
          headers:
            Authorization: "DPoP {{access_token}}"
            DPoP: "{{dpop_proof}}"
```

```bash
artillery run artillery-config.yml
```

## Security Testing

### Test Invalid Scenarios

1. Replay attack simulation
2. Expired token handling
3. Malformed JWT handling
4. Missing required claims
5. Invalid signatures
6. Token binding bypass attempts

Run security tests:
```bash
python -m pytest test_lambda_dpop.py -k "test_replay or test_expired or test_mismatch" -v
```

## Compliance Validation

### FAPI 2.0 Requirements Checklist

- ✅ DPoP proof validation (RFC 9449)
- ✅ Access token hash (`ath`) validation
- ✅ Token binding validation (RFC 7638)
- ✅ HTTP method and URI validation
- ✅ Timestamp freshness (5 minutes)
- ✅ Replay attack prevention
- ✅ ES256 algorithm enforcement
- ✅ JWK public key validation
- ✅ Proper error handling

## Next Steps

1. Run unit tests to verify core functionality
2. Generate test tokens and validate locally
3. Deploy to AWS and test with API Gateway
4. Monitor CloudWatch logs for issues
5. Perform load testing
6. Security audit and penetration testing
