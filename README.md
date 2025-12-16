# FAPI 2.0 DPoP Token Binding Lambda Authorizer

An AWS Lambda authorizer that implements **FAPI 2.0 Security Profile** with **DPoP (Demonstrable Proof of Possession)** token binding for financial-grade API security.

[![FAPI 2.0](https://img.shields.io/badge/FAPI-2.0-blue)](https://openid.net/specs/fapi-2_0-security-profile.html)
[![RFC 9449](https://img.shields.io/badge/RFC-9449-green)](https://datatracker.ietf.org/doc/html/rfc9449)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

## 🎯 Overview

This Lambda authorizer validates DPoP-bound OAuth 2.0 access tokens for API Gateway, providing:

- **Token Binding** - Cryptographically binds tokens to client's private key (cnf.jkt)
- **Replay Prevention** - Nonce uniqueness enforcement via DynamoDB
- **Request Binding** - HTTP method and URI validation (htm/htu)
- **Access Token Hash** - ath claim validation (FAPI 2.0 requirement)
- **Timestamp Validation** - 5-minute freshness window
- **Signature Verification** - ES256 algorithm support

## 🔐 Authentication & Authorization

**This Lambda Authorizer handles AUTHORIZATION only, not AUTHENTICATION.**

### What This Project Does:
- ✅ **Validates DPoP token binding** - Ensures the access token is bound to the client's private key
- ✅ **Prevents replay attacks** - Checks nonce uniqueness in DynamoDB
- ✅ **Validates request binding** - Verifies HTTP method and URI match the DPoP proof
- ✅ **Enforces FAPI 2.0 requirements** - Validates access token hash (ath) and timestamps

### What This Project Does NOT Do:
- ❌ **Does NOT authenticate users** - Authentication is handled by your Identity Provider (IdP)
- ❌ **Does NOT issue tokens** - Token issuance is handled by your IdP
- ❌ **Does NOT manage user credentials** - User management is handled by your IdP

### Identity Provider (IdP) Requirements:

**You must have a FAPI 2.0 compliant Identity Provider that:**
1. Issues OAuth 2.0 access tokens with DPoP binding (`cnf.jkt` claim)
2. Supports ES256 signature algorithm
3. Issues tokens with proper claims (iss, sub, aud, exp, iat, cnf)

**Supported Identity Providers (examples):**
- **Okta** (shown in architecture diagram as reference)
- **Auth0**
- **AWS Cognito** (with custom authorizer for DPoP)
- **Keycloak**
- **ForgeRock**
- **Ping Identity**
- Any FAPI 2.0 certified OpenID Provider

**Note:** The architecture diagram shows Okta as a reference example. You can use any FAPI-compliant IdP. This Lambda Authorizer is IdP-agnostic and only validates the DPoP token binding, not the token issuance.

## 🚀 Quick Start

### Prerequisites

- Python 3.11+
- AWS Account with Lambda, API Gateway, DynamoDB access
- **FAPI 2.0 compliant Identity Provider (IdP)** - See "Authentication & Authorization" section below

### Installation

```bash
# Clone repository
git clone https://github.com/aws-samples/sample-fapi2.0-dpop-tokenbinding.git
cd sample-fapi2.0-dpop-tokenbinding

# Install test dependencies
pip install -r tests/requirements-test.txt

# Run tests
python -m pytest tests/test_lambda_dpop.py -v
```

### Deployment

```bash
# Package Lambda function
zip -r lambda_function.zip lambda_function_dpop.py

# Deploy to AWS Lambda
aws lambda create-function \
  --function-name dpop-authorizer \
  --runtime python3.11 \
  --handler lambda_function_dpop.lambda_handler \
  --zip-file fileb://lambda_function.zip \
  --role arn:aws:iam::ACCOUNT_ID:role/lambda-execution-role \
  --environment Variables="{NONCE_TABLE_NAME=dpop-nonces,LOG_LEVEL=INFO}"
```

## 📁 Project Structure

```
.
├── .gitignore                   # Git ignore rules
├── README.md                    # Main documentation
├── lambda_function_dpop.py      # Lambda authorizer implementation
├── images/                      # 📷 Images
│   └── dpop_architecture.png        # Architecture diagram
├── docs/                        # 📚 Documentation
│   └── TESTING.md                   # Testing guide
└── tests/                       # 🧪 Tests
    ├── test_lambda_dpop.py          # Unit tests (11 tests)
    ├── test_manual_dpop.py          # Token generator
    ├── test_local.py                # Interactive tester
    ├── requirements-test.txt        # Test dependencies
    └── run_tests.sh                 # Test runner script
```

## 🔒 Security Features

### 1. Token Binding (cnf.jkt)
- Access token cryptographically bound to client's public key
- JWK thumbprint (RFC 7638) ensures binding
- Prevents token theft - stolen tokens are useless without private key

### 2. Replay Prevention (jti)
- Each DPoP proof has unique nonce
- Stored in DynamoDB with conditional write
- TTL-based automatic cleanup (360 seconds)

### 3. Request Binding (htm/htu)
- DPoP proof bound to specific HTTP method and URI
- Prevents proof reuse on different endpoints
- URI normalization handles edge cases

### 4. Access Token Hash (ath)
- SHA-256 hash of access token in DPoP proof
- FAPI 2.0 requirement
- Binds DPoP proof to specific access token

### 5. Timestamp Freshness
- DPoP proofs valid for max 5 minutes
- Clock skew tolerance: 1 minute
- Prevents old proof reuse

### 6. Cryptographic Validation
- ES256 signature algorithm (FAPI 2.0 requirement)
- Public key from JWK header
- Full signature verification

## 🏗️ Architecture

![FAPI 2.0 DPoP Architecture](./images/dpop_architecture.png)

**Request Flow:**

1. Client authenticates with FAPI-Compliant Identity Provider (IdP)
2. IdP validates credentials and issues DPoP-bound access token with `cnf.jkt` claim. Client receives access token and creates DPoP proof using private key
3. Client sends API request with headers:
   - `Authorization: DPoP <access_token>`
   - `DPoP: <proof_jwt>`
4. Web Application Firewall (WAF) filters malicious traffic
5. API Gateway (TLS 1.2+) receives request and invokes Lambda Authorizer
6. **Lambda Authorizer validates DPoP proof and token binding** ← **This project**
   - Verifies DPoP proof signature
   - Validates token binding (cnf.jkt matches JWK thumbprint)
   - Checks access token hash (ath)
   - Validates HTTP method and URI binding (htm/htu)
   - Checks nonce uniqueness in DynamoDB
7. If valid, API Gateway forwards request to Backend Services. Backend Services process the authorized request

**Critical:** The Lambda Authorizer does NOT call the IdP. It validates tokens offline using cryptographic verification.

**Important Notes:**
- **This project implements the Lambda Authorizer (step 5)** - the DPoP token validation component
- **Backend services (step 7) are customer-specific** - The diagram shows EKS with Istio as a reference example, but this can be replaced with:
  - Amazon ECS/Fargate containers
  - AWS Lambda functions
  - EC2 instances
  - On-premises services via VPC Link
  - Third-party APIs
  - Any HTTP/HTTPS backend
- **API Gateway to Backend connectivity** is configured separately based on your architecture:
  - VPC Link for private VPC resources (EKS, ECS, ALB)
  - HTTP/HTTPS integration for public endpoints
  - Lambda proxy integration for serverless backends
  - Mock integrations for testing

**Supporting Services:**
- CloudWatch for monitoring and logging
- AWS Certificate Manager for TLS certificates
- Secrets Manager for secure credential storage
- Key Management Service for encryption keys

## 🧪 Testing

The project includes three types of testing tools:

### 1. Automated Unit Tests (`test_lambda_dpop.py`)

Comprehensive automated test suite with 11 test cases covering all validation scenarios.

```bash
# Run all tests
python -m pytest tests/test_lambda_dpop.py -v

# Run with coverage report
python -m pytest tests/test_lambda_dpop.py --cov=lambda_function_dpop --cov-report=html

# Run specific test
python -m pytest tests/test_lambda_dpop.py::TestDPoPAuthorizer::test_valid_dpop_request -v
```

**Test Coverage:**
- ✅ Valid DPoP request flow
- ✅ Missing headers (Authorization, DPoP)
- ✅ Missing ath claim (FAPI 2.0 requirement)
- ✅ HTTP method/URI mismatch
- ✅ Expired DPoP proof
- ✅ Token binding validation
- ✅ Replay attack detection
- ✅ JWK thumbprint calculation (RFC 7638)
- ✅ URI normalization

**Use for:** CI/CD pipelines, regression testing, code coverage analysis

---

### 2. Token Generator (`test_manual_dpop.py`)

Utility to generate valid DPoP-bound tokens and test event files.

```bash
python tests/test_manual_dpop.py
```

**Generates:**
- `test_event.json` - Valid DPoP request
- `test_event_wrong_method.json` - Invalid (method mismatch)
- `test_event_wrong_uri.json` - Invalid (URI mismatch)
- `test_event_no_ath.json` - Invalid (missing ath claim)

**Also provides:**
- curl commands for API testing
- Postman setup instructions
- Token structure examples

**Use for:** Creating test data, understanding token structure, manual API testing

---

### 3. Interactive Test Runner (`test_local.py`)

Visual test runner with detailed output for debugging and learning.

```bash
python tests/test_local.py
```

**Features:**
- 📥 Displays decoded JWT tokens (headers + payloads)
- 🔍 Shows validation steps
- 📤 Pretty-printed results with emojis
- ✅ Pass/fail summary for 4 test scenarios

**Sample Output:**
```
📥 REQUEST DETAILS
─────────────────────────────────────
Method: GET
Path: /resource

🔑 Access Token:
  Payload:
    iss: https://auth.example.com
    sub: user123
    cnf: {"jkt": "0ZcOCORZNYy...uiguA4I"}  # Example JWK thumbprint (truncated)

🔐 DPoP Proof:
  Payload:
    jti: dpop-1702301100-123456
    htm: GET
    htu: https://api.example.com/resource
    ath: fUHyO2r2Z3DZ...ksmQEo  # Example access token hash (truncated)

📤 RESPONSE DETAILS
✅ AUTHORIZATION: ALLOWED
```

**Use for:** Local debugging, understanding DPoP flow, visual verification

---

### Testing Workflow

```
Development:
1. python tests/test_manual_dpop.py  → Generate tokens
2. python tests/test_local.py        → Visual debugging
3. pytest tests/                     → Verify all tests pass

CI/CD:
→ pytest tests/test_lambda_dpop.py --cov
```

See [tests/README.md](./tests/README.md) and [docs/TESTING.md](./docs/TESTING.md) for comprehensive testing guide.

### ⚠️ Security Notice: Test Data

**All cryptographic keys, tokens, and secrets in the test files are dummy values for testing purposes only.**

The test suite (`tests/test_lambda_dpop.py`, `tests/test_manual_dpop.py`, `tests/test_local.py`) contains:
- Mock JWT tokens (access tokens and DPoP proofs)
- Test EC (Elliptic Curve) key pairs
- Sample JWK (JSON Web Key) values
- Example nonces and timestamps

**These are NOT real secrets and have no access to production systems.** They are hardcoded test fixtures designed for:
- Unit testing validation logic
- Demonstrating token structure
- Reproducible test scenarios

Security scanners may flag these as "high entropy strings" or "potential secrets" - these are false positives. All test values are marked with `# nosec` comments to suppress automated security alerts.

**Never use test keys or tokens in production environments.**

## 📚 Documentation

### Available Documentation

- **[TESTING.md](./docs/TESTING.md)** - Comprehensive testing guide with unit, integration, and local testing

### Key Concepts

**DPoP (Demonstrable Proof of Possession)**
- RFC 9449 implementation
- Cryptographically binds access tokens to client's private key
- Prevents token theft and replay attacks

**Token Binding (cnf.jkt)**
- JWK thumbprint (RFC 7638) in access token
- Proves client possesses the private key
- Core security mechanism

**FAPI 2.0 Security Profile**
- Financial-grade API security
- Requires sender-constrained tokens (DPoP or mTLS)
- Includes access token hash (ath) validation
- ES256 signature algorithm

### Architecture Components

**Core Components (Implemented in this project):**
- **Lambda Authorizer** - Validates DPoP proofs and token binding (this implementation)
- **DynamoDB** - Nonce storage for replay prevention

**Integration Points (Customer-provided):**
1. **FAPI-Compliant IdP** - Issues DPoP-bound tokens (e.g., Okta, Auth0, AWS Cognito)
2. **Client Application** - Creates DPoP proofs
3. **AWS WAF** - Filters malicious traffic (optional but recommended)
4. **API Gateway** - REQUEST authorizer integration
5. **Backend Services** - Protected resource server (can be EKS, ECS, Lambda, EC2, or any HTTP endpoint)

**Note:** The architecture diagram shows EKS as a reference example for backend services. Your actual backend can be any compute service or API endpoint. The Lambda Authorizer is backend-agnostic and only validates the DPoP token binding before allowing requests to proceed.

## 🔧 Configuration

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `NONCE_TABLE_NAME` | Yes | `dpop-nonces` | DynamoDB table for nonce storage |
| `LOG_LEVEL` | No | `INFO` | Logging level (DEBUG, INFO, WARNING, ERROR) |
| `AUTH_SERVER_SECRET_ARN` | No | - | Secrets Manager ARN for IdP keys (optional) |

### DynamoDB Table

```yaml
TableName: dpop-nonces
PrimaryKey: jti (String)
TTL: expiry (Number)
BillingMode: PAY_PER_REQUEST
```

### API Gateway

```yaml
AuthorizerType: REQUEST
IdentitySources:
  - method.request.header.Authorization
  - method.request.header.DPoP
ResultTtlInSeconds: 0  # No caching (DPoP proofs are single-use)
```

## 🎯 Use Cases

- **Financial Services** - Banking APIs, payment gateways
- **Healthcare** - HIPAA-compliant APIs
- **Government** - Secure government services
- **Enterprise** - High-security B2B APIs
- **Open Banking** - PSD2, Open Banking UK compliance

## 🔗 Standards & Specifications

- [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-2_0-security-profile.html)
- [RFC 9449 - OAuth 2.0 DPoP](https://datatracker.ietf.org/doc/html/rfc9449)
- [RFC 7638 - JWK Thumbprint](https://datatracker.ietf.org/doc/html/rfc7638)
- [RFC 7636 - PKCE](https://datatracker.ietf.org/doc/html/rfc7636)
- [OpenID Certification](https://www.certification.openid.net/)

---

**Version:** 1.0  
**Last Updated:** December 2024
