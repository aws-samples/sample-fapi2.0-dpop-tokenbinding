#!/bin/bash
# Quick test runner for DPoP Lambda Authorizer
# Run from project root: bash tests/run_tests.sh

set -e

echo "=========================================="
echo "FAPI 2.0 DPoP Lambda Authorizer - Tests"
echo "=========================================="
echo ""

# Check if dependencies are installed
if ! python -c "import pytest" 2>/dev/null; then
    echo "Installing test dependencies..."
    pip install -r tests/requirements-test.txt
fi

echo "1. Running unit tests..."
echo "----------------------------------------"
python -m pytest tests/test_lambda_dpop.py -v --tb=short

echo ""
echo "2. Running tests with coverage..."
echo "----------------------------------------"
python -m pytest tests/test_lambda_dpop.py --cov=lambda_function_dpop --cov-report=term-missing

echo ""
echo "3. Generating test tokens..."
echo "----------------------------------------"
python tests/test_manual_dpop.py

echo ""
echo "=========================================="
echo "✓ All tests completed!"
echo "=========================================="
echo ""
echo "Next steps:"
echo "  - Review test_event.json for valid test case"
echo "  - Check coverage report above"
echo "  - Deploy to AWS: sam build && sam deploy"
echo ""
