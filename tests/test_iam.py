"""Unit tests for IAM Scanner"""

import pytest
from unittest.mock import MagicMock
import boto3
from moto import mock_aws

from cloudcheck.scanners.iam import scan_iam


@mock_aws
def test_scan_iam_mfa_disabled():
    """Test detection of disabled root MFA."""
    # Create mock IAM client
    client = boto3.client('iam', region_name='us-east-1')
    
    # Run scan - moto defaults to MFA disabled
    findings = scan_iam(client)
    
    # Verify detection
    assert len(findings) == 1
    assert findings[0]['check'] == 'IAM Root MFA'
    assert findings[0]['status'] == 'Fail'
    assert 'not enabled' in findings[0]['details']


def test_scan_iam_mfa_enabled():
    """Test that enabled root MFA passes."""
    # Create mock client with MFA enabled
    mock_client = MagicMock()
    mock_client.get_account_summary.return_value = {
        'SummaryMap': {
            'AccountMFAEnabled': 1
        }
    }
    
    # Run scan
    findings = scan_iam(mock_client)
    
    # Verify pass
    assert len(findings) == 1
    assert findings[0]['check'] == 'IAM Root MFA'
    assert findings[0]['status'] == 'Pass'
    assert 'enabled' in findings[0]['details'].lower()


def test_scan_iam_access_denied():
    """Test handling of access denied errors."""
    from botocore.exceptions import ClientError
    
    # Create mock client that raises AccessDenied
    mock_client = MagicMock()
    mock_client.get_account_summary.side_effect = ClientError(
        {'Error': {'Code': 'AccessDenied', 'Message': 'Access Denied'}},
        'GetAccountSummary'
    )
    
    # Run scan - should not crash
    findings = scan_iam(mock_client)
    
    # Should return empty list on error
    assert findings == []


def test_scan_iam_no_credentials():
    """Test handling of missing credentials."""
    from botocore.exceptions import NoCredentialsError
    
    # Create mock client that raises NoCredentialsError
    mock_client = MagicMock()
    mock_client.get_account_summary.side_effect = NoCredentialsError()
    
    # Run scan - should not crash
    findings = scan_iam(mock_client)
    
    # Should return empty list on error
    assert findings == []
