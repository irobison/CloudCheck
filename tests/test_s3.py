"""Unit tests for S3 Scanner"""

import pytest
from unittest.mock import MagicMock, patch
import boto3
from moto import mock_aws

from cloudcheck.scanners.s3 import scan_s3


@mock_aws
def test_scan_s3_public_acl():
    """Test detection of buckets with public ACL."""
    # Create mock S3 client and bucket
    client = boto3.client('s3', region_name='us-east-1')
    client.create_bucket(Bucket='public-bucket')
    
    # Set public ACL
    client.put_bucket_acl(
        Bucket='public-bucket',
        ACL='public-read'
    )
    
    # Run scan
    findings = scan_s3(client)
    
    # Verify detection
    assert len(findings) >= 1
    public_finding = next(
        (f for f in findings if f['name'] == 'public-bucket'),
        None
    )
    assert public_finding is not None
    assert public_finding['status'] == 'Fail'
    assert 'Public ACL' in public_finding['details'] or 'PublicAccessBlock' in public_finding['details']


@mock_aws
def test_scan_s3_private_bucket():
    """Test that private buckets pass the check."""
    # Create mock S3 client and bucket
    client = boto3.client('s3', region_name='us-east-1')
    client.create_bucket(Bucket='private-bucket')
    
    # Ensure private ACL (default)
    client.put_bucket_acl(
        Bucket='private-bucket',
        ACL='private'
    )
    
    # Set PublicAccessBlock
    client.put_public_access_block(
        Bucket='private-bucket',
        PublicAccessBlockConfiguration={
            'BlockPublicAcls': True,
            'IgnorePublicAcls': True,
            'BlockPublicPolicy': True,
            'RestrictPublicBuckets': True
        }
    )
    
    # Run scan
    findings = scan_s3(client)
    
    # Verify pass
    assert len(findings) >= 1
    private_finding = next(
        (f for f in findings if f['name'] == 'private-bucket'),
        None
    )
    assert private_finding is not None
    assert private_finding['status'] == 'Pass'


@mock_aws
def test_scan_s3_no_public_access_block():
    """Test detection of buckets without PublicAccessBlock."""
    # Create mock S3 client and bucket
    client = boto3.client('s3', region_name='us-east-1')
    client.create_bucket(Bucket='no-pab-bucket')
    
    # Run scan (no PublicAccessBlock configured)
    findings = scan_s3(client)
    
    # Verify detection
    assert len(findings) >= 1
    finding = next(
        (f for f in findings if f['name'] == 'no-pab-bucket'),
        None
    )
    assert finding is not None
    # Should fail because no PublicAccessBlock
    assert finding['status'] == 'Fail'


def test_scan_s3_access_denied():
    """Test handling of access denied errors."""
    # Create mock client that raises AccessDenied
    mock_client = MagicMock()
    mock_client.list_buckets.return_value = {
        'Buckets': [{'Name': 'restricted-bucket'}]
    }
    
    from botocore.exceptions import ClientError
    mock_client.get_bucket_acl.side_effect = ClientError(
        {'Error': {'Code': 'AccessDenied', 'Message': 'Access Denied'}},
        'GetBucketAcl'
    )
    
    # Run scan - should not crash
    findings = scan_s3(mock_client)
    
    # Should handle gracefully (empty or skip)
    # No assertion on findings length since we skip on AccessDenied


@mock_aws
def test_scan_s3_empty_account():
    """Test scanning an account with no buckets."""
    client = boto3.client('s3', region_name='us-east-1')
    
    # Run scan with no buckets
    findings = scan_s3(client)
    
    # Should return empty list
    assert findings == []
