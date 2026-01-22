"""Unit tests for EC2 Scanner"""

import pytest
import boto3
from moto import mock_aws

from cloudcheck.scanners.ec2 import scan_ec2


@mock_aws
def test_scan_ec2_open_ssh():
    """Test detection of security groups with SSH open to 0.0.0.0/0."""
    # Create mock EC2 client
    client = boto3.client('ec2', region_name='us-east-1')
    
    # Create VPC (required for security groups)
    vpc = client.create_vpc(CidrBlock='10.0.0.0/16')
    vpc_id = vpc['Vpc']['VpcId']
    
    # Create security group with open SSH
    sg = client.create_security_group(
        GroupName='open-ssh-sg',
        Description='Test SG with open SSH',
        VpcId=vpc_id
    )
    sg_id = sg['GroupId']
    
    # Add SSH rule open to 0.0.0.0/0
    client.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                'IpProtocol': 'tcp',
                'FromPort': 22,
                'ToPort': 22,
                'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
            }
        ]
    )
    
    # Run scan
    findings = scan_ec2(client)
    
    # Verify detection
    assert len(findings) >= 1
    open_sg = next(
        (f for f in findings if sg_id in f['name']),
        None
    )
    assert open_sg is not None
    assert open_sg['status'] == 'Fail'
    assert 'Port 22' in open_sg['details'] or 'SSH' in open_sg['details']


@mock_aws
def test_scan_ec2_open_rdp():
    """Test detection of security groups with RDP open to 0.0.0.0/0."""
    # Create mock EC2 client
    client = boto3.client('ec2', region_name='us-east-1')
    
    # Create VPC
    vpc = client.create_vpc(CidrBlock='10.0.0.0/16')
    vpc_id = vpc['Vpc']['VpcId']
    
    # Create security group with open RDP
    sg = client.create_security_group(
        GroupName='open-rdp-sg',
        Description='Test SG with open RDP',
        VpcId=vpc_id
    )
    sg_id = sg['GroupId']
    
    # Add RDP rule open to 0.0.0.0/0
    client.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                'IpProtocol': 'tcp',
                'FromPort': 3389,
                'ToPort': 3389,
                'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
            }
        ]
    )
    
    # Run scan
    findings = scan_ec2(client)
    
    # Verify detection
    assert len(findings) >= 1
    open_sg = next(
        (f for f in findings if sg_id in f['name']),
        None
    )
    assert open_sg is not None
    assert open_sg['status'] == 'Fail'
    assert 'Port 3389' in open_sg['details'] or 'RDP' in open_sg['details']


@mock_aws
def test_scan_ec2_open_ipv6():
    """Test detection of security groups with SSH open to ::/0."""
    # Create mock EC2 client
    client = boto3.client('ec2', region_name='us-east-1')
    
    # Create VPC
    vpc = client.create_vpc(CidrBlock='10.0.0.0/16')
    vpc_id = vpc['Vpc']['VpcId']
    
    # Create security group with open SSH via IPv6
    sg = client.create_security_group(
        GroupName='open-ssh-ipv6-sg',
        Description='Test SG with open SSH via IPv6',
        VpcId=vpc_id
    )
    sg_id = sg['GroupId']
    
    # Add SSH rule open to ::/0
    client.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                'IpProtocol': 'tcp',
                'FromPort': 22,
                'ToPort': 22,
                'Ipv6Ranges': [{'CidrIpv6': '::/0'}]
            }
        ]
    )
    
    # Run scan
    findings = scan_ec2(client)
    
    # Verify detection
    assert len(findings) >= 1
    open_sg = next(
        (f for f in findings if sg_id in f['name']),
        None
    )
    assert open_sg is not None
    assert open_sg['status'] == 'Fail'


@mock_aws
def test_scan_ec2_secure_sg():
    """Test that secure security groups pass."""
    # Create mock EC2 client
    client = boto3.client('ec2', region_name='us-east-1')
    
    # Create VPC
    vpc = client.create_vpc(CidrBlock='10.0.0.0/16')
    vpc_id = vpc['Vpc']['VpcId']
    
    # Create security group with restricted SSH
    sg = client.create_security_group(
        GroupName='secure-sg',
        Description='Test SG with restricted SSH',
        VpcId=vpc_id
    )
    sg_id = sg['GroupId']
    
    # Add SSH rule restricted to specific IP
    client.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                'IpProtocol': 'tcp',
                'FromPort': 22,
                'ToPort': 22,
                'IpRanges': [{'CidrIp': '192.168.1.0/24'}]
            }
        ]
    )
    
    # Run scan
    findings = scan_ec2(client)
    
    # Verify pass
    assert len(findings) >= 1
    secure_sg = next(
        (f for f in findings if sg_id in f['name']),
        None
    )
    assert secure_sg is not None
    assert secure_sg['status'] == 'Pass'


@mock_aws
def test_scan_ec2_no_security_groups():
    """Test scanning with only default security group."""
    # Create mock EC2 client
    client = boto3.client('ec2', region_name='us-east-1')
    
    # Run scan (only default VPC SGs exist)
    findings = scan_ec2(client)
    
    # Should return findings for default SGs
    assert isinstance(findings, list)
