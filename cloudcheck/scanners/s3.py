"""S3 Bucket Security Scanner"""

import logging
from typing import List, Dict
import boto3
from botocore.exceptions import ClientError, NoCredentialsError

logger = logging.getLogger(__name__)


def scan_s3(client: boto3.client) -> List[Dict[str, str]]:
    """
    Scan S3 buckets for public access misconfigurations.
    
    Checks for:
    - Public ACLs
    - Disabled PublicAccessBlock settings
    
    Args:
        client: Boto3 S3 client
        
    Returns:
        List of finding dictionaries with keys: name, status, details, check
    """
    findings = []
    
    try:
        # List all buckets
        response = client.list_buckets()
        buckets = response.get('Buckets', [])
        
        logger.info(f"Scanning {len(buckets)} S3 buckets...")
        
        for bucket in buckets:
            bucket_name = bucket['Name']
            is_public = False
            details = []
            skip_bucket = False
            
            # Check bucket ACL
            try:
                acl = client.get_bucket_acl(Bucket=bucket_name)
                for grant in acl.get('Grants', []):
                    grantee = grant.get('Grantee', {})
                    if grantee.get('Type') == 'Group':
                        uri = grantee.get('URI', '')
                        if 'AllUsers' in uri or 'AuthenticatedUsers' in uri:
                            is_public = True
                            details.append("Public ACL enabled")
                            logger.warning(
                                f"Bucket {bucket_name} has public ACL"
                            )
                            break
            except ClientError as e:
                error_code = e.response['Error']['Code']
                if error_code == 'AccessDenied':
                    logger.warning(
                        f"Access denied checking ACL for {bucket_name}"
                    )
                    skip_bucket = True
                else:
                    logger.error(
                        f"Error checking ACL for {bucket_name}: {e}"
                    )
                    skip_bucket = True
            
            if skip_bucket:
                continue
            
            # Check PublicAccessBlock configuration
            try:
                pab = client.get_public_access_block(Bucket=bucket_name)
                config = pab.get('PublicAccessBlockConfiguration', {})
                
                if not all([
                    config.get('BlockPublicAcls', False),
                    config.get('IgnorePublicAcls', False),
                    config.get('BlockPublicPolicy', False),
                    config.get('RestrictPublicBuckets', False)
                ]):
                    is_public = True
                    details.append("PublicAccessBlock not fully enabled")
                    logger.warning(
                        f"Bucket {bucket_name} has incomplete "
                        f"PublicAccessBlock"
                    )
            except ClientError as e:
                error_code = e.response['Error']['Code']
                if error_code == 'NoSuchPublicAccessBlockConfiguration':
                    is_public = True
                    details.append("No PublicAccessBlock configured")
                    logger.warning(
                        f"Bucket {bucket_name} has no PublicAccessBlock"
                    )
                elif error_code == 'AccessDenied':
                    logger.warning(
                        f"Access denied checking PublicAccessBlock for "
                        f"{bucket_name}"
                    )
                    # Still record finding with what we know
                else:
                    logger.error(
                        f"Error checking PublicAccessBlock for "
                        f"{bucket_name}: {e}"
                    )
            
            # Record finding
            findings.append({
                'check': 'S3 Public Access',
                'name': bucket_name,
                'status': 'Fail' if is_public else 'Pass',
                'details': '; '.join(details) if details else 'No public access detected'
            })
            
    except NoCredentialsError:
        logger.error("No AWS credentials found")
    except ClientError as e:
        logger.error(f"Error listing S3 buckets: {e}")
    
    return findings
