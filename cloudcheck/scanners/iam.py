"""IAM Security Scanner"""

import logging
from typing import List, Dict
import boto3
from botocore.exceptions import ClientError, NoCredentialsError

logger = logging.getLogger(__name__)


def scan_iam(client: boto3.client) -> List[Dict[str, str]]:
    """
    Scan IAM configuration for security best practices.
    
    Checks for:
    - Root account MFA enabled
    
    Args:
        client: Boto3 IAM client
        
    Returns:
        List of finding dictionaries with keys: name, status, details, check
    """
    findings = []
    
    try:
        # Get account summary
        response = client.get_account_summary()
        summary = response.get('SummaryMap', {})
        
        logger.info("Scanning IAM configuration...")
        
        # Check if root MFA is enabled
        account_mfa_enabled = summary.get('AccountMFAEnabled', 0)
        
        if account_mfa_enabled == 0:
            findings.append({
                'check': 'IAM Root MFA',
                'name': 'AWS Account',
                'status': 'Fail',
                'details': 'Root MFA is not enabled'
            })
            logger.warning("Root account MFA is not enabled")
        else:
            findings.append({
                'check': 'IAM Root MFA',
                'name': 'AWS Account',
                'status': 'Pass',
                'details': 'Root MFA is enabled'
            })
            logger.info("Root account MFA is enabled")
    
    except NoCredentialsError:
        logger.error("No AWS credentials found")
    except ClientError as e:
        logger.error(f"Error getting IAM account summary: {e}")
    
    return findings
