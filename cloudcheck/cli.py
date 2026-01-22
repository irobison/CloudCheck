"""CloudCheck CLI - AWS Security Auditor

Main entry point for the CloudCheck security auditing tool.
"""

import argparse
import logging
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import List, Dict

import boto3
from botocore.exceptions import NoCredentialsError
from jinja2 import Environment, FileSystemLoader

from cloudcheck.scanners import scan_s3, scan_ec2, scan_iam

logger = logging.getLogger(__name__)


def configure_logging(verbose: bool = False) -> None:
    """
    Configure logging for the application.
    
    Args:
        verbose: If True, set log level to DEBUG. Otherwise, use INFO.
    """
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )


def create_session(region: str) -> boto3.Session:
    """
    Create a boto3 session with optional AWS profile.
    
    Args:
        region: AWS region for the session
        
    Returns:
        Configured boto3.Session
    """
    profile_name = os.environ.get('AWS_PROFILE')
    
    if profile_name:
        logger.info(f"Using AWS profile: {profile_name}")
        return boto3.Session(profile_name=profile_name, region_name=region)
    else:
        logger.info("Using default AWS credentials")
        return boto3.Session(region_name=region)


def run_scans(session: boto3.Session) -> List[Dict[str, str]]:
    """
    Execute all security scanners and collect findings.
    
    Args:
        session: Configured boto3 session
        
    Returns:
        List of all findings from all scanners
    """
    findings = []
    
    try:
        # S3 Scanner
        logger.info("Starting S3 scan...")
        s3_client = session.client('s3')
        s3_findings = scan_s3(s3_client)
        findings.extend(s3_findings)
        logger.info(f"S3 scan complete: {len(s3_findings)} findings")
        
        # EC2 Scanner
        logger.info("Starting EC2 scan...")
        ec2_client = session.client('ec2')
        ec2_findings = scan_ec2(ec2_client)
        findings.extend(ec2_findings)
        logger.info(f"EC2 scan complete: {len(ec2_findings)} findings")
        
        # IAM Scanner
        logger.info("Starting IAM scan...")
        iam_client = session.client('iam')
        iam_findings = scan_iam(iam_client)
        findings.extend(iam_findings)
        logger.info(f"IAM scan complete: {len(iam_findings)} findings")
        
    except NoCredentialsError:
        logger.error(
            "No AWS credentials found. Please configure your credentials using "
            "AWS CLI, environment variables, or IAM role."
        )
        logger.warning("Scan aborted due to missing credentials.")
    
    return findings


def generate_report(findings: List[Dict[str, str]], output_path: str) -> None:
    """
    Generate an HTML report from the scan findings.
    
    Args:
        findings: List of finding dictionaries
        output_path: Path to write the HTML report
    """
    # Locate template directory
    template_dir = Path(__file__).parent / 'templates'
    
    if not template_dir.exists():
        logger.error(f"Template directory not found: {template_dir}")
        return
    
    # Set up Jinja2 environment
    env = Environment(loader=FileSystemLoader(template_dir))
    template = env.get_template('report_template.html')
    
    # Calculate summary statistics
    total_checks = len(findings)
    passed_checks = sum(1 for f in findings if f.get('status') == 'Pass')
    failed_checks = sum(1 for f in findings if f.get('status') == 'Fail')
    
    # Render template
    html_content = template.render(
        findings=findings,
        timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        total_checks=total_checks,
        passed_checks=passed_checks,
        failed_checks=failed_checks
    )
    
    # Write report
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    logger.info(f"Report generated: {output_path}")


def parse_args() -> argparse.Namespace:
    """
    Parse command-line arguments.
    
    Returns:
        Parsed arguments namespace
    """
    parser = argparse.ArgumentParser(
        prog='cloudcheck',
        description='AWS Security Auditor - Scan your AWS account for security misconfigurations'
    )
    
    parser.add_argument(
        '--region',
        type=str,
        default='us-east-1',
        help='AWS region to scan (default: us-east-1)'
    )
    
    parser.add_argument(
        '--output',
        type=str,
        default='report.html',
        help='Output HTML report filename (default: report.html)'
    )
    
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='Enable verbose (DEBUG) logging'
    )
    
    return parser.parse_args()


def main() -> int:
    """
    Main entry point for the CLI.
    
    Returns:
        Exit code (0 for success, 1 for failure)
    """
    args = parse_args()
    
    # Configure logging
    configure_logging(args.verbose)
    
    logger.info("=" * 50)
    logger.info("CloudCheck - AWS Security Auditor")
    logger.info("=" * 50)
    logger.info(f"Region: {args.region}")
    logger.info(f"Output: {args.output}")
    
    # Create session and run scans
    try:
        session = create_session(args.region)
        findings = run_scans(session)
        
        if findings:
            # Generate report
            generate_report(findings, args.output)
            
            # Summary output
            passed = sum(1 for f in findings if f.get('status') == 'Pass')
            failed = sum(1 for f in findings if f.get('status') == 'Fail')
            
            logger.info("=" * 50)
            logger.info(f"Scan Complete: {len(findings)} total checks")
            logger.info(f"  Passed: {passed}")
            logger.info(f"  Failed: {failed}")
            logger.info("=" * 50)
            
            return 0 if failed == 0 else 1
        else:
            logger.warning("No findings collected. Check your AWS credentials and permissions.")
            return 1
            
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
