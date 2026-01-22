"""EC2 Security Group Scanner"""

import logging
from typing import List, Dict
import boto3
from botocore.exceptions import ClientError, NoCredentialsError

logger = logging.getLogger(__name__)


def scan_ec2(client: boto3.client) -> List[Dict[str, str]]:
    """
    Scan EC2 Security Groups for overly permissive rules.
    
    Checks for:
    - SSH (port 22) open to 0.0.0.0/0 or ::/0
    - RDP (port 3389) open to 0.0.0.0/0 or ::/0
    
    Args:
        client: Boto3 EC2 client
        
    Returns:
        List of finding dictionaries with keys: name, status, details, check
    """
    findings = []
    
    try:
        # Describe all security groups
        response = client.describe_security_groups()
        security_groups = response.get('SecurityGroups', [])
        
        logger.info(f"Scanning {len(security_groups)} security groups...")
        
        for sg in security_groups:
            sg_id = sg['GroupId']
            sg_name = sg.get('GroupName', 'N/A')
            is_vulnerable = False
            details = []
            
            # Check inbound rules
            for rule in sg.get('IpPermissions', []):
                from_port = rule.get('FromPort')
                to_port = rule.get('ToPort')
                
                # Check if port 22 (SSH) or 3389 (RDP) is open
                vulnerable_ports = [22, 3389]
                port_names = {22: 'SSH', 3389: 'RDP'}
                
                for port in vulnerable_ports:
                    if from_port is not None and to_port is not None:
                        if from_port <= port <= to_port:
                            # Check IPv4 ranges
                            for ip_range in rule.get('IpRanges', []):
                                cidr = ip_range.get('CidrIp', '')
                                if cidr == '0.0.0.0/0':
                                    is_vulnerable = True
                                    details.append(
                                        f"Port {port} ({port_names[port]}) "
                                        f"open to 0.0.0.0/0"
                                    )
                                    logger.warning(
                                        f"Security group {sg_id} ({sg_name}) "
                                        f"has port {port} open to 0.0.0.0/0"
                                    )
                            
                            # Check IPv6 ranges
                            for ipv6_range in rule.get('Ipv6Ranges', []):
                                cidr = ipv6_range.get('CidrIpv6', '')
                                if cidr == '::/0':
                                    is_vulnerable = True
                                    details.append(
                                        f"Port {port} ({port_names[port]}) "
                                        f"open to ::/0"
                                    )
                                    logger.warning(
                                        f"Security group {sg_id} ({sg_name}) "
                                        f"has port {port} open to ::/0"
                                    )
            
            # Record finding
            findings.append({
                'check': 'EC2 Security Group',
                'name': f"{sg_id} ({sg_name})",
                'status': 'Fail' if is_vulnerable else 'Pass',
                'details': '; '.join(details) if details else 'No overly permissive rules detected'
            })
    
    except NoCredentialsError:
        logger.error("No AWS credentials found")
    except ClientError as e:
        logger.error(f"Error describing security groups: {e}")
    
    return findings
