# CloudCheck

**Professional AWS Security Auditor CLI**

CloudCheck is a Python-based CLI tool designed for cybersecurity engineers to audit AWS accounts for common security misconfigurations. It scans S3 buckets, EC2 security groups, and IAM settings, then generates a detailed HTML report highlighting security risks.

## Features

- ✅ **S3 Public Access Scanner**: Detects buckets with public ACLs or disabled PublicAccessBlock
- ✅ **EC2 Security Group Scanner**: Identifies overly permissive SSH/RDP rules (0.0.0.0/0)
- ✅ **IAM Scanner**: Checks if root account MFA is enabled
- ✅ **HTML Report Generation**: Clean, visual report with pass/fail indicators
- ✅ **Logging**: Informative logging with configurable verbosity
- ✅ **Error Handling**: Gracefully handles AWS API errors and missing credentials

## Installation

### Prerequisites
- Python 3.9 or higher
- AWS credentials configured (via `~/.aws/credentials` or environment variables)

### Install from Source
```bash
# Clone the repository
git clone https://github.com/irobison/CloudCheck.git
cd CloudCheck

# Install dependencies
pip install -r requirements.txt

# Install in editable mode
pip install -e .
```

## Usage

### Basic Scan
```bash
cloudcheck
```

### With Options
```bash
# Specify region and output file
cloudcheck --region us-west-2 --output security-report.html

# Enable verbose logging
cloudcheck --verbose
```

### Command-Line Arguments
- `--region`: AWS region to scan (default: `us-east-1`)
- `--output`: Output HTML report filename (default: `report.html`)
- `--verbose`: Enable DEBUG-level logging

## Example Output

The tool generates an HTML report (`report.html`) with findings such as:

| Check | Resource | Status | Details |
|-------|----------|--------|---------|
| S3 Public Access | my-bad-bucket | ❌ Fail | Public ACL enabled |
| EC2 Security Group | sg-0123456789 | ❌ Fail | Port 22 open to 0.0.0.0/0 |
| Root MFA | Account | ✅ Pass | MFA enabled |

## Security Best Practices

> [!WARNING]
> Always use a **read-only IAM role** when running CloudCheck. Never use credentials with write or admin permissions for security scanning.

## Testing

Run tests using pytest:
```bash
pytest
```

Tests use `moto` to mock AWS services, so no real AWS resources are needed.

## Development

```bash
# Install development dependencies
pip install -r requirements.txt

# Run tests with coverage
pytest --cov=cloudcheck

# Check code style (PEP 8)
flake8 cloudcheck/
```

## Project Structure

```
cloudcheck/
├── cloudcheck/
│   ├── __init__.py
│   ├── cli.py              # Main CLI entry point
│   ├── scanners/
│   │   ├── __init__.py
│   │   ├── s3.py           # S3 bucket scanner
│   │   ├── ec2.py          # Security group scanner
│   │   └── iam.py          # IAM scanner
│   └── templates/
│       └── report_template.html
├── tests/
│   ├── test_s3.py
│   ├── test_ec2.py
│   ├── test_iam.py
│   └── test_cli.py
├── pyproject.toml
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

## License

MIT License - see [LICENSE](LICENSE) for details.

## Author

**Ian Robison** - Cybersecurity Engineer

---

**Disclaimer**: This tool is for educational and portfolio purposes. Always obtain proper authorization before scanning AWS accounts.
