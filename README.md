# HeaderScope
![HeaderScope Demo](tool.png)

**MatthewSec WebSec Toolkit**

HeaderScope is a Python-based HTTP security headers analyzer developed as part of the MatthewSec Web Security Toolkit.

The tool evaluates HTTP response headers, identifies missing security headers, detects selected weak configurations, and calculates an indicative security score.

## Features

- HTTP and HTTPS response analysis.
- Security headers identification.
- Detection of selected weak configurations.
- HSTS configuration checks.
- Content Security Policy (CSP) checks.
- X-Content-Type-Options validation.
- X-Frame-Options validation.
- Referrer-Policy checks.
- Security scoring engine.
- Colorized terminal output.

## Security Headers Analyzed

- Content-Security-Policy
- Strict-Transport-Security
- X-Content-Type-Options
- Referrer-Policy
- Permissions-Policy

## Requirements

- Python 3
- Requests
- Colorama

## Installation

Clone the repository:

```bash
git clone https://github.com/Matthew1742/HeaderScope.git
```

Enter the project directory:

```bash
cd HeaderScope
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run HeaderScope:

```bash
python3 headerscope.py example.com
```

You can also specify the protocol:

```bash
python3 headerscope.py https://example.com
```

Display help:

```bash
python3 headerscope.py -h
```

## Example Output

![HeaderScpe Demo](HeaderScope.png)

HeaderScope displays:

- HTTP response status.
- Final URL after redirects.
- Response headers.
- Security header analysis.
- Weak configuration findings.
- Indicative security score.

## Important Notes

The security score is a heuristic based only on the checks currently implemented. It does not represent a complete security assessment and does not confirm whether a web application is secure or vulnerable.

Findings should be manually reviewed and interpreted in their application context.

## Disclaimer

This tool is intended for educational purposes and authorized security assessments.

Only scan systems that you own or have explicit permission to test.

The developer assumes no responsibility for unauthorized or unlawful use.

## Author

**MatthewSec**

Offensive Security | Web Security | Cybersecurity Research

GitHub: https://github.com/Matthew1742
