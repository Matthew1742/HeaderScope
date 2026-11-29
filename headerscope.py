
import requests
from urllib.parse import urlparse
import argparse

from colorama import Fore, Style, init


# ==========================================
# MATTHEWSEC - HEADERSCOPE
# HTTP Security Headers Analyzer
# ==========================================

init(autoreset=True)


# ==========================================
# COLOR PALETTE
# ==========================================

GREEN = Fore.GREEN
RED = Fore.RED
YELLOW = Fore.YELLOW
CYAN = Fore.CYAN
WHITE = Fore.WHITE
BLUE = Fore.BLUE
MAGENTA = Fore.MAGENTA
GRAY = Fore.LIGHTBLACK_EX
BOLD = Style.BRIGHT
RESET = Style.RESET_ALL


# ==========================================
# SECURITY HEADERS
# ==========================================

SECURITY_HEADERS = {
    "Content-Security-Policy": "Helps mitigate XSS and content injection attacks",
    "Strict-Transport-Security": "Enforces HTTPS connections",
    "X-Content-Type-Options": "Helps prevent MIME sniffing",
    "Referrer-Policy": "Controls referrer information",
    "Permissions-Policy": "Controls access to browser features"
}


# ==========================================
# VISUAL FUNCTIONS
# ==========================================

def print_banner():

    print(GREEN + BOLD + r"""
 __  __       _   _   _                ____                  
|  \/  | __ _| |_| |_| |__   _____  __/ ___|  ___ ___  _ __  
| |\/| |/ _` | __| __| '_ \ / _ \ \/ /\___ \ / __/ _ \| '_ \ 
| |  | | (_| | |_| |_| | | |  __/>  <  ___) | (_| (_) | |_) |
|_|  |_|\__,_|\__|\__|_| |_|\___/_/\_\|____/ \___\___/| .__/ 
                                                       |_|    
""")

    print(CYAN + BOLD + "       MATTHEWSEC | WEB SECURITY TOOLKIT")
    print(GRAY + "       HTTP SECURITY HEADERS ANALYZER")
    print(GREEN + "  " + "=" * 55 + RESET)


def print_section(title):

    print()
    print(GREEN + BOLD + "  [ " + title + " ]")
    print(GRAY + "  " + "-" * 55)


def print_success(message):

    print(GREEN + "  [+] " + message)


def print_warning(message):

    print(YELLOW + "  [!] " + message)


def print_error(message):

    print(RED + "  [-] " + message)


def print_info(message):

    print(CYAN + "  [*] " + message)


def print_score_bar(score):

    filled = int(score / 5)
    empty = 20 - filled

    if score >= 75:
        color = GREEN
    elif score >= 50:
        color = YELLOW
    else:
        color = RED

    bar = color + "█" * filled + GRAY + "░" * empty

    print()
    print("  " + bar + RESET + f"  {BOLD}{score}/100{RESET}")


# ==========================================
# PHASE 1 - URL NORMALIZATION
# ==========================================

def normalize_url(url):

    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)

    if not parsed.hostname:
        raise ValueError("Invalid URL: hostname missing")

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Invalid URL scheme")

    try:
        parsed.port
    except ValueError:
        raise ValueError("Invalid port in URL")

    return url


# ==========================================
# PHASE 2 - SECURITY HEADERS ANALYSIS
# ==========================================

def analyze_headers(headers, is_https):

    findings = []

    for header, description in SECURITY_HEADERS.items():

        if header == "Strict-Transport-Security" and not is_https:
            continue

        if header not in headers:

            findings.append({
                "header": header,
                "status": "MISSING",
                "description": description
            })

        else:

            findings.append({
                "header": header,
                "status": "PRESENT",
                "description": description
            })

    return findings


# ==========================================
# PHASE 3 - WEAK CONFIGURATION DETECTION
# ==========================================

def check_weak_headers(headers, is_https):

    findings = []

    # HSTS

    if is_https:

        hsts = headers.get("Strict-Transport-Security")

        if hsts:

            if "max-age=" not in hsts.lower():

                findings.append({
                    "header": "Strict-Transport-Security",
                    "message": "HSTS: max-age directive is missing"
                })

            else:

                try:

                    max_age = int(
                        hsts.lower().split("max-age=")[1].split(";")[0].strip()
                    )

                    if max_age < 31536000:

                        findings.append({
                            "header": "Strict-Transport-Security",
                            "message": f"HSTS: max-age is below one year ({max_age})"
                        })

                except ValueError:

                    findings.append({
                        "header": "Strict-Transport-Security",
                        "message": "HSTS: max-age has an invalid value"
                    })

    # CONTENT SECURITY POLICY

    csp = headers.get("Content-Security-Policy")

    if csp:

        if "'unsafe-inline'" in csp.lower():

            findings.append({
                "header": "Content-Security-Policy",
                "message": "CSP: unsafe-inline directive detected"
            })

        if "'unsafe-eval'" in csp.lower():

            findings.append({
                "header": "Content-Security-Policy",
                "message": "CSP: unsafe-eval directive detected"
            })

        if "default-src *" in csp.lower():

            findings.append({
                "header": "Content-Security-Policy",
                "message": "CSP: wildcard default-src detected"
            })

    # X-CONTENT-TYPE-OPTIONS

    xcto = headers.get("X-Content-Type-Options")

    if xcto and xcto.lower().strip() != "nosniff":

        findings.append({
            "header": "X-Content-Type-Options",
            "message": "X-Content-Type-Options: unexpected value"
        })

    # X-FRAME-OPTIONS

    xfo = headers.get("X-Frame-Options")

    if xfo and xfo.upper().strip() not in ("DENY", "SAMEORIGIN"):

        findings.append({
            "header": "X-Frame-Options",
            "message": "X-Frame-Options: unrecognized or weak value"
        })

    # REFERRER POLICY

    referrer = headers.get("Referrer-Policy")

    if referrer:

        if referrer.lower().strip() in (
            "unsafe-url",
            "no-referrer-when-downgrade"
        ):

            findings.append({
                "header": "Referrer-Policy",
                "message": "Referrer-Policy: potentially permissive policy"
            })

    return findings


# ==========================================
# PHASE 4 - SECURITY SCORING ENGINE
# ==========================================

def calculate_score(header_findings, weak_findings):

    total_checks = len(header_findings)

    if total_checks == 0:
        return 0

    weak_headers = set()

    for finding in weak_findings:
        weak_headers.add(finding["header"])

    score = 0

    for finding in header_findings:

        header = finding["header"]
        status = finding["status"]

        if status == "PRESENT" and header not in weak_headers:
            score += 1

    percentage = (score / total_checks) * 100

    return round(percentage)


# ==========================================
# PHASE 5 - SCORE CLASSIFICATION
# ==========================================

def classify_score(score):

    if score >= 90:
        return "EXCELLENT"

    elif score >= 75:
        return "GOOD"

    elif score >= 50:
        return "MODERATE"

    elif score >= 25:
        return "POOR"

    else:
        return "CRITICAL"


def score_color(score):

    if score >= 90:
        return GREEN

    elif score >= 75:
        return GREEN

    elif score >= 50:
        return YELLOW

    else:
        return RED


# ==========================================
# PHASE 6 - MAIN SCANNER
# ==========================================

def scan(target):

    try:
        target = normalize_url(target)

    except ValueError as error:
        print_error(f"URL error: {error}")
        return

    print_banner()

    print_section("TARGET INFORMATION")

    print_info(f"Target: {target}")
    print_info("Starting HTTP security analysis...")

    try:

        response = requests.get(
            target,
            timeout=10,
            allow_redirects=True,
            headers={
                "User-Agent": "MatthewSec-HeaderScope/1.0"
            }
        )

        is_https = response.url.lower().startswith("https://")

        print_success(f"HTTP Status: {response.status_code}")
        print_success(f"Final URL: {response.url}")

        # RESPONSE HEADERS

        print_section("RESPONSE HEADERS")

        for header, value in response.headers.items():

            print(
                CYAN + "  " + header +
                WHITE + ": " + value
            )

        # SECURITY HEADERS ANALYSIS

        findings = analyze_headers(
            response.headers,
            is_https
        )

        print_section("SECURITY HEADERS ANALYSIS")

        for finding in findings:

            if finding["status"] == "PRESENT":

                status_color = GREEN
                status_symbol = "[+]"

            else:

                status_color = RED
                status_symbol = "[-]"

            print(
                status_color + BOLD +
                f"  {status_symbol} {finding['status']}" +
                WHITE + f" | {finding['header']}"
            )

            print(
                GRAY + f"      {finding['description']}"
            )

        # WEAK CONFIGURATION ANALYSIS

        weak_findings = check_weak_headers(
            response.headers,
            is_https
        )

        print_section("WEAK CONFIGURATION ANALYSIS")

        if weak_findings:

            for finding in weak_findings:
                print_warning(finding["message"])

        else:

            print_success(
                "No weak configurations detected by current checks."
            )

        # SECURITY SCORE

        security_score = calculate_score(
            findings,
            weak_findings
        )

        classification = classify_score(
            security_score
        )

        color = score_color(security_score)

        print_section("SECURITY SCORE")

        print_score_bar(security_score)

        print(
            color + BOLD +
            f"  Security Rating: {classification}"
        )

        # SCAN SUMMARY

        print_section("SCAN SUMMARY")

        print_info(f"Target: {response.url}")
        print_info(f"HTTP Status: {response.status_code}")
        print_info(f"Security Headers Checked: {len(findings)}")
        print_info(f"Weak Configurations: {len(weak_findings)}")

        print(
            color + BOLD +
            f"  Final Score: {security_score}/100"
        )

        print()
        print(GREEN + BOLD + "  " + "=" * 55)
        print(GREEN + BOLD + "          SCAN COMPLETED")
        print(GREEN + BOLD + "  " + "=" * 55 + RESET)
        print()

    except requests.exceptions.RequestException as error:

        print_error(f"Request error: {error}")


# ==========================================
# PHASE 7 - COMMAND LINE INTERFACE
# ==========================================

def main():

    parser = argparse.ArgumentParser(
        description="MatthewSec HeaderScope - HTTP Security Headers Analyzer"
    )

    parser.add_argument(
        "target",
        help="Target URL to analyze (example: https://example.com)"
    )

    args = parser.parse_args()

    scan(args.target)


if __name__ == "__main__":
    main()
