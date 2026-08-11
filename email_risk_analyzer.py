import re
import sys
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse


# ============================================================
# EMAIL RISK ANALYZER
# Educational Cybersecurity Project
# ============================================================

URGENCY_KEYWORDS = [
    "urgent",
    "immediately",
    "action required",
    "verify now",
    "verify your account",
    "account suspended",
    "account locked",
    "confirm now",
    "within 24 hours",
    "within 30 minutes",
    "click here",
    "security alert",
    "password expires",
    "your account will be closed"
]

SUSPICIOUS_EXTENSIONS = (
    ".exe", ".scr", ".bat", ".cmd",
    ".vbs", ".js", ".zip"
)


# ============================================================
# READ EMAIL
# ============================================================

def read_email(filename):
    try:
        with open(filename, "rb") as file:
            return BytesParser(policy=policy.default).parse(file)

    except FileNotFoundError:
        print(f"[ERROR] File not found: {filename}")
        return None

    except Exception as error:
        print(f"[ERROR] Unable to read email: {error}")
        return None


# ============================================================
# EXTRACT EMAIL BODY
# ============================================================

def extract_body(message):

    plain_text = []
    html_text = []

    if message.is_multipart():

        for part in message.walk():

            if part.get_content_disposition() == "attachment":
                continue

            content_type = part.get_content_type()

            try:
                content = part.get_content()
            except Exception:
                continue

            if content_type == "text/plain":
                plain_text.append(content)

            elif content_type == "text/html":
                html_text.append(content)

    else:

        try:
            content = message.get_content()

            if message.get_content_type() == "text/plain":
                plain_text.append(content)

            elif message.get_content_type() == "text/html":
                html_text.append(content)

        except Exception:
            pass

    # Prefer plain text
    if plain_text:
        return "\n".join(plain_text)

    # Remove HTML tags if only HTML is available
    if html_text:
        html = "\n".join(html_text)
        return re.sub(r"<[^>]+>", " ", html)

    return ""


# ============================================================
# EXTRACT URLS
# ============================================================

def extract_urls(text):

    pattern = r'https?://[^\s<>"\']+'

    urls = re.findall(
        pattern,
        text,
        flags=re.IGNORECASE
    )

    # Remove duplicate URLs
    return list(dict.fromkeys(urls))


# ============================================================
# CHECK URLS
# ============================================================

def analyze_urls(urls):

    findings = []
    score = 0

    for url in urls:

        try:
            parsed = urlparse(url)

            domain = parsed.hostname

            if not domain:
                continue

            domain = domain.lower()

            # ------------------------------------------------
            # IP address instead of domain
            # ------------------------------------------------

            if re.fullmatch(
                r"\d{1,3}(\.\d{1,3}){3}",
                domain
            ):

                findings.append(
                    f"Suspicious URL uses an IP address: {url}"
                )

                score += 15

            # ------------------------------------------------
            # Punycode domain
            # ------------------------------------------------

            if "xn--" in domain:

                findings.append(
                    f"Possible look-alike/punycode domain: {url}"
                )

                score += 15

            # ------------------------------------------------
            # Excessive subdomains
            # ------------------------------------------------

            if domain.count(".") >= 3:

                findings.append(
                    f"URL contains multiple subdomains: {url}"
                )

                score += 5

            # ------------------------------------------------
            # Suspicious file
            # ------------------------------------------------

            path = parsed.path.lower()

            if path.endswith(SUSPICIOUS_EXTENSIONS):

                findings.append(
                    f"URL points to a potentially risky file: {url}"
                )

                score += 15

        except Exception:
            findings.append(
                f"Unable to analyze URL: {url}"
            )

    return findings, score


# ============================================================
# CHECK URGENCY / SOCIAL ENGINEERING
# ============================================================

def analyze_urgency(body):

    findings = []
    score = 0

    body_lower = body.lower()

    for keyword in URGENCY_KEYWORDS:

        if keyword in body_lower:

            findings.append(
                f"Urgency/social-engineering phrase detected: "
                f"'{keyword}'"
            )

            score += 5

    return findings, score


# ============================================================
# CHECK EMAIL HEADERS
# ============================================================

def analyze_headers(message):

    findings = []
    score = 0

    from_header = message.get("From", "")
    return_path = message.get("Return-Path", "")
    authentication = message.get(
        "Authentication-Results",
        ""
    )

    received_headers = message.get_all(
        "Received",
        []
    )

    # --------------------------------------------------------
    # FROM HEADER
    # --------------------------------------------------------

    if not from_header:

        findings.append(
            "Missing From header."
        )

        score += 10

    # --------------------------------------------------------
    # RETURN-PATH
    # --------------------------------------------------------

    if from_header and return_path:

        from_match = re.search(
            r"@([A-Za-z0-9.-]+)",
            from_header
        )

        return_match = re.search(
            r"@([A-Za-z0-9.-]+)",
            return_path
        )

        if from_match and return_match:

            from_domain = from_match.group(1).lower()
            return_domain = return_match.group(1).lower()

            if from_domain != return_domain:

                findings.append(
                    "From domain and Return-Path domain "
                    "do not match."
                )

                score += 15

    elif not return_path:

        findings.append(
            "Return-Path header is missing."
        )

        score += 5

    # --------------------------------------------------------
    # SPF
    # --------------------------------------------------------

    spf = re.search(
        r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)",
        authentication,
        re.IGNORECASE
    )

    if spf:

        result = spf.group(1).lower()

        if result == "fail":

            findings.append(
                "SPF authentication failed."
            )

            score += 20

        elif result == "softfail":

            findings.append(
                "SPF authentication returned softfail."
            )

            score += 10

        elif result == "pass":

            findings.append(
                "SPF authentication passed."
            )

    else:

        findings.append(
            "SPF result was not found."
        )

        score += 5

    # --------------------------------------------------------
    # DKIM
    # --------------------------------------------------------

    dkim = re.search(
        r"\bdkim=(pass|fail|neutral|none|temperror|permerror)",
        authentication,
        re.IGNORECASE
    )

    if dkim:

        result = dkim.group(1).lower()

        if result == "fail":

            findings.append(
                "DKIM authentication failed."
            )

            score += 20

        elif result == "pass":

            findings.append(
                "DKIM authentication passed."
            )

    else:

        findings.append(
            "DKIM result was not found."
        )

        score += 5

    # --------------------------------------------------------
    # DMARC
    # --------------------------------------------------------

    dmarc = re.search(
        r"\bdmarc=(pass|fail|bestguesspass|none|temperror|permerror)",
        authentication,
        re.IGNORECASE
    )

    if dmarc:

        result = dmarc.group(1).lower()

        if result == "fail":

            findings.append(
                "DMARC authentication failed."
            )

            score += 20

        elif result == "pass":

            findings.append(
                "DMARC authentication passed."
            )

    else:

        findings.append(
            "DMARC result was not found."
        )

    # --------------------------------------------------------
    # RECEIVED
    # --------------------------------------------------------

    if not received_headers:

        findings.append(
            "No Received headers found."
        )

        score += 5

    return findings, score


# ============================================================
# RISK LEVEL
# ============================================================

def get_risk_level(score):

    if score >= 60:
        return "HIGH"

    if score >= 30:
        return "MEDIUM"

    return "LOW"


# ============================================================
# GENERATE REPORT
# ============================================================

def generate_report(
    message,
    urls,
    findings,
    score,
    risk_level
):

    report_name = "phishing_analysis_report.txt"

    with open(
        report_name,
        "w",
        encoding="utf-8"
    ) as report:

        report.write("=" * 65 + "\n")
        report.write("             EMAIL SECURITY AUDIT REPORT\n")
        report.write("=" * 65 + "\n\n")

        report.write("EMAIL INFORMATION\n")
        report.write("-" * 65 + "\n")

        report.write(
            f"From        : "
            f"{message.get('From', 'Not available')}\n"
        )

        report.write(
            f"To          : "
            f"{message.get('To', 'Not available')}\n"
        )

        report.write(
            f"Subject     : "
            f"{message.get('Subject', 'Not available')}\n"
        )

        report.write(
            f"Return-Path : "
            f"{message.get('Return-Path', 'Not available')}\n"
        )

        report.write("\n")

        report.write("ANALYSIS RESULTS\n")
        report.write("-" * 65 + "\n")

        report.write(
            f"URLs Found  : {len(urls)}\n"
        )

        report.write(
            f"Risk Score  : {score}/100\n"
        )

        report.write(
            f"Risk Level  : {risk_level}\n"
        )

        report.write("\n")

        report.write("SECURITY FINDINGS\n")
        report.write("-" * 65 + "\n")

        if findings:

            for number, finding in enumerate(
                findings,
                start=1
            ):

                report.write(
                    f"{number}. {finding}\n"
                )

        else:

            report.write(
                "No obvious phishing indicators detected.\n"
            )

        report.write("\n")

        report.write("DISCLAIMER\n")
        report.write("-" * 65 + "\n")

        report.write(
            "This tool provides heuristic analysis for "
            "educational and defensive purposes. A LOW risk "
            "score does not guarantee that an email is safe.\n"
        )

    return report_name


# ============================================================
# MAIN ANALYSIS
# ============================================================

def analyze_email(filename):

    message = read_email(filename)

    if message is None:
        return

    body = extract_body(message)

    urls = extract_urls(body)

    findings = []
    total_score = 0

    # Header analysis
    header_findings, header_score = analyze_headers(
        message
    )

    findings.extend(header_findings)
    total_score += header_score

    # URL analysis
    url_findings, url_score = analyze_urls(
        urls
    )

    findings.extend(url_findings)
    total_score += url_score

    # Urgency analysis
    urgency_findings, urgency_score = analyze_urgency(
        body
    )

    findings.extend(urgency_findings)
    total_score += urgency_score

    # Limit score
    total_score = min(
        total_score,
        100
    )

    risk_level = get_risk_level(
        total_score
    )

    # --------------------------------------------------------
    # CONSOLE OUTPUT
    # --------------------------------------------------------

    print("\n" + "=" * 65)
    print("                    EMAIL RISK ANALYZER")
    print("=" * 65)

    print("\nEMAIL INFORMATION")
    print("-" * 65)

    print(
        "From        :",
        message.get("From", "Not available")
    )

    print(
        "To          :",
        message.get("To", "Not available")
    )

    print(
        "Subject     :",
        message.get("Subject", "Not available")
    )

    print(
        "Return-Path :",
        message.get("Return-Path", "Not available")
    )

    print("\nANALYSIS RESULTS")
    print("-" * 65)

    print(
        "URLs Found  :",
        len(urls)
    )

    print(
        "Risk Score  :",
        f"{total_score}/100"
    )

    print(
        "Risk Level  :",
        risk_level
    )

    print("\nSECURITY FINDINGS")
    print("-" * 65)

    if findings:

        for number, finding in enumerate(
            findings,
            start=1
        ):

            print(
                f"{number}. {finding}"
            )

    else:

        print(
            "No obvious phishing indicators detected."
        )

    report = generate_report(
        message,
        urls,
        findings,
        total_score,
        risk_level
    )

    print("\n" + "=" * 65)
    print(
        f"[SUCCESS] Report generated: {report}"
    )
    print("=" * 65)


# ============================================================
# PROGRAM ENTRY
# ============================================================

if __name__ == "__main__":

    if len(sys.argv) != 2:

        print("\nUsage:")
        print(
            "python email_risk_analyzer.py <email_file>"
        )

        print("\nExample:")
        print(
            "python email_risk_analyzer.py sample_email.eml"
        )

        sys.exit(1)

    analyze_email(
        sys.argv[1]
    )