from urllib.parse import urlsplit
import ipaddress


def analyze_url(url):

    suspicious_features = []
    risk_score = 0

    parsed = urlsplit(url)
    hostname = parsed.hostname or ""

    # 1. Check URL length
    if len(url) > 100:
        suspicious_features.append("Unusually long URL")
        risk_score += 15

    # 2. Check whether URL uses an IP address
    try:
        ipaddress.ip_address(hostname)
        suspicious_features.append("Website uses an IP address instead of a domain")
        risk_score += 25

    except ValueError:
        pass

    # 3. Check suspicious words
    suspicious_words = [
        "login",
        "verify",
        "update",
        "account",
        "secure",
        "password",
        "banking",
        "confirm"
    ]

    for word in suspicious_words:
        if word in url.lower():
            suspicious_features.append(
                f"Suspicious keyword found: {word}"
            )
            risk_score += 10

    # 4. Check for @ symbol
    if "@" in url:
        suspicious_features.append("URL contains an @ symbol")
        risk_score += 20

    # 5. Check for excessive hyphens in hostname
    if hostname.count("-") >= 3:
        suspicious_features.append("Multiple hyphens in domain name")
        risk_score += 15

    # 6. Check number of subdomains
    domain_parts = hostname.split(".")

    if len(domain_parts) >= 5:
        suspicious_features.append("Unusually high number of domain sections")
        risk_score += 15

    # Limit score to 100
    risk_score = min(risk_score, 100)

    return {
        "risk_score": risk_score,
        "suspicious_features": suspicious_features
    }