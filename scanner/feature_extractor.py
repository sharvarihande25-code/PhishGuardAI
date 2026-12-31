import re
import string
import ipaddress

from urllib.parse import urlsplit


FEATURES = [
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS"
]


def extract_features(url):

    if "://" not in url:
        url = "https://" + url

    parsed = urlsplit(url)

    hostname = (parsed.hostname or "").lower()

    url_length = len(url)

    domain_length = len(hostname)

    # Check whether the hostname is an IP address
    try:
        ipaddress.ip_address(hostname)
        is_domain_ip = 1
    except ValueError:
        is_domain_ip = 0

    # Extract TLD
    domain_parts = hostname.split(".")

    if len(domain_parts) >= 2:
        tld = domain_parts[-1]
    else:
        tld = ""

    tld_length = len(tld)

    # Count subdomains (approximation)
    no_of_subdomain = max(0, len(domain_parts) - 2)

    # Detect URL obfuscation
    obfuscated_matches = re.findall(
        r"%[0-9a-fA-F]{2}",
        url
    )

    no_of_obfuscated_char = len(obfuscated_matches)

    has_obfuscation = 1 if no_of_obfuscated_char > 0 else 0

    obfuscation_ratio = no_of_obfuscated_char / max(url_length, 1)

    # Count letters and digits
    no_of_letters = sum(char.isalpha() for char in url)

    letter_ratio = no_of_letters / max(url_length, 1)

    no_of_digits = sum(char.isdigit() for char in url)

    digit_ratio = no_of_digits / max(url_length, 1)

    # Count special URL characters
    no_of_equals = url.count("=")

    no_of_qmark = url.count("?")

    no_of_ampersand = url.count("&")

    excluded_chars = set(":/?&=#.%")

    no_of_other_special_chars = sum(
        char in string.punctuation and char not in excluded_chars
        for char in url
    )

    special_char_ratio = (
        sum(char in string.punctuation for char in url)
        / max(url_length, 1)
    )

    # HTTPS indicator
    is_https = 1 if parsed.scheme.lower() == "https" else 0

    return {
        "URLLength": url_length,
        "DomainLength": domain_length,
        "IsDomainIP": is_domain_ip,
        "TLDLength": tld_length,
        "NoOfSubDomain": no_of_subdomain,
        "HasObfuscation": has_obfuscation,
        "NoOfObfuscatedChar": no_of_obfuscated_char,
        "ObfuscationRatio": obfuscation_ratio,
        "NoOfLettersInURL": no_of_letters,
        "LetterRatioInURL": letter_ratio,
        "NoOfDegitsInURL": no_of_digits,
        "DegitRatioInURL": digit_ratio,
        "NoOfEqualsInURL": no_of_equals,
        "NoOfQMarkInURL": no_of_qmark,
        "NoOfAmpersandInURL": no_of_ampersand,
        "NoOfOtherSpecialCharsInURL": no_of_other_special_chars,
        "SpacialCharRatioInURL": special_char_ratio,
        "IsHTTPS": is_https
    }
