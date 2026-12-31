import dns.resolver
import socket
import ssl
import ipaddress
from datetime import datetime, timezone


def analyze_domain(hostname):

    results = {
        "ip_addresses": [],
        "nameservers": [],
        "mx_records": [],
        "dns_status": "Unknown",
        "ssl_status": "Not checked",
        "ssl_expiry": None,
        "domain_warnings": []
    }

    # DNS Analysis
    try:
        answers = dns.resolver.resolve(hostname, "A")

        for answer in answers:
            ip = str(answer)

            results["ip_addresses"].append(ip)

        results["dns_status"] = "DNS records found"

    except Exception:
        results["dns_status"] = "DNS lookup failed"
        results["domain_warnings"].append(
            "Unable to find DNS records"
        )

    # Nameserver Analysis
    try:
        answers = dns.resolver.resolve(hostname, "NS")

        for answer in answers:
            results["nameservers"].append(str(answer))

    except Exception:
        pass

    # MX Record Analysis
    try:
        answers = dns.resolver.resolve(hostname, "MX")

        for answer in answers:
            results["mx_records"].append(str(answer))

    except Exception:
        pass

    # SSL Certificate Analysis
    try:
        addresses = results["ip_addresses"]

        if not addresses:
            raise ValueError("No IP address found")

        # Only connect to globally routable public IPs
        public_addresses = [
            ip for ip in addresses
            if ipaddress.ip_address(ip).is_global
        ]

        if not public_addresses:
            raise ValueError("No public IP address available")

        context = ssl.create_default_context()

        with socket.create_connection(
            (public_addresses[0], 443),
            timeout=5
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=hostname
            ) as secure_socket:

                certificate = secure_socket.getpeercert()

                expiry = datetime.strptime(
                    certificate["notAfter"],
                    "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)

                results["ssl_expiry"] = expiry.strftime(
                    "%d %B %Y"
                )

                if expiry > datetime.now(timezone.utc):
                    results["ssl_status"] = "Valid SSL certificate"
                else:
                    results["ssl_status"] = "Expired SSL certificate"
                    results["domain_warnings"].append(
                        "SSL certificate has expired"
                    )

    except Exception:
        results["ssl_status"] = "SSL verification failed"
        results["domain_warnings"].append(
            "Could not verify SSL certificate"
        )

    return results