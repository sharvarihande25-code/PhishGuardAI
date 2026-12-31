import requests
from datetime import datetime, timezone


def analyze_domain_age(hostname):

    results = {
        "creation_date": None,
        "domain_age_days": None,
        "registrar": "Not available",
        "domain_status": [],
        "domain_age_warning": None,
        "rdap_status": "Unavailable"
    }

    try:
        url = f"https://rdap.org/domain/{hostname}"

        response = requests.get(
            url,
            headers={"Accept": "application/rdap+json"},
            timeout=15
        )

        if response.status_code != 200:
            return results

        data = response.json()

        results["rdap_status"] = "Successfully retrieved"

        # Extract registration events
        for event in data.get("events", []):

            if event.get("eventAction") == "registration":

                creation_date = datetime.fromisoformat(
                    event["eventDate"].replace("Z", "+00:00")
                )

                results["creation_date"] = creation_date.strftime(
                    "%d %B %Y"
                )

                age = datetime.now(timezone.utc) - creation_date

                results["domain_age_days"] = age.days

                if age.days < 30:

                    results["domain_age_warning"] = (
                        "Very recently registered domain"
                    )

                elif age.days < 180:

                    results["domain_age_warning"] = (
                        "Relatively new domain"
                    )

                else:

                    results["domain_age_warning"] = (
                        "Domain is older than 180 days"
                    )

                break

        # Extract registrar
        for entity in data.get("entities", []):

            if "registrar" in entity.get("roles", []):

                vcard = entity.get("vcardArray", [])

                if len(vcard) > 1:

                    for field in vcard[1]:

                        if field[0] == "fn":
                            results["registrar"] = field[3]

                break

        # Extract domain status
        results["domain_status"] = data.get("status", [])

    except (requests.RequestException, ValueError, KeyError, TypeError):
        pass

    return results