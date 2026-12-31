import requests
from django.core.cache import cache

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"


def get_openphish_feed():

    cached_urls = cache.get("openphish_urls")

    if cached_urls is not None:
        return cached_urls

    try:
        response = requests.get(
            OPENPHISH_FEED_URL,
            timeout=20
        )

        response.raise_for_status()

        phishing_urls = set(
            url.strip().lower()
            for url in response.text.splitlines()
            if url.strip()
        )

        cache.set("openphish_urls", phishing_urls, 3600)

        return phishing_urls

    except requests.RequestException:
        return None