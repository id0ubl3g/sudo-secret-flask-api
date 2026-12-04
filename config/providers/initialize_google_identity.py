from src.utils.system_utils import normalize_domain

from google.auth.transport import requests as google_requests
from cachecontrol import CacheControl
from dotenv import load_dotenv
import requests
import os

load_dotenv()

def initialize_google_identity() -> dict:
    client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()

    if not client_id:
        raise RuntimeError("GOOGLE_CLIENT_ID is not configured")

    allowed_domains = set()

    for value in os.getenv("ALLOWED_DOMAINS", "").split(","):
        if not value.strip():
            continue

        domain = normalize_domain(value)

        if not domain:
            raise RuntimeError(f"ALLOWED_DOMAINS contains an invalid domain: {value.strip()}")

        allowed_domains.add(domain)

    if not allowed_domains:
        raise RuntimeError("ALLOWED_DOMAINS is not configured")

    cached_session = CacheControl(requests.session())

    return {
        "client_id": client_id,
        "allowed_domains": frozenset(allowed_domains),
        "request": google_requests.Request(session=cached_session)
    }
