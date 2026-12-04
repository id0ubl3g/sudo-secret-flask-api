from dotenv import load_dotenv
from datetime import timedelta
import os

load_dotenv()

ACCESS_TOKEN_EXPIRES = timedelta(minutes=10)
SESSION_ABSOLUTE_EXPIRES = timedelta(hours=8)
REFRESH_REUSE_GRACE_SECONDS = 10

JWT_ISSUER = "sudo-secret"
JWT_AUDIENCE = "sudo-secret-api"

REFRESH_COOKIE_PATH = "/api/auth"
REFRESH_CSRF_COOKIE_PATH = "/"
COOKIE_SAMESITE = "Strict"
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").strip().lower() == "true"

PROXY_COUNT = int(os.getenv("PROXY_COUNT", "1"))

GOOGLE_ISSUERS = {"accounts.google.com", "https://accounts.google.com"}
GOOGLE_CLOCK_SKEW_SECONDS = 10

PRESENCE_TTL_SECONDS = 120
LAST_SEEN_TTL_SECONDS = 60 * 60 * 24 * 90
