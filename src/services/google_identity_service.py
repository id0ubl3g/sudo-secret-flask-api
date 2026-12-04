from config.session_config import GOOGLE_ISSUERS, GOOGLE_CLOCK_SKEW_SECONDS

from src.services.errors import InvalidGoogleToken, GoogleUnavailable

from google.auth.exceptions import TransportError, GoogleAuthError
from google.oauth2 import id_token
import hashlib
import time

class GoogleIdentityService:
    def __init__(self, client_id: str, google_request, redis_client) -> None:
        self.client_id = client_id
        self.google_request = google_request
        self.redis_client = redis_client

    def verify(self, credential: str) -> dict:
        try:
            claims = id_token.verify_oauth2_token(
                credential,
                self.google_request,
                self.client_id,
                clock_skew_in_seconds=GOOGLE_CLOCK_SKEW_SECONDS
            )

        except TransportError as error:
            raise GoogleUnavailable() from error

        except (ValueError, GoogleAuthError) as error:
            raise InvalidGoogleToken("invalid_signature_or_claims") from error

        if claims.get("iss") not in GOOGLE_ISSUERS:
            raise InvalidGoogleToken("invalid_issuer")

        if claims.get("aud") != self.client_id:
            raise InvalidGoogleToken("invalid_audience")

        expires_at = claims.get("exp")

        if not isinstance(expires_at, (int, float)) or expires_at + GOOGLE_CLOCK_SKEW_SECONDS <= time.time():
            raise InvalidGoogleToken("expired")

        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise InvalidGoogleToken("missing_subject")

        if not isinstance(claims.get("email"), str) or "@" not in claims["email"]:
            raise InvalidGoogleToken("missing_email")

        if claims.get("email_verified") is not True:
            raise InvalidGoogleToken("email_not_verified")

        self._consume(credential, expires_at)

        return claims

    def _consume(self, credential: str, expires_at: float) -> None:
        digest = hashlib.sha256(credential.encode()).hexdigest()
        ttl = max(int(expires_at - time.time()) + GOOGLE_CLOCK_SKEW_SECONDS, 1)

        if not self.redis_client.set(f"google_credential:{digest}", 1, nx=True, ex=ttl):
            raise InvalidGoogleToken("credential_replayed")
