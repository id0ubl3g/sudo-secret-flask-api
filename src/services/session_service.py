from config.session_config import SESSION_ABSOLUTE_EXPIRES, REFRESH_REUSE_GRACE_SECONDS

from flask_jwt_extended import create_access_token, create_refresh_token, get_jti
from flask import has_request_context, request
from datetime import timedelta
import logging
import time
import uuid

logger = logging.getLogger("sudo_secret.sessions")

ROTATE_SCRIPT = """
if redis.call('HGET', KEYS[1], 'refresh_jti') ~= ARGV[1] then
    return 0
end
redis.call('HSET', KEYS[1], 'refresh_jti', ARGV[2], 'previous_refresh_jti', ARGV[1], 'rotated_at', ARGV[3], 'last_seen_at', ARGV[3])
return 1
"""

class SessionService:
    def __init__(self, redis_client) -> None:
        self.redis_client = redis_client
        self.rotate_script = redis_client.register_script(ROTATE_SCRIPT)

    def _session_key(self, session_id: str) -> str:
        return f"session:{session_id}"

    def _user_sessions_key(self, user_id) -> str:
        return f"user_sessions:{user_id}"

    def _issue_tokens(self, user: dict, session_id: str, refresh_expires: timedelta) -> dict:
        identity = str(user["id"])
        claims = {
            "sid": session_id,
            "org": str(user["organization_id"])
        }

        access_token = create_access_token(identity=identity, additional_claims={**claims, "role": user["role"]})
        refresh_token = create_refresh_token(identity=identity, additional_claims=claims, expires_delta=refresh_expires)

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "refresh_jti": get_jti(refresh_token),
            "refresh_max_age": int(refresh_expires.total_seconds())
        }

    def create(self, user: dict) -> dict:
        session_id = uuid.uuid4().hex
        tokens = self._issue_tokens(user, session_id, SESSION_ABSOLUTE_EXPIRES)
        ttl = int(SESSION_ABSOLUTE_EXPIRES.total_seconds())
        now = str(int(time.time()))

        session_data = {
            "user_id": str(user["id"]),
            "organization_id": str(user["organization_id"]),
            "refresh_jti": tokens["refresh_jti"],
            "previous_refresh_jti": "",
            "rotated_at": now,
            "created_at": now,
            "last_seen_at": now,
            "ip_address": request.remote_addr if has_request_context() else "",
            "user_agent": request.user_agent.string[:256] if has_request_context() else ""
        }

        pipeline = self.redis_client.pipeline()
        pipeline.hset(self._session_key(session_id), mapping=session_data)
        pipeline.expire(self._session_key(session_id), ttl)
        pipeline.sadd(self._user_sessions_key(user["id"]), session_id)
        pipeline.expire(self._user_sessions_key(user["id"]), ttl)
        pipeline.execute()

        tokens["session_id"] = session_id
        return tokens

    def is_active(self, payload: dict) -> bool:
        session_id = payload.get("sid")

        if not isinstance(session_id, str) or not session_id:
            return False

        session = self.redis_client.hgetall(self._session_key(session_id))

        if not session or session.get("user_id") != payload.get("sub") or session.get("organization_id") != payload.get("org"):
            return False

        if payload.get("type") != "refresh":
            return True

        if payload.get("jti") == session.get("refresh_jti"):
            return True

        rotated_at = int(session.get("rotated_at") or 0)

        if payload.get("jti") == session.get("previous_refresh_jti") and time.time() - rotated_at <= REFRESH_REUSE_GRACE_SECONDS:
            return False

        logger.warning("refresh_token_reuse_detected user_id=%s session_id=%s", payload.get("sub"), session_id)
        self.revoke(session_id, payload.get("sub"))

        return False

    def rotate(self, payload: dict, user: dict) -> dict | None:
        session_id = payload["sid"]
        remaining = self.redis_client.ttl(self._session_key(session_id))

        if remaining <= 0:
            return None

        tokens = self._issue_tokens(user, session_id, timedelta(seconds=remaining))
        rotated = self.rotate_script(
            keys=[self._session_key(session_id)],
            args=[payload["jti"], tokens["refresh_jti"], str(int(time.time()))]
        )

        if not rotated:
            return None

        tokens["session_id"] = session_id
        return tokens

    def revoke(self, session_id: str, user_id) -> None:
        pipeline = self.redis_client.pipeline()
        pipeline.delete(self._session_key(session_id))
        pipeline.srem(self._user_sessions_key(user_id), session_id)
        pipeline.execute()

    def revoke_all(self, user_id) -> int:
        user_sessions_key = self._user_sessions_key(user_id)
        session_ids = list(self.redis_client.smembers(user_sessions_key))

        pipeline = self.redis_client.pipeline()

        for session_id in session_ids:
            pipeline.delete(self._session_key(session_id))

        pipeline.delete(user_sessions_key)
        pipeline.delete(f"presence:{user_id}")
        pipeline.execute()

        return len(session_ids)
