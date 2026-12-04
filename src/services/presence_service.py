from config.session_config import PRESENCE_TTL_SECONDS, LAST_SEEN_TTL_SECONDS

import time

class PresenceService:
    def __init__(self, redis_client) -> None:
        self.redis_client = redis_client

    def touch(self, user_id) -> None:
        pipeline = self.redis_client.pipeline()
        pipeline.set(f"presence:{user_id}", 1, ex=PRESENCE_TTL_SECONDS)
        pipeline.set(f"last_seen:{user_id}", int(time.time()), ex=LAST_SEEN_TTL_SECONDS)
        pipeline.execute()

    def clear(self, user_id) -> None:
        self.redis_client.delete(f"presence:{user_id}")

    def snapshot(self, user_ids: list) -> dict:
        if not user_ids:
            return {}

        pipeline = self.redis_client.pipeline()

        for user_id in user_ids:
            pipeline.exists(f"presence:{user_id}")
            pipeline.get(f"last_seen:{user_id}")

        results = pipeline.execute()

        return {
            str(user_id): {
                "online": bool(results[index * 2]),
                "last_seen_at": int(results[index * 2 + 1]) if results[index * 2 + 1] else None
            }
            for index, user_id in enumerate(user_ids)
        }
