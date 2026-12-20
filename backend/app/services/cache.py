import json
from redis import Redis
from redis.exceptions import RedisError
from app.core.config import get_settings


class PermissionCache:
    def __init__(self):
        self.client = Redis.from_url(get_settings().redis_url, decode_responses=True, socket_timeout=1)

    def key(self, app_id: str, subject: str, resource: str, action: str, scope: str) -> str:
        return f"decision:{app_id}:{subject}:{resource}:{action}:{scope}"

    def get(self, key: str) -> dict | None:
        try:
            value = self.client.get(key)
            return json.loads(value) if value else None
        except RedisError as exc:
            raise RuntimeError("Authorization cache unavailable") from exc

    def set(self, key: str, value: dict) -> None:
        try:
            self.client.setex(key, 60, json.dumps(value))
        except RedisError as exc:
            raise RuntimeError("Authorization cache unavailable") from exc

    def invalidate_app(self, app_id: str) -> None:
        try:
            keys = self.client.scan_iter(match=f"decision:{app_id}:*")
            for key in keys:
                self.client.delete(key)
        except RedisError as exc:
            raise RuntimeError("Authorization cache unavailable") from exc


cache = PermissionCache()
