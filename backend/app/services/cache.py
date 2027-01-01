import hashlib
import json
from redis import Redis
from redis.exceptions import RedisError
from app.core.config import get_settings


class PermissionCache:
    """Policy-aware Redis decision cache with O(1) atomic versioned invalidation and hit/miss metrics."""

    def __init__(self):
        self.client = Redis.from_url(get_settings().redis_url, decode_responses=True, socket_timeout=1)

    def _version_key(self, app_id: str) -> str:
        return f"authz_version:{app_id}"

    def _stats_key(self, app_id: str) -> str:
        return f"authz_cache_stats:{app_id}"

    def current_version(self, app_id: str) -> str:
        try:
            ver = self.client.get(self._version_key(app_id))
            if ver is None:
                self.client.setnx(self._version_key(app_id), "1")
                return "1"
            return str(ver)
        except RedisError as exc:
            raise RuntimeError("Authorization cache unavailable") from exc

    def key(
        self,
        app_id: str,
        subject: str,
        resource: str,
        action: str,
        scope: str,
        policy_version: str | None = None,
        extra: str = "",
    ) -> str:
        version = policy_version if policy_version is not None else self.current_version(app_id)
        if extra:
            digest = hashlib.sha256(extra.encode()).hexdigest()[:12]
            return f"rbac:{app_id}:decision:v{version}:{subject}:{resource}:{action}:{scope}:{digest}"
        return f"rbac:{app_id}:decision:v{version}:{subject}:{resource}:{action}:{scope}"

    def get(self, key: str, app_id: str | None = None) -> dict | None:
        try:
            value = self.client.get(key)
            if app_id:
                field = "hits" if value else "misses"
                self.client.hincrby(self._stats_key(app_id), field, 1)
            return json.loads(value) if value else None
        except RedisError as exc:
            raise RuntimeError("Authorization cache unavailable") from exc

    def set(self, key: str, value: dict, ttl_seconds: int = 60) -> None:
        try:
            self.client.setex(key, ttl_seconds, json.dumps(value))
        except RedisError as exc:
            raise RuntimeError("Authorization cache unavailable") from exc

    def set_if_version(self, app_id: str, expected_version: str, key: str, value: dict, ttl_seconds: int = 60) -> bool:
        """Write cached decision only if the app's authz version has not changed since evaluation started."""
        try:
            cur = self.client.get(self._version_key(app_id))
            if cur is not None and str(cur) != str(expected_version):
                return False
            self.client.setex(key, ttl_seconds, json.dumps(value))
            return True
        except RedisError as exc:
            raise RuntimeError("Authorization cache unavailable") from exc

    def invalidate_app(self, app_id: str) -> int:
        """Immediately invalidate all cached decisions for the app via O(1) atomic version bump.

        No Redis SCAN is needed because decision keys embed the active version number;
        older keys naturally expire via TTL and can never be read or repopulate the active version.
        """
        try:
            new_ver = int(self.client.incr(self._version_key(app_id)))
            self.client.hincrby(self._stats_key(app_id), "invalidations", 1)
            return new_ver
        except RedisError as exc:
            raise RuntimeError("Authorization cache unavailable") from exc

    def stats(self, app_id: str) -> dict:
        try:
            raw = self.client.hgetall(self._stats_key(app_id)) or {}
            hits = int(raw.get("hits", 0))
            misses = int(raw.get("misses", 0))
            invalidations = int(raw.get("invalidations", 0))
            total = hits + misses
            return {
                "available": True,
                "hits": hits,
                "misses": misses,
                "hitRate": round((hits / total) * 100, 1) if total else 0.0,
                "invalidations": invalidations,
            }
        except RedisError:
            return {"available": False, "hits": 0, "misses": 0, "hitRate": 0.0, "invalidations": 0}


cache = PermissionCache()
