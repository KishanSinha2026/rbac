import hashlib
import json
import logging
from redis import Redis
from redis.exceptions import RedisError
from app.core.config import get_settings


logger = logging.getLogger(__name__)

# Atomic Compare-And-Set Lua script: writes cache entry ONLY if the version key matches
# expected_version (or is unset on cold Redis). Prevents concurrent stale repopulation.
_SET_IF_VERSION_LUA = """
local cur = redis.call('GET', KEYS[1])
if cur == false or tostring(cur) == ARGV[1] then
    redis.call('SETEX', KEYS[2], tonumber(ARGV[2]), ARGV[3])
    return 1
end
return 0
"""


class PermissionCache:
    """Policy-aware Redis decision cache backed by authoritative PostgreSQL authz_revisions.

    - Keys embed the PostgreSQL composite revision '{central_rev}.{tenant_rev}', so Redis
      restart, eviction, or key loss can NEVER resurrect stale ALLOW entries.
    - No Redis SCAN is ever needed (O(1) logical invalidation).
    - Atomic Lua CAS prevents stale concurrent repopulation.
    - Redis outages fail safely (bypass cache when authoritative DB is reachable).
    """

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
            digest = hashlib.sha256(extra.encode()).hexdigest()[:16]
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
        if ttl_seconds <= 0:
            return
        try:
            self.client.setex(key, int(ttl_seconds), json.dumps(value))
        except RedisError as exc:
            raise RuntimeError("Authorization cache unavailable") from exc

    def set_if_version(self, app_id: str, expected_version: str, key: str, value: dict, ttl_seconds: int = 60) -> bool:
        """Atomically write cached decision only if the active version still equals expected_version."""
        if ttl_seconds <= 0:
            return False
        payload = json.dumps(value)
        try:
            if hasattr(self.client, "eval"):
                res = self.client.eval(
                    _SET_IF_VERSION_LUA,
                    2,
                    self._version_key(app_id),
                    key,
                    str(expected_version),
                    str(int(ttl_seconds)),
                    payload,
                )
                return bool(int(res))
            cur = self.client.get(self._version_key(app_id))
            if cur is not None and str(cur) != str(expected_version):
                return False
            self.client.setex(key, int(ttl_seconds), payload)
            return True
        except RedisError as exc:
            raise RuntimeError("Authorization cache unavailable") from exc

    def set_for_db_revision(self, app_id: str, db_revision: str, key: str, value: dict, ttl_seconds: int = 60) -> bool:
        """Write cached decision keyed strictly to an authoritative PostgreSQL revision."""
        if ttl_seconds <= 0:
            return False
        try:
            self.client.setex(key, int(ttl_seconds), json.dumps(value))
            return True
        except RedisError as exc:
            logger.warning("Cache write skipped during Redis outage for app=%s: %s", app_id, exc)
            return False

    def invalidate_app(self, app_id: str) -> int:
        """O(1) logical invalidation signal in Redis (authoritative correctness is enforced by PostgreSQL authz_revisions)."""
        try:
            new_ver = int(self.client.incr(self._version_key(app_id)))
            self.client.hincrby(self._stats_key(app_id), "invalidations", 1)
            return new_ver
        except RedisError as exc:
            raise RuntimeError("Authorization cache unavailable") from exc

    def invalidate_app_best_effort(self, app_id: str) -> None:
        """Best-effort cache bump that never aborts revocation or durable lifecycle processing."""
        try:
            self.invalidate_app(app_id)
        except Exception as exc:
            logger.warning("Best-effort cache invalidation failed for app=%s (PG revision remains authoritative): %s", app_id, exc)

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
