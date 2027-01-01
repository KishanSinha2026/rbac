# Nexyom RBAC Middleware Kit for `nexyomai-backend`

Tailored for **Nexyom Control Plane API** (`http://localhost:9000`, 13 paths / 25 operations).

## Files
- `nexyom_rbac_middleware.py` — Drop-in FastAPI middleware (`NexyomControlPlaneRBACMiddleware`) + optional route dependency (`require_permission(resource, action)`). Fail-closed (`401` invalid JWT, `403` DENY, `503` RBAC unreachable).
- `endpoint_permission_map.json` — Complete mapping of all 25 operations (21 protected business routes mapped to `summary`, `orgs`, `managers`, `platforms`, `projects`; 4 auth/health routes excluded).
- `nexyom.env.example` — Required environment variables pointing at Nexyom Access (`d6e9e952-a167-4b78-bfac-b185745d7331`) and Keycloak realm `nexyom`.

## Important Finding: Local HS256 JWT vs Keycloak RS256 JWT
Currently, `POST http://localhost:9000/api/auth/login` returns a **local HS256 JWT** (`{"sub": "1", "email": "admin@nexyom.ai"}`) with **no `iss`, `aud`, or `azp` claims**.

Keycloak (`http://localhost:8080/realms/nexyom`) IS running and connected to Nexyom Access, so to enforce RBAC:
1. Update `nexyomai-frontend` / `nexyomai-backend` to sign users in via **Keycloak OIDC** (so requests send Keycloak **RS256** Bearer tokens with `iss`, `aud`, `sub`, `exp`, `iat`, and `application_id` claims).
2. Copy `nexyom_rbac_middleware.py` into `nexyomai-backend`, install `pyjwt[crypto]` and `httpx`, and set env vars from `nexyom.env.example`.
3. Attach the middleware in `nexyomai-backend`'s FastAPI entrypoint:
   ```python
   from nexyom_rbac_middleware import NexyomControlPlaneRBACMiddleware
   app.add_middleware(NexyomControlPlaneRBACMiddleware)
   ```
4. In Nexyom Access UI (`http://localhost:3000`), assign your synced user/group to a role granting the discovered permissions (`orgs:*`, `managers:*`, `platforms:*`, `projects:*`, `summary:read`).

> **Zero-code alternative:** Put Apache APISIX in front of `http://host.docker.internal:9000` pointing `forward-auth` to `http://host.docker.internal:8000/api/v1/gateway/apisix/authorize`. You still need Keycloak RS256 tokens (either via APISIX `openid-connect` plugin or frontend Keycloak login).
