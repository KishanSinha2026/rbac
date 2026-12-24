# Nexyom Embedded RBAC SDK (`nexyom_rbac_sdk`)

Run full RBAC directly **inside any FastAPI + PostgreSQL application** — **no separate `:8000` RBAC server and no Redis required**.

- **Dedicated PostgreSQL schema (`rbac.*`)** inside your app's existing `DATABASE_URL` (never collides with your `public.*` tables).
- **Auto-discovers FastAPI routes** on startup (`GET=read`, `POST=write`, `PUT/PATCH=update`, `DELETE=delete`).
- **Fail-closed enforcement** (`401` invalid JWT, `403` denied/unmapped, `503` DB error).
- **Headless Admin API router** mounted at `/rbac/api/v1/*` so teams can build their **own custom UI screens** for Users, Groups, Roles, Permissions, Scopes (`#1` hierarchy + System locks), Policies, External Grants, Decisions, and Audit Logs.

## 5-Line Integration

```python
from fastapi import FastAPI
from nexyom_rbac_sdk import EmbeddedRBAC, RBACConfig

app = FastAPI()

@app.get("/api/orders")
def list_orders():
    return []

@app.post("/api/orders")
def create_order():
    return {"created": True}

rbac = EmbeddedRBAC(RBACConfig(
    database_url="postgresql+psycopg://user:pass@localhost:5432/your_app_db",
    schema="rbac",  # isolated schema inside your existing DB
    jwt_issuer="http://localhost:8080/realms/your-realm",
    jwt_audience="your-api-audience",
    jwks_url="http://localhost:8080/realms/your-realm/protocol/openid-connect/certs",
    admin_role="rbac-admin",
))
rbac.attach(app, include_admin_api=True, enable_middleware=True)
```

## Headless Admin API (Build Your Own UI)
All routes are mounted under `api_prefix` (default `/rbac/api/v1`) and require a JWT carrying `admin_role`:
- `GET/POST /users`, `POST /users/{id}/revoke`
- `GET/POST /groups`, `POST /groups/{id}/members/{user_id}`
- `GET/POST/DELETE /roles`, `GET /permissions`, `POST /roles/{id}/permissions`
- `POST /assignments/users`, `POST /assignments/groups`
- `GET/POST/DELETE /scope-types` (`#1` root, `#2` child, `System` locked)
- `GET/POST /scopes`, `GET/POST /scopes/{id}/instances`, `PUT /scopes/{id}/permissions/{ra_id}`
- `GET/POST /policies`, `POST /roles/{id}/policies/{policy_id}`
- `GET /endpoints`, `POST /discover`
- `GET/POST /external-grants`
- `POST /decisions`, `GET /audit`

## Optional: `RBACConfig.from_env()`
Set `DATABASE_URL` (or `RBAC_DATABASE_URL`), `RBAC_DB_SCHEMA=rbac`, `RBAC_JWT_ISSUER`, `RBAC_JWT_AUDIENCE`, `RBAC_JWKS_URL`, and `RBAC_ADMIN_ROLE=rbac-admin`.
