# Nexyom Access

Centralized RBAC/ABAC authorization and governance control plane. Switch between SaaS (**Keycloak**) and On-Premises (**AD/LDAP/LDAPS, OIDC, SAML 2.0, Kerberos**) in `backend/.env`:

```env
RBAC=local         # Local / SaaS Keycloak
# RBAC=on-premises # Enterprise AD/LDAP/LDAPS & federated IdPs
```

## Quick Start (Docker)

Copy `backend/.env.example` to `backend/.env`, generate a unique Fernet key, and start the stack:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
docker compose up --build -d
```

| Service | URL |
| --- | --- |
| Admin Console | `http://localhost:3000` |
| API / Swagger Docs | `http://localhost:8000` / `/docs` |
| Health Check | `http://localhost:8000/health/live` |
| PostgreSQL (`central_0013` / `tenant_0016`) | `127.0.0.1:5433` |
| Redis | `127.0.0.1:6380` |
| Keycloak *(external container, realm `nexyom`)* | `http://localhost:8080` |

Default mode is **multi-application** (`SINGLE_APPLICATION_MODE=false`, `ALLOW_DYNAMIC_TENANT_PROVISIONING=true`) with separate PostgreSQL databases per application and a persistent `audit_archives:/data/audit_archives` Docker volume.

## Production Database Privileges & Branch Protection

After running Alembic migrations as the database owner, apply [backend/scripts/audit_runtime_role.sql](backend/scripts/audit_runtime_role.sql) and configure the API runtime connection to use `nexyom_app_runtime` (least privilege: `SELECT, INSERT` only on `audit_events` and `platform_audit_logs`; no `UPDATE`, `DELETE`, `TRUNCATE`, `TRIGGER`, `ALTER TABLE`, or `CREATE/DROP DATABASE`).

Recommended GitHub branch protection for `main` (not configured automatically from local runs):
- Require pull request reviews (minimum 1–2 approvals, dismiss stale approvals).
- Require status checks `backend-tests` and `frontend-checks` from `.github/workflows/ci.yml`.
- Block force pushes and direct pushes to `main`.

## Keycloak Setup

In the `nexyom` realm:
1. Create public client `nexyom-access-ui` (PKCE S256) with redirect URI `http://localhost:3000/*` (and `http://localhost:5173/*` for Vite) and an audience mapper adding `nexyom-access-api` to `aud`.
2. Create confidential service client `nexyom-access-admin` with the `kc-admin-api` default scope and `view-users`, `query-groups`, `view-identity-providers`, `manage-identity-providers` permissions.
3. Assign operators the realm or client role `nexyom-platform-admin` (configurable via `BOOTSTRAP_ADMIN_ROLE`).
4. For service tokens, include `application_id` (and `service_account=true` to evaluate another principal).

## Local Development (Without Docker)

```bash
# Backend (Python 3.12)
cd backend
pip install -e ".[test]"
alembic -c alembic.ini upgrade head
uvicorn app.main:app --reload
```

```bash
# Frontend (Node 20.19+ / 22.12+)
cd frontend
cp .env.example .env
npm install
npm run dev
```

## Core Capabilities

- **Identity & Provisioning:** 14 provider templates, OIDC/SAML brokering, AD/LDAP selected & nested group sync, bulk CSV import, authenticated SCIM 2.0 (`/api/v1/scim/v2`), immutable-ID correlation, and priority-ordered first-login JIT rules.
- **Scopes & Roles:** Dynamic 1-indexed scope hierarchy, explicit `Global` / `Scoped` / `No Access` modes (empty scoped selection denies access), `System` / `Default` / `Custom` roles, 7-tab Role Settings, and 9 delegated administrative capabilities enforced on backend endpoints with mandatory anti-privilege-escalation.
- **Users & Groups:** Tabbed Users & Groups management with detail panels, effective permission explanations, source-ownership guards, and emergency revoke/restore.
- **Discovery & Decisions:** OpenAPI (SSRF-safe) & APISIX endpoint discovery, default-deny / deny-overrides evaluation, write-implies-read, expiring/revocable assignments, 60s versioned Redis cache, and read-only simulation.
- **Governance & Audit:** Service accounts, RFC 8693 token exchange & JTI revocation, HMAC-SHA256 webhooks, and secret-redacted append-only audit logs.
- **Integration Modes:** Apache APISIX forward-auth (`/api/v1/gateway/apisix/authorize`) or the FastAPI Middleware Kit (`integration-kit/nexyomai-backend/`).

## Key API Endpoints

| Route | Purpose |
| --- | --- |
| `POST /api/v1/decisions`, `/decisions/check-endpoint` | Enforced ALLOW/DENY decision with cache + audit |
| `GET/POST /api/v1/gateway/apisix/authorize` | Fail-closed APISIX forward-auth (`200`/`401`/`403`/`503`) |
| `POST /api/v1/simulate`, `/simulate/endpoint` | Read-only policy simulation |
| `/api/v1/records/{kind}` | Catalog CRUD (`users`, `groups`, `roles`, `permissions`, `resources`, `scopes`, `policies`) |
| `/api/v1/roles/{id}/detail`, `/settings`, `/delegated-policies` | Role configuration, scope modes & delegated capabilities |
| `/api/v1/users/{id}/detail`, `/groups/{id}/detail`, `/effective-access` | Detail views & effective permission explanations |
| `/api/v1/assignments/{users,groups}`, `/{kind}/{id}/revoke` | Scoped/expiring role assignments & soft revocation |
| `/api/v1/identity/providers*`, `/directory/{sync,import-csv}` | IdPs, brokering, directory sync & CSV import |
| `/api/v1/scim/v2/{Users,Groups}*` | SCIM 2.0 provisioning server |
| `/api/v1/endpoints/{import,import-url,bulk-map,bulk-map-multi}` | API discovery & atomic endpoint mapping |
| `/api/v1/service-accounts*`, `/oauth/*`, `/lifecycle/webhooks*` | Governance flows & webhooks |
| `GET /api/v1/audit`, `GET /api/v1/metrics/summary` | Audit trail & Redis cache telemetry |

## Tests

```bash
cd backend
$env:NEXYOM_INTEGRATION="1"   # enables PostgreSQL + Redis integration suites
pytest tests -m "not performance" -q
pytest tests -m performance -q   # separate scalability suite
```
