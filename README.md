# Nexyom Access — Enterprise Single-Application RBAC & Policy Platform

Enterprise-grade, single-application RBAC and conditional policy management platform. Switch between SaaS (**Keycloak**) and On-Premises (**AD/LDAP/LDAPS, Entra ID, Okta, Google Workspace, OIDC, SAML 2.0**) with a single line in `backend/.env`:

```env
RBAC=local         # Local / SaaS Keycloak
# RBAC=on-premises # Enterprise AD/LDAP/LDAPS & federated IdPs
```

## Key Enterprise Capabilities

- **Single-Application Architecture**: Unified PostgreSQL schema (dynamic per-application `CREATE DATABASE` disabled by default via `ALLOW_DYNAMIC_TENANT_PROVISIONING=false`), singleton configuration & health validation, safe Alembic migrations (`central_0002`, `tenant_0002`).
- **Identity & Authentication (`RBAC=local | on-premises`)**: Configurable Keycloak, Active Directory / LDAP / LDAPS, Microsoft Entra ID, Okta, Google Workspace, Generic OIDC, and SAML 2.0. Fernet-encrypted credentials, live connection tests, paginated/incremental directory sync, deleted-user reconciliation, and AD-managed read-only security policies.
- **Hybrid Resource Discovery**: Optional Apache APISIX Admin API connector (routes/services/methods), OpenAPI/Swagger import, manual entry, bulk JSON import, path normalization, deduplication, sync history, and deprecated endpoint reconciliation.
- **Authorization Discovery**: Scans Keycloak realm roles, client roles, and Authorization Services resources/scopes/permissions/policies (plus connector JSON bundles) into a review queue. Never silently imports unsupported policy conditions or overwrites existing configs.
- **Dynamic RBAC & Policy Engine**: Zero hardcoded roles/resources/actions/scope types, scope hierarchy with configurable inheritance, user & group scoped role assignments, scope-level permission toggles, unconditional Deny policies, priority ordering, deny-overrides, and tamper-proof trusted attribute isolation.
- **Enforcement & Audit**: Automatic HTTP method+path resolution, reusable FastAPI `NexyomEnforcementMiddleware`, optional Apache APISIX forward-auth (`/api/v1/gateway/apisix/authorize`), policy-aware O(1) versioned Redis caching, fail-closed security, secret-redacted continuous audit logging, and a live 13-step Setup Workflow (`/setup`).

---

## Local prerequisites

- Docker Compose; an existing Keycloak reachable on host port 8080.
- For non-container frontend development: Node.js 20.19+ or 22.12+.
- For non-container backend development: Python 3.12.

## Keycloak setup

In the selected realm, create a public OIDC client `nexyom-access-ui` with standard authorization-code flow and PKCE S256, and a confidential service client `nexyom-access-admin` with service-account access to Keycloak Admin REST. Attach the built-in `kc-admin-api` client scope as a **Default** scope to `nexyom-access-admin` (alongside `roles`); Keycloak 26.8.2 rejects Admin REST tokens without it. Grant that service account `view-users` and `query-groups` for directory sync, plus `view-identity-providers` and `manage-identity-providers` if admins should connect external providers through the Nexyom UI. Set valid redirect URI `http://localhost:3000/*` (and `http://localhost:5173/*` for Vite), and web origins for those origins. Add an audience mapper so UI tokens contain `nexyom-access-api` in `aud`. Grant the platform operators a realm or API-client role named `nexyom-platform-admin`. Application service tokens need an `application_id` claim equal to their registered application ID; a decision-service token may additionally set `service_account=true` to evaluate another principal. Keep Keycloak's issuer URL stable across browser and API networks.

For an external provider already configured in Keycloak, the Nexyom Identity Providers screen reads the `nexyom` realm's provider inventory; it does not ask for the provider's client secret again. Configure new broker connections in Keycloak, or use the protected backend registration API when the service account has `manage-identity-providers`. The external provider application must allow Keycloak's `https://<keycloak-host>/realms/<realm>/broker/<alias>/endpoint` callback URI. Map external groups into Keycloak realm groups, then synchronize users/groups into a selected Nexyom application and assign its RBAC roles in Nexyom's Groups screen.

The existing Keycloak container is **not** recreated by Compose. The local Nexyom application uses its dedicated `nexyom` realm; `master` remains for Keycloak server administration. The API reaches Keycloak via `host.docker.internal:8080`, while JWT issuer validation uses `localhost:8080` to match browser-issued tokens. For AWS, set both URLs to the deployed HTTPS Keycloak origin.

## Run with Docker

Copy `backend/.env.example` to `backend/.env`. The example credentials and Fernet key are development-only; generate a unique Fernet key before deployment:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
docker compose up --build -d
```

The console is at `http://localhost:3000`; FastAPI docs are at `http://localhost:8000/docs`. PostgreSQL and Redis are bound to localhost on host ports 5433 and 6380 by default to avoid colliding with other local services. `docker compose` starts only the API, frontend, PostgreSQL, and Redis. The API migrates the central schema at startup; registering an application creates its isolated PostgreSQL database and runs the tenant migration.

Application registration asks for an optional frontend URL and external client reference, an environment, a required backend base URL and framework, an integration method (SDK, middleware, or gateway), and an optional relative health-check path. Production backend URLs must use HTTPS. Nexyom generates the application ID and tenant database; application roles, groups, and permissions remain configurable afterward.

## Run services separately

```bash
cd backend
pip install -e ".[test]"
alembic -c alembic.ini upgrade head
uvicorn app.main:app --reload
```

```bash
cd frontend
npm install
VITE_USE_MOCK_API=false VITE_KEYCLOAK_REALM=nexyom VITE_API_BASE_URL=http://localhost:8000/api/v1 npm run dev
```

Without `VITE_USE_MOCK_API=false`, the frontend uses MSW and needs no backend. Set `VITE_KEYCLOAK_URL`, `VITE_KEYCLOAK_REALM`, and `VITE_KEYCLOAK_CLIENT_ID` when they differ from the defaults. For PowerShell, set the same variables with `$env:NAME="value"` before `npm.cmd run dev`.

## Database and services

- `backend/app/models/central.py`: applications, encrypted tenant database references, platform users/roles, identity providers, integrations, settings, and platform audit.
- `backend/app/models/tenant.py`: users/groups, dynamic roles/permissions/resources/actions, scopes, policy conditions, endpoint mappings, directory sync, audit, and decisions. Every application gets a separate PostgreSQL database.
- `backend/alembic/central` and `backend/alembic/tenant`: independent migration histories. Future schema changes require a revision in both histories as appropriate; tenant revisions must be applied to every registered tenant database.
- `backend/app/api`: versioned REST routers under `/api/v1` with OpenAPI documentation at `/docs`.
- `backend/app/services`: provisioning, Keycloak Admin REST, catalog rules, policy evaluation, and Redis decision caching.
- `frontend/src/lib/api.ts`: frontend API adapter; `frontend/src/lib/auth.ts`: browser OIDC authorization-code/PKCE flow.

All administration routes require the Keycloak platform-admin role. Decision requests validate JWT signature, issuer, audience, expiry, and application claim. The evaluator defaults to deny, requires an active user plus a role permission grant, checks scope assignments and structured policy conditions, and records decisions. Redis failures make decision calls unavailable rather than silently bypassing cache. Secrets and tenant database URLs are Fernet-encrypted at rest and never serialized to the UI.

## Important APIs

| Route | Purpose |
| --- | --- |
| `GET/POST /api/v1/records/{kind}` | Paginated catalog list/create |
| `PATCH/DELETE /api/v1/records/{kind}/{id}` | Catalog update/delete |
| `POST /api/v1/apps/{app_id}/assignments` | Assign a role, optionally scoped |
| `POST /api/v1/apps/{app_id}/group-role-mappings` | Map a synced group to a role |
| `POST /api/v1/apps/{app_id}/directory/sync` | Synchronize Keycloak users, groups, membership |
| `POST /api/v1/decisions` | Enforced allow/deny decision with audit |
| `POST /api/v1/simulate` | Read-only policy simulation |
| `POST /api/v1/endpoints/import` | OpenAPI/Swagger JSON import |
| `POST /api/v1/endpoints/bulk-map` | Atomically map 1–100 endpoints in one application to a resource action |
| `GET/PUT /api/v1/settings` | Platform defaults |

## Tests

```bash
cd backend
pytest tests/test_decisions.py tests/test_contract.py -q
```

The focused tests use SQLite for the tenant model and evaluator, plus FastAPI TestClient for route protection. They do not replace PostgreSQL, Redis, or a live Keycloak integration test.

API Discovery defaults to mappable endpoints. Paths under `/auth/` or `/authentication/` are visible under the Excluded filter but cannot be mapped through single or bulk operations; health endpoints remain independent unless the application explicitly models them.

## AWS deployment notes

Use a private RDS PostgreSQL instance (with database creation permission or a controlled provisioning worker), ElastiCache Redis, a reachable HTTPS Keycloak endpoint, and a TLS-terminating load balancer. Keep `backend/.env` out of images and source control; inject secrets from AWS Secrets Manager or SSM. Set `ENVIRONMENT=production`, a unique Fernet key, real database URLs, Keycloak issuer/audience, CORS origins, and frontend build arguments. Apply central and tenant migrations during deployment, and restrict network paths among the API, databases, Redis, and Keycloak. The optional gateway is an integration mode, not a required component.
