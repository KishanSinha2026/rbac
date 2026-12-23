---
name: centralized-rbac
description: Work on Nexyom Access centralized RBAC, including application isolation, role and permission grants, scoped access, policies, decision evaluation, and related schema changes. Use for this repository's authorization behavior; not for unrelated UI or infrastructure work.
---

# Centralized RBAC

Use this skill for authorization changes in Nexyom Access. Keycloak authenticates principals and issues JWTs; this service owns authorization. Each application has a separate PostgreSQL database, registered in the central database. Read only the parts relevant to the requested change.

## Where to work

- [Data model](../../../DATA_MODEL.md): central and per-application tables, keys, and relationships. Consult it for schema or grant changes; verify against the models before editing because the document may lag code.
- [Central models](../../../backend/app/models/central.py) and [tenant models](../../../backend/app/models/tenant.py): authoritative ORM definitions. [Migrations](../../../backend/alembic/) have independent central and tenant histories.
- [Security](../../../backend/app/core/security.py): JWT validation, platform-admin checks, and application-claim boundary.
- [Tenant database selection](../../../backend/app/services/tenants.py): application registration and database access.
- [Authorization API](../../../backend/app/api/access.py) and [decision evaluator](../../../backend/app/services/decisions.py): grant endpoints, decision requests, simulation, and evaluation.
- [Catalog service](../../../backend/app/services/catalog.py): CRUD and synchronization of resources/actions, permissions, roles, groups, and policy conditions.
- [Decision cache](../../../backend/app/services/cache.py): app-scoped Redis keys and invalidation. [API schemas](../../../backend/app/api/schemas.py) define request and response contracts.

## Invariants to preserve

- Validate the bearer JWT before using its identity or claims. Non-admin access to an application must match its `application_id` claim. Decision callers can evaluate another principal only when they are a platform admin or a service account.
- Resolve authorization data through the requested application's tenant database. Do not join tenant tables across application databases or treat a tenant-table ID as globally scoped.
- Decisions default to deny. An allow requires an active user, active resource and action, a defined resource-action pair, an active permission granted through an active role, and any applicable scope boundary. Matching active `Deny` policies override the role grant.
- Keep direct user roles, group-derived roles, role-permission grants, scoped role assignments, and resource-scope actions distinct. A catalog tag or UI label is not itself an authorization grant.
- Decision requests write both a decision record and an audit event; simulation evaluates without writing them. Preserve the existing cache behavior for context-free decisions and invalidate the affected application's cache when grants or rules change. Redis errors must not silently produce an allow.
- Keep secrets and tenant database URLs encrypted at rest and out of serialized API responses. A schema change requires the appropriate Alembic revision; a tenant schema change must reach every application database.

## Working approach

Map the exact route, service, model, and data flow affected by the user request before editing. Keep changes and validation targeted. For behavior changes, test both an allowed case and the relevant denial or application-boundary case using the existing focused backend tests; report any validation not run. Do not broaden the task into a general RBAC audit.
