# PostgreSQL & Redis Data Model

This document describes the authoritative schema defined by the backend SQLAlchemy ORM models ([central.py](backend/app/models/central.py), [tenant.py](backend/app/models/tenant.py)) and applied by Alembic migrations (`central_0001` → `central_0002` and `tenant_0001` → `tenant_0003`).

## Database layout

- **Single-Application Unified Database (`SINGLE_APPLICATION_MODE=true`, default):** Both the **12 central platform tables** and the **28 RBAC authorization tables** live in the single PostgreSQL database (`nexyom_platform` in Docker container `rbac-postgres-1`). Dynamic per-application `CREATE DATABASE` provisioning is disabled by default (`ALLOW_DYNAMIC_TENANT_PROVISIONING=false`).
- **Alembic migration tracking:** Central and RBAC migrations keep independent histories. When sharing the unified database, central tracks revisions in `alembic_version` and RBAC tracks revisions in `alembic_version_tenant` (configured in [alembic/tenant/env.py](backend/alembic/tenant/env.py)).
- **Legacy upgrade support:** Existing per-application `nexyom_app_<uuid>` databases remain readable and migratable via `application_databases` using `alembic_version` inside each legacy DB.
- **Redis cache (`rbac-redis-1`):** Policy-aware, versioned authorization decision caching (`authz_version:<app_id>`, `decision:<app_id>:v<ver>:...`, `authz_cache_stats:<app_id>`). Redis errors fail closed (`503`) rather than allowing access.

## Shared column sets

| Column set | Columns | Used by |
| --- | --- | --- |
| `IdMixin` | `id` `varchar(36)` PK; application-generated UUID string | Every application table |
| `TimestampMixin` | `created_at`, `updated_at` `timestamptz` NOT NULL; UTC timestamps | All except `platform_audit_logs`, `audit_events`, and `authorization_decisions` |
| `DisplayMixin` | Both sets above, plus `name` `varchar(180)` NOT NULL (indexed), `description` `text` NOT NULL (default `""`), `status` `varchar(24)` NOT NULL (default `Draft`, indexed), `type` `varchar(80)` NOT NULL (default `Custom`), `detail` nullable `text`, `config` `json` NOT NULL (default `{}`), `tags` `json` NOT NULL (default `[]`) | Display records identified below |

`name` on display records is unique only where explicitly constrained below.

## Central platform tables (12 tables — `central_0002`)

| Table | Column set | Additional columns and constraints | Role |
| --- | --- | --- | --- |
| `applications` | Display | `slug` `varchar(100)` NOT NULL UNIQUE; `owner_subject` `varchar(180)` NOT NULL (indexed); `is_primary` `boolean` NOT NULL (default `true`); `enforcement_mode` `varchar(24)` NOT NULL (default `Disabled`); `last_validated_at` nullable `timestamptz`; `last_validation_status` nullable `varchar(24)`; `last_validation_message` nullable `text`; `auth_config`, `authorization_config`, `validation_results` JSON; `encrypted_auth_client_secret` nullable `text` | Singleton protected application config, encrypted SSO client secret, enforcement state, and independent validation evidence. |
| `application_databases` | ID + timestamps | `application_id` FK → `applications.id` NOT NULL UNIQUE; `database_name` `varchar(63)` NOT NULL UNIQUE; `encrypted_url` `text` NOT NULL; `migration_revision` nullable `varchar(80)`; `status` `varchar(24)` NOT NULL (default `Pending`) | Database binding record (points to `nexyom_platform` in single-app mode, or legacy `nexyom_app_*` DB). |
| `platform_users` | ID + timestamps | `subject` `varchar(180)` NOT NULL UNIQUE; `email` nullable `varchar(320)` (indexed); `display_name` nullable `varchar(180)`; `active` `boolean` NOT NULL (default `true`) | Platform-level admin identities. |
| `platform_roles` | Display | `name` UNIQUE | Platform role definitions. |
| `platform_role_assignments` | ID + timestamps | `user_id` FK → `platform_users.id` NOT NULL (indexed); `role_id` FK → `platform_roles.id` NOT NULL; UNIQUE (`user_id`, `role_id`) | Platform user-to-role join. |
| `identity_providers` | Display | `alias` `varchar(120)` NOT NULL UNIQUE; `protocol` `varchar(32)` NOT NULL (default `OIDC`); `deployment_mode` `varchar(24)` NOT NULL (default `local`); `is_primary` `boolean` NOT NULL (default `false`); `encrypted_secret`, `encrypted_bind_password`, `encrypted_api_token` nullable `text`; `last_tested_at` nullable `timestamptz`; `last_test_status` nullable `varchar(24)`; `last_test_message` nullable `text` | Configurable IdPs (Keycloak, AD/LDAP/LDAPS, Entra ID, Okta, Google Workspace, OIDC, SAML 2.0). Secrets are Fernet-encrypted and never serialized. |
| `application_identity_providers` | ID + timestamps | `application_id` FK → `applications.id` NOT NULL (indexed); `provider_id` FK → `identity_providers.id` NOT NULL; UNIQUE (`application_id`, `provider_id`) | Application-to-provider link (retained for backward compatibility). |
| `integration_configs` | Display | `application_id` FK → `applications.id` NOT NULL (indexed); `encrypted_secret` nullable `text` | Application integration settings (SDK / Middleware / Gateway). |
| `platform_settings` | ID + timestamps | `key` `varchar(120)` NOT NULL UNIQUE; `value` `json` NOT NULL (default `{}`) | Platform key/value defaults. |
| `platform_audit_logs` | ID only | `time` `timestamptz` NOT NULL; `actor_subject`, `action`, `target` `varchar(180)` NOT NULL; `result` `varchar(30)` NOT NULL; `metadata_json` `json` NOT NULL (default `{}`); index (`time`, `actor_subject`) | Redacted platform-level audit trail. |
| `auth_security_policies` | ID + timestamps | `key` `varchar(80)` NOT NULL UNIQUE (default `default`); `deployment_mode` `varchar(24)` NOT NULL (default `local`); `ad_managed` `boolean` NOT NULL (default `false`); `policy_json` `json` NOT NULL (default `{}`); `last_synced_at` nullable `timestamptz`; `last_sync_status` nullable `varchar(24)`; `last_sync_message` nullable `text` | PKCE, Client Credentials, MFA, password, token, and session policies (read-only AD-managed protection when `RBAC=on-premises`). |
| `gateway_connector_configs` | ID + timestamps | `connector_type` `varchar(40)` NOT NULL UNIQUE (default `apisix`); `enabled` `boolean` NOT NULL (default `false`); `base_url` `varchar(500)` NOT NULL (default `""`); `encrypted_api_key` nullable `text`; `verify_tls` `boolean` NOT NULL (default `true`); `config_json` `json` NOT NULL (default `{}`); `last_tested_at` nullable `timestamptz`; `last_test_status` nullable `varchar(24)`; `last_test_message` nullable `text` | Optional Apache APISIX Admin API connector settings. |

Every central FK uses `ON DELETE CASCADE`. Deleting central rows does not drop legacy separate PostgreSQL databases.

## RBAC & authorization tables (28 tables — `tenant_0003`)

| Table | Column set | Additional columns and constraints | Role |
| --- | --- | --- | --- |
| `users` | Display | `subject` `varchar(180)` NOT NULL UNIQUE; `email` nullable `varchar(320)` (indexed); `provider_id` nullable `varchar(36)`; `external_source` nullable `varchar(40)` (indexed); `last_synced_at` nullable `timestamptz`; `deleted_in_source` `boolean` NOT NULL (default `false`); `provisioned_at` nullable `timestamptz`; `provisioned_by_rule_id` nullable `varchar(36)`; `access_revoked` `boolean` NOT NULL (default `false`); `revoked_reason` nullable `text`; `revoked_at` nullable `timestamptz` | Application identities with sync reconciliation, first-time provisioning tracking, and emergency revocation flags. |
| `user_identities` | ID + timestamps | `user_id` FK → `users.id` NOT NULL (indexed); `issuer`, `subject`, `provider_alias`, `external_id`, `ad_object_guid`, `verified_at`; UNIQUE (`issuer`, `subject`), UNIQUE (`provider_alias`, `external_id`), UNIQUE `ad_object_guid` | Tenant-scoped immutable-ID correlation. Never linked by email alone. |
| `groups` | Display | `name` UNIQUE; `external_id` nullable `varchar(180)` (indexed); `external_source` nullable `varchar(40)` (indexed); `is_default` `boolean` NOT NULL (default `false`); `last_synced_at` nullable `timestamptz`; `deleted_in_source` `boolean` NOT NULL (default `false`) | Local and directory-synced groups. |
| `user_groups` | ID + timestamps | `user_id` FK → `users.id` NOT NULL (indexed); `group_id` FK → `groups.id` NOT NULL (indexed); UNIQUE (`user_id`, `group_id`) | User-to-group membership. |
| `roles` | Display | `name` UNIQUE; `is_default` `boolean` NOT NULL (default `false`); `external_source` nullable `varchar(40)`; `external_id` nullable `varchar(180)` (indexed) | Dynamic role definitions (`System` roles are read-only and locked). |
| `resources` | Display | `name` UNIQUE | Protected business/API resources. |
| `actions` | Display | `name` UNIQUE | Dynamic action vocabulary. |
| `resource_actions` | ID + timestamps | `resource_id` FK → `resources.id` NOT NULL (indexed); `action_id` FK → `actions.id` NOT NULL; UNIQUE (`resource_id`, `action_id`) | Valid actions on each resource. |
| `permissions` | Display | `name` UNIQUE; `resource_action_id` nullable FK → `resource_actions.id` UNIQUE | Atomic permissions mapped to resource-action pairs. |
| `user_roles` | ID + timestamps | `user_id` FK → `users.id` NOT NULL (indexed); `role_id` FK → `roles.id` NOT NULL (indexed); `assigned_by` `varchar(180)` NOT NULL; `is_immutable` `boolean` NOT NULL (default `false`); `managed_by` `varchar(24)` NOT NULL (default `Manual`); `provisioning_rule_id` nullable `varchar(36)`; UNIQUE (`user_id`, `role_id`) | Direct global user-role assignments (immutable when `managed_by='System'`). |
| `role_permissions` | ID + timestamps | `role_id` FK → `roles.id` NOT NULL (indexed); `permission_id` FK → `permissions.id` NOT NULL; UNIQUE (`role_id`, `permission_id`) | Permissions granted by each role. |
| `scope_types` | Display | `name` UNIQUE; `resolver_key` `varchar(180)` NOT NULL; `parent_id` nullable self-FK → `scope_types.id` (`SET NULL`); `inherit_permissions` `boolean` NOT NULL (default `true`); `hierarchy_order` `integer` NOT NULL (default `0`) | Dynamic scope categories with optional hierarchy (`System`/`Built-in` types are locked). |
| `scopes` | Display | `name` UNIQUE; `scope_type_id` nullable FK → `scope_types.id` (`RESTRICT`); `inherit_permissions` `boolean` NOT NULL (default `true`) | Scope definitions (`System`/`Built-in` scopes are locked). |
| `scope_instances` | ID + timestamps | `scope_id` FK → `scopes.id` NOT NULL (indexed); `value` `varchar(180)` NOT NULL; `display_name` nullable `varchar(180)`; `parent_id` nullable self-FK → `scope_instances.id` (`SET NULL`); `inherit_from_parent` `boolean` NOT NULL (default `true`); `metadata_json` `json` NOT NULL (default `{}`); UNIQUE (`scope_id`, `value`) | Concrete scope hierarchy nodes with configurable parent inheritance. |
| `role_scope_assignments` | ID + timestamps | `user_id` FK → `users.id` NOT NULL (indexed); `role_id` FK → `roles.id` NOT NULL; `scope_instance_id` FK → `scope_instances.id` NOT NULL (indexed); `is_immutable` `boolean` NOT NULL (default `false`); `managed_by` `varchar(24)` NOT NULL (default `Manual`); `provisioning_rule_id` nullable `varchar(36)`; UNIQUE (`user_id`, `role_id`, `scope_instance_id`) | Scoped user-role assignments (immutable when provisioned by system rules). |
| `group_role_scope_assignments` | ID + timestamps | `group_id` FK → `groups.id` NOT NULL (indexed); `role_id` FK → `roles.id` NOT NULL; `scope_instance_id` FK → `scope_instances.id` NOT NULL (indexed); UNIQUE (`group_id`, `role_id`, `scope_instance_id`) | Scoped group-role assignments at specific scope instances. |
| `provisioning_rules` | Display | `priority` `integer` NOT NULL (default `100`, indexed); `is_default` `boolean` NOT NULL (default `false`); `identity_provider_alias` nullable `varchar(120)` (indexed); `directory_group` nullable `varchar(240)` (indexed); `attribute_key` nullable `varchar(180)`; `attribute_operator` `varchar(20)` NOT NULL (default `eq`); `attribute_value` nullable `varchar(500)`; `role_id` FK → `roles.id` (`RESTRICT`, indexed); `scope_instance_id` nullable FK → `scope_instances.id` (`RESTRICT`, indexed) | First-time user provisioning rules assigning initial immutable role and optional scope. |
| `resource_scope_actions` | ID + timestamps | `resource_action_id` FK → `resource_actions.id` NOT NULL; `scope_id` FK → `scopes.id` NOT NULL; UNIQUE (`resource_action_id`, `scope_id`) | Scope-level permission toggles restricting where resource actions apply. |
| `group_role_mappings` | ID + timestamps | `group_id` FK → `groups.id` NOT NULL (indexed); `role_id` FK → `roles.id` NOT NULL; UNIQUE (`group_id`, `role_id`) | Global roles inherited through group membership. |
| `policies` | Display | `effect` `varchar(10)` NOT NULL (default `Deny`); `priority` `integer` NOT NULL (default `100`); `unconditional` `boolean` NOT NULL (default `false`); `allow_without_role` `boolean` NOT NULL (default `false`); `resource_id` nullable FK → `resources.id`; `action_id` nullable FK → `actions.id`; `role_id` nullable FK → `roles.id`; `group_id` nullable FK → `groups.id`; `scope_id` nullable FK → `scopes.id` (`SET NULL`); `scope_instance_id` nullable FK → `scope_instances.id` (`SET NULL`); `subject_id` nullable `varchar(180)` | Conditional and unconditional Allow/Deny policies (default-deny, deny-overrides, deterministic priority). |
| `policy_conditions` | ID + timestamps | `policy_id` FK → `policies.id` NOT NULL (indexed); `attribute` `varchar(180)` NOT NULL; `operator` `varchar(20)` NOT NULL; `expected_value` `varchar(500)` NOT NULL | Individual predicates (`eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `contains`, `starts_with`, `exists`). |
| `resource_endpoints` | ID + timestamps | `method` `varchar(10)` NOT NULL; `path` `varchar(500)` NOT NULL; `operation` `varchar(180)` NOT NULL; `resource_action_id` nullable FK → `resource_actions.id` (`SET NULL`, indexed); `source` `varchar(32)` NOT NULL (default `manual`, indexed); `source_ref` nullable `varchar(240)`; `service_name` nullable `varchar(180)`; `sync_status` `varchar(24)` NOT NULL (default `Active`, indexed); `fingerprint` nullable `varchar(64)`; `last_seen_at` nullable `timestamptz`; `metadata_json` `json` NOT NULL (default `{}`); UNIQUE (`method`, `path`) | Normalized API endpoints from APISIX, OpenAPI, manual entry, or bulk import mapped to resource actions. |
| `discovery_sync_runs` | ID + timestamps | `source` `varchar(40)` NOT NULL (indexed); `status` `varchar(30)` NOT NULL; `discovered`, `created_count`, `updated_count`, `deprecated_count`, `unchanged_count`, `duration_ms` `integer` NOT NULL (default `0`); `actor` `varchar(180)` NOT NULL; `errors` `json` NOT NULL (default `{}`) | APISIX/OpenAPI/bulk endpoint discovery history and reconciliation metrics. |
| `authz_discovery_runs` | ID + timestamps | `connector` `varchar(40)` NOT NULL (indexed); `source_ref` `varchar(240)` NOT NULL; `status` `varchar(30)` NOT NULL (default `PendingReview`); `total_items`, `new_count`, `conflict_count`, `unsupported_count`, `imported_count` `integer` NOT NULL (default `0`); `actor` `varchar(180)` NOT NULL; `applied_at` nullable `timestamptz`; `errors` `json` NOT NULL (default `{}`) | Staging runs for Keycloak/connector authorization discovery. |
| `authz_discovery_items` | ID + timestamps | `run_id` FK → `authz_discovery_runs.id` NOT NULL (indexed); `item_kind` `varchar(32)` NOT NULL (indexed); `external_id` `varchar(240)` NOT NULL; `name` `varchar(240)` NOT NULL; `payload` `json` NOT NULL (default `{}`); `status` `varchar(30)` NOT NULL (default `New`); `review_action` `varchar(30)` NOT NULL (default `Pending`); `warning` nullable `text` | Individual discovered items queued for review before activation. |
| `directory_connections` | Display | `provider_alias` `varchar(120)` NOT NULL; `encrypted_secret` nullable `text` | Directory connection references (Keycloak / AD / LDAP). |
| `sync_runs` | ID + timestamps | `connection_id` FK → `directory_connections.id` NOT NULL; `status` `varchar(30)` NOT NULL; `sync_mode` `varchar(24)` NOT NULL (default `full`); `imported`, `created_count`, `updated_count`, `disabled_count`, `deleted_count`, `duration_ms` `integer` NOT NULL (default `0`); `cursor` nullable `varchar(240)`; `errors` `json` NOT NULL (default `{}`) | Directory sync history with incremental cursor and deleted-user counts. |
| `audit_events` | ID only | `time` `timestamptz` NOT NULL; `actor`, `action`, `target`, `source` `varchar(180)` NOT NULL; `result` `varchar(24)` NOT NULL; `category` `varchar(40)` NOT NULL (default `General`, indexed); `duration_ms` nullable `integer`; `ip_address` nullable `varchar(64)`; `metadata_json` `json` NOT NULL (default `{}`); index (`time`, `actor`) | Continuous secret-redacted audit trail across auth, sync, discovery, RBAC, provisioning, policy, and enforcement. |
| `authorization_decisions` | ID only | `time` `timestamptz` NOT NULL; `subject` `varchar(180)` NOT NULL (indexed); `resource`, `action` `varchar(180)` NOT NULL; `scope` nullable `varchar(180)`; `method` nullable `varchar(10)`; `path` nullable `varchar(500)`; `decision` `varchar(10)` NOT NULL; `reason` `text` NOT NULL; `policy_id` nullable `varchar(36)`; `duration_ms` nullable `integer`; `cache_hit` `boolean` NOT NULL (default `false`); `enforcement_mode` `varchar(24)` NOT NULL (default `Enforced`); index (`time`, `decision`) | Decision history with latency, cache hit, matched policy, and enforcement mode telemetry. |

Unless noted otherwise, FKs use `ON DELETE CASCADE`. Notable `RESTRICT` guards: `scopes.scope_type_id`, `provisioning_rules.role_id`, `provisioning_rules.scope_instance_id`. Notable `SET NULL` FKs: `scope_types.parent_id`, `scope_instances.parent_id`, `resource_endpoints.resource_action_id`, `policies.scope_id`, `policies.scope_instance_id`.

## Main relationship paths

```text
Central: applications ──1:1── application_databases (nexyom_platform in single-app mode)
         applications ──1:N── integration_configs
         applications ──N:M── identity_providers (application_identity_providers)
         platform_users ──N:M── platform_roles (platform_role_assignments)
         auth_security_policies (singleton: key='default')
         gateway_connector_configs (optional: connector_type='apisix')

RBAC:    users ──N:M── groups (user_groups)
         users ──N:M── roles (user_roles; is_immutable / managed_by)
         groups ──N:M── roles (group_role_mappings)
         roles ──N:M── permissions (role_permissions)
         resources ──N:M── actions (resource_actions) ──0:1── permissions
         scope_types (optional hierarchy) ──1:N── scopes ──1:N── scope_instances (parent-child hierarchy)
         users + roles + scope_instances ── role_scope_assignments (is_immutable / managed_by)
         groups + roles + scope_instances ── group_role_scope_assignments
         provisioning_rules ──N:1── roles (+ optional scope_instances)
         resource_actions ──N:M── scopes (resource_scope_actions)
         resource_endpoints ──N:1── resource_actions
         policies ──1:N── policy_conditions (optional resource/action/role/group/scope targets)
         directory_connections ──1:N── sync_runs
         authz_discovery_runs ──1:N── authz_discovery_items
```

## Redis caching keys

| Key pattern | Purpose | TTL / Invalidation |
| --- | --- | --- |
| `authz_version:<app_id>` | Atomic monotonically increasing version counter | Persisted; bumped (`INCR`) immediately on any RBAC, policy, mapping, provisioning, or revocation change |
| `decision:<app_id>:v<version>:<subject>:<resource>:<action>:<scope>` | Cached context-free decision payload (`ALLOW`/`DENY`, reason, policy, trace) | 60 s TTL; instantly invalidated by `authz_version` bump + `SCAN`/`DEL` cleanup |
| `authz_cache_stats:<app_id>` | Hash with `hits`, `misses`, `invalidations` counters | Surfaced via `GET /api/v1/metrics/summary` |
