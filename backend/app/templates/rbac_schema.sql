-- Nexyom Access — Standalone RBAC Schema for External Application Databases (PostgreSQL)
-- Isolated inside the `rbac` schema so tables never collide with your application's `public.*` schema.
-- Compatible with ANY backend language (Python, Node.js, Java, Go, .NET, PHP).
--
-- Includes assignment expiration (expires_at), revocation (revoked_at/revoked_by/status),
-- immutability (is_immutable), role scope_access_mode, 500-char append-only audit fields,
-- lifecycle_outbox, and audit_archives.
-- Centralized Decision API (/api/v1/decisions or /api/v1/decisions/check-endpoint) remains authoritative.

CREATE SCHEMA IF NOT EXISTS rbac;

CREATE TABLE IF NOT EXISTS rbac.actions (
	name VARCHAR(180) NOT NULL, 
	description TEXT NOT NULL, 
	status VARCHAR(24) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

CREATE TABLE IF NOT EXISTS rbac.audit_events (
	id VARCHAR(36) NOT NULL, 
	time TIMESTAMP WITH TIME ZONE NOT NULL, 
	actor VARCHAR(180) NOT NULL, 
	subject VARCHAR(180), 
	policy_id VARCHAR(36), 
	action VARCHAR(500) NOT NULL, 
	target VARCHAR(500) NOT NULL, 
	result VARCHAR(24) NOT NULL, 
	metadata_json JSON NOT NULL, 
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_sdk_audit_time ON rbac.audit_events (time);

CREATE OR REPLACE FUNCTION rbac.prevent_audit_mutation()
RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'Audit records are append-only and cannot be modified or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_rbac_audit_events_append_only ON rbac.audit_events;
CREATE TRIGGER trg_rbac_audit_events_append_only
BEFORE UPDATE OR DELETE ON rbac.audit_events
FOR EACH ROW EXECUTE FUNCTION rbac.prevent_audit_mutation();

CREATE TABLE IF NOT EXISTS rbac.authorization_decisions (
	id VARCHAR(36) NOT NULL, 
	time TIMESTAMP WITH TIME ZONE NOT NULL, 
	actor VARCHAR(180), 
	subject VARCHAR(180) NOT NULL, 
	resource VARCHAR(180) NOT NULL, 
	action VARCHAR(180) NOT NULL, 
	scope VARCHAR(180), 
	method VARCHAR(10), 
	path VARCHAR(500), 
	decision VARCHAR(10) NOT NULL, 
	reason TEXT NOT NULL, 
	policy_id VARCHAR(36), 
	duration_ms INTEGER, 
	cache_hit BOOLEAN NOT NULL, 
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_rbac_authorization_decisions_subject ON rbac.authorization_decisions (subject);
CREATE INDEX IF NOT EXISTS ix_sdk_decision_time ON rbac.authorization_decisions (time);

CREATE TABLE IF NOT EXISTS rbac.external_access_grants (
	connector VARCHAR(64) NOT NULL, 
	principal_type VARCHAR(32) NOT NULL, 
	principal_id VARCHAR(180) NOT NULL, 
	scope_key VARCHAR(180) NOT NULL, 
	resource_boundary VARCHAR(500) NOT NULL, 
	effect VARCHAR(10) NOT NULL, 
	expires_at TIMESTAMP WITH TIME ZONE, 
	status VARCHAR(24) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_rbac_external_access_grants_connector ON rbac.external_access_grants (connector);

CREATE TABLE IF NOT EXISTS rbac.groups (
	name VARCHAR(180) NOT NULL, 
	description TEXT NOT NULL, 
	status VARCHAR(24) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

CREATE TABLE IF NOT EXISTS rbac.resources (
	name VARCHAR(180) NOT NULL, 
	description TEXT NOT NULL, 
	status VARCHAR(24) NOT NULL, 
	attributes JSON NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

CREATE TABLE IF NOT EXISTS rbac.roles (
	name VARCHAR(180) NOT NULL, 
	description TEXT NOT NULL, 
	role_type VARCHAR(40) NOT NULL, 
	status VARCHAR(24) NOT NULL, 
	scope_access_mode VARCHAR(16) NOT NULL DEFAULT 'legacy',
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

CREATE TABLE IF NOT EXISTS rbac.scope_types (
	name VARCHAR(180) NOT NULL, 
	resolver_key VARCHAR(180) NOT NULL, 
	parent_id VARCHAR(36), 
	inherit_permissions BOOLEAN NOT NULL, 
	hierarchy_order INTEGER NOT NULL, 
	scope_kind VARCHAR(40) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name), 
	FOREIGN KEY(parent_id) REFERENCES rbac.scope_types (id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS rbac.users (
	subject VARCHAR(180) NOT NULL, 
	name VARCHAR(180) NOT NULL, 
	email VARCHAR(320), 
	status VARCHAR(24) NOT NULL, 
	user_type VARCHAR(40) NOT NULL, 
	access_revoked BOOLEAN NOT NULL, 
	attributes JSON NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (subject)
);
CREATE INDEX IF NOT EXISTS ix_rbac_users_email ON rbac.users (email);
CREATE INDEX IF NOT EXISTS ix_rbac_users_status ON rbac.users (status);

CREATE TABLE IF NOT EXISTS rbac.group_role_mappings (
	group_id VARCHAR(36) NOT NULL, 
	role_id VARCHAR(36) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_sdk_group_role UNIQUE (group_id, role_id), 
	FOREIGN KEY(group_id) REFERENCES rbac.groups (id) ON DELETE CASCADE, 
	FOREIGN KEY(role_id) REFERENCES rbac.roles (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_rbac_group_role_mappings_group_id ON rbac.group_role_mappings (group_id);

CREATE TABLE IF NOT EXISTS rbac.resource_actions (
	resource_id VARCHAR(36) NOT NULL, 
	action_id VARCHAR(36) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_sdk_resource_action UNIQUE (resource_id, action_id), 
	FOREIGN KEY(resource_id) REFERENCES rbac.resources (id) ON DELETE CASCADE, 
	FOREIGN KEY(action_id) REFERENCES rbac.actions (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_rbac_resource_actions_resource_id ON rbac.resource_actions (resource_id);

CREATE TABLE IF NOT EXISTS rbac.scopes (
	name VARCHAR(180) NOT NULL, 
	description TEXT NOT NULL, 
	scope_type_id VARCHAR(36), 
	scope_kind VARCHAR(40) NOT NULL, 
	inherit_permissions BOOLEAN NOT NULL, 
	status VARCHAR(24) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name), 
	FOREIGN KEY(scope_type_id) REFERENCES rbac.scope_types (id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS rbac.user_groups (
	user_id VARCHAR(36) NOT NULL, 
	group_id VARCHAR(36) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_sdk_user_group UNIQUE (user_id, group_id), 
	FOREIGN KEY(user_id) REFERENCES rbac.users (id) ON DELETE CASCADE, 
	FOREIGN KEY(group_id) REFERENCES rbac.groups (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_rbac_user_groups_group_id ON rbac.user_groups (group_id);
CREATE INDEX IF NOT EXISTS ix_rbac_user_groups_user_id ON rbac.user_groups (user_id);

CREATE TABLE IF NOT EXISTS rbac.user_roles (
	user_id VARCHAR(36) NOT NULL, 
	role_id VARCHAR(36) NOT NULL, 
	assigned_by VARCHAR(180) NOT NULL DEFAULT 'system',
	is_immutable BOOLEAN NOT NULL DEFAULT FALSE,
	status VARCHAR(24) NOT NULL DEFAULT 'Active',
	expires_at TIMESTAMP WITH TIME ZONE,
	revoked_at TIMESTAMP WITH TIME ZONE,
	revoked_by VARCHAR(180),
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_sdk_user_role UNIQUE (user_id, role_id), 
	FOREIGN KEY(user_id) REFERENCES rbac.users (id) ON DELETE CASCADE, 
	FOREIGN KEY(role_id) REFERENCES rbac.roles (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_rbac_user_roles_user_id ON rbac.user_roles (user_id);

CREATE TABLE IF NOT EXISTS rbac.permissions (
	name VARCHAR(180) NOT NULL, 
	description TEXT NOT NULL, 
	resource_action_id VARCHAR(36) NOT NULL, 
	status VARCHAR(24) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name), 
	UNIQUE (resource_action_id), 
	FOREIGN KEY(resource_action_id) REFERENCES rbac.resource_actions (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS rbac.resource_endpoints (
	method VARCHAR(10) NOT NULL, 
	path VARCHAR(500) NOT NULL, 
	operation VARCHAR(180) NOT NULL, 
	resource_action_id VARCHAR(36), 
	source VARCHAR(32) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_sdk_endpoint UNIQUE (method, path), 
	FOREIGN KEY(resource_action_id) REFERENCES rbac.resource_actions (id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS rbac.resource_scope_actions (
	resource_action_id VARCHAR(36) NOT NULL, 
	scope_id VARCHAR(36) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_sdk_res_scope_act UNIQUE (resource_action_id, scope_id), 
	FOREIGN KEY(resource_action_id) REFERENCES rbac.resource_actions (id) ON DELETE CASCADE, 
	FOREIGN KEY(scope_id) REFERENCES rbac.scopes (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS rbac.role_scopes (
	role_id VARCHAR(36) NOT NULL, 
	scope_id VARCHAR(36) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_sdk_role_scope_toggle UNIQUE (role_id, scope_id), 
	FOREIGN KEY(role_id) REFERENCES rbac.roles (id) ON DELETE CASCADE, 
	FOREIGN KEY(scope_id) REFERENCES rbac.scopes (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_rbac_role_scopes_role_id ON rbac.role_scopes (role_id);
CREATE INDEX IF NOT EXISTS ix_rbac_role_scopes_scope_id ON rbac.role_scopes (scope_id);

CREATE TABLE IF NOT EXISTS rbac.scope_instances (
	scope_id VARCHAR(36) NOT NULL, 
	value VARCHAR(180) NOT NULL, 
	display_name VARCHAR(180), 
	parent_id VARCHAR(36), 
	inherit_from_parent BOOLEAN NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_sdk_scope_instance UNIQUE (scope_id, value), 
	FOREIGN KEY(scope_id) REFERENCES rbac.scopes (id) ON DELETE CASCADE, 
	FOREIGN KEY(parent_id) REFERENCES rbac.scope_instances (id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS ix_rbac_scope_instances_scope_id ON rbac.scope_instances (scope_id);

CREATE TABLE IF NOT EXISTS rbac.group_role_scope_assignments (
	group_id VARCHAR(36) NOT NULL, 
	role_id VARCHAR(36) NOT NULL, 
	scope_instance_id VARCHAR(36) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_sdk_group_role_scope UNIQUE (group_id, role_id, scope_instance_id), 
	FOREIGN KEY(group_id) REFERENCES rbac.groups (id) ON DELETE CASCADE, 
	FOREIGN KEY(role_id) REFERENCES rbac.roles (id) ON DELETE CASCADE, 
	FOREIGN KEY(scope_instance_id) REFERENCES rbac.scope_instances (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_rbac_group_role_scope_assignments_group_id ON rbac.group_role_scope_assignments (group_id);
CREATE INDEX IF NOT EXISTS ix_rbac_group_role_scope_assignments_scope_instance_id ON rbac.group_role_scope_assignments (scope_instance_id);

CREATE TABLE IF NOT EXISTS rbac.policies (
	name VARCHAR(180) NOT NULL, 
	description TEXT NOT NULL, 
	effect VARCHAR(10) NOT NULL, 
	priority INTEGER NOT NULL, 
	unconditional BOOLEAN NOT NULL, 
	allow_without_role BOOLEAN NOT NULL, 
	resource_id VARCHAR(36), 
	action_id VARCHAR(36), 
	role_id VARCHAR(36), 
	group_id VARCHAR(36), 
	scope_id VARCHAR(36), 
	scope_instance_id VARCHAR(36), 
	subject_id VARCHAR(180), 
	oauth_scopes JSON NOT NULL, 
	status VARCHAR(24) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(resource_id) REFERENCES rbac.resources (id) ON DELETE CASCADE, 
	FOREIGN KEY(action_id) REFERENCES rbac.actions (id) ON DELETE CASCADE, 
	FOREIGN KEY(role_id) REFERENCES rbac.roles (id) ON DELETE CASCADE, 
	FOREIGN KEY(group_id) REFERENCES rbac.groups (id) ON DELETE CASCADE, 
	FOREIGN KEY(scope_id) REFERENCES rbac.scopes (id) ON DELETE RESTRICT, 
	FOREIGN KEY(scope_instance_id) REFERENCES rbac.scope_instances (id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS rbac.role_permissions (
	role_id VARCHAR(36) NOT NULL, 
	permission_id VARCHAR(36) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_sdk_role_permission UNIQUE (role_id, permission_id), 
	FOREIGN KEY(role_id) REFERENCES rbac.roles (id) ON DELETE CASCADE, 
	FOREIGN KEY(permission_id) REFERENCES rbac.permissions (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_rbac_role_permissions_role_id ON rbac.role_permissions (role_id);

CREATE TABLE IF NOT EXISTS rbac.role_scope_assignments (
	user_id VARCHAR(36) NOT NULL, 
	role_id VARCHAR(36) NOT NULL, 
	scope_instance_id VARCHAR(36) NOT NULL, 
	assigned_by VARCHAR(180) NOT NULL DEFAULT 'system',
	is_immutable BOOLEAN NOT NULL DEFAULT FALSE,
	status VARCHAR(24) NOT NULL DEFAULT 'Active',
	expires_at TIMESTAMP WITH TIME ZONE,
	revoked_at TIMESTAMP WITH TIME ZONE,
	revoked_by VARCHAR(180),
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_sdk_role_scope UNIQUE (user_id, role_id, scope_instance_id), 
	FOREIGN KEY(user_id) REFERENCES rbac.users (id) ON DELETE CASCADE, 
	FOREIGN KEY(role_id) REFERENCES rbac.roles (id) ON DELETE CASCADE, 
	FOREIGN KEY(scope_instance_id) REFERENCES rbac.scope_instances (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_rbac_role_scope_assignments_scope_instance_id ON rbac.role_scope_assignments (scope_instance_id);
CREATE INDEX IF NOT EXISTS ix_rbac_role_scope_assignments_user_id ON rbac.role_scope_assignments (user_id);

CREATE TABLE IF NOT EXISTS rbac.role_policies (
	role_id VARCHAR(36) NOT NULL, 
	policy_id VARCHAR(36) NOT NULL, 
	id VARCHAR(36) NOT NULL, 
	created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_sdk_role_policy UNIQUE (role_id, policy_id), 
	FOREIGN KEY(role_id) REFERENCES rbac.roles (id) ON DELETE CASCADE, 
	FOREIGN KEY(policy_id) REFERENCES rbac.policies (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_rbac_role_policies_policy_id ON rbac.role_policies (policy_id);
CREATE INDEX IF NOT EXISTS ix_rbac_role_policies_role_id ON rbac.role_policies (role_id);

-- Seed the 2 canonical RBAC actions: read (GET) and write (POST, PUT, PATCH, DELETE)
INSERT INTO rbac.actions (id, name, description, status, created_at, updated_at)
VALUES
  ('00000000-0000-0000-0000-000000000001', 'read', 'HTTP read action (GET)', 'Active', NOW(), NOW()),
  ('00000000-0000-0000-0000-000000000002', 'write', 'HTTP write action (POST, PUT, PATCH, DELETE)', 'Active', NOW(), NOW())
ON CONFLICT (name) DO NOTHING;
