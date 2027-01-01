from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from urllib.parse import urlparse


class RecordWrite(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = Field(default="", max_length=4000)
    status: Literal["Active", "Draft", "Paused", "Error", "Invited"] = "Draft"
    type: str = Field(default="Custom", max_length=80)
    detail: str | None = None
    appId: str | None = None
    owner: str | None = None
    config: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)


class RecordPatch(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=180)
    description: str | None = None
    status: Literal["Active", "Draft", "Paused", "Error", "Invited"] | None = None
    type: str | None = None
    detail: str | None = None
    owner: str | None = None
    config: dict[str, Any] | None = None
    tags: list[str] | None = None


class ApplicationIntegrationConfig(BaseModel):
    url: str = ""
    clientId: str = Field(default="", max_length=180)
    environment: Literal["Production", "Staging", "Development"]
    backendBaseUrl: str = Field(min_length=1)
    backendFramework: str = Field(min_length=2, max_length=80)
    integrationMethod: Literal["Middleware", "Gateway"]
    healthCheckEndpoint: str = ""

    @field_validator("url", "backendBaseUrl")
    @classmethod
    def valid_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if not value:
            return value
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise ValueError("Enter an absolute HTTP(S) URL without credentials or fragments")
        return value

    @field_validator("healthCheckEndpoint")
    @classmethod
    def valid_health_path(cls, value: str) -> str:
        value = value.strip()
        if value and (not value.startswith("/") or value.startswith("//") or ".." in value.split("/")):
            raise ValueError("Health check endpoint must be a relative path beginning with /")
        return value

    @field_validator("backendFramework")
    @classmethod
    def valid_framework(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 2:
            raise ValueError("Enter the backend framework")
        return value

    @model_validator(mode="after")
    def secure_production_url(self):
        if not self.backendBaseUrl:
            raise ValueError("Backend Base URL is required")
        if self.environment == "Production" and urlparse(self.backendBaseUrl).scheme != "https":
            raise ValueError("Production Backend Base URL must use HTTPS")
        return self


class RecordRead(BaseModel):
    id: str
    name: str
    description: str
    status: str
    type: str
    detail: str | None = None
    appId: str
    updatedAt: datetime | None = None
    owner: str | None = None
    count: int | None = None
    config: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)


class Page(BaseModel):
    items: list[RecordRead]
    total: int
    page: int
    page_size: int


class EndpointWrite(BaseModel):
    appId: str
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    path: str = Field(pattern=r"^/", max_length=500)
    operation: str = Field(min_length=1, max_length=180)
    resource: str = ""
    action: str = ""


class EndpointPatch(BaseModel):
    resource: str = ""
    action: str = ""


class EndpointBulkMap(BaseModel):
    appId: str = Field(min_length=1)
    ids: list[str] = Field(min_length=1, max_length=100)
    resource: str = Field(min_length=1)
    action: str = Field(min_length=1)

    @field_validator("ids")
    @classmethod
    def unique_ids(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("Endpoint IDs must be unique")
        return value


class EndpointMappingPair(BaseModel):
    id: str = Field(min_length=1)
    resource: str = Field(min_length=1)
    action: str = Field(min_length=1)


class EndpointBulkMapMulti(BaseModel):
    appId: str = Field(default="primary", min_length=1)
    mappings: list[EndpointMappingPair] = Field(min_length=1, max_length=100)

    @field_validator("mappings")
    @classmethod
    def unique_mapping_ids(cls, value: list[EndpointMappingPair]) -> list[EndpointMappingPair]:
        ids = [item.id for item in value]
        if len(ids) != len(set(ids)):
            raise ValueError("Endpoint IDs must be unique")
        return value


class ResourceImport(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = ""
    actions: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("actions")
    @classmethod
    def valid_actions(cls, value: list[str]) -> list[str]:
        import re
        if len(value) != len(set(value)) or any(not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", action) for action in value):
            raise ValueError("Actions must be unique lowercase identifiers")
        return value


class RoleImport(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = ""
    permissions: list[str] = Field(default_factory=list, max_length=200)


class EndpointMappingImport(BaseModel):
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    path: str = Field(pattern=r"^/", max_length=500)
    operation: str = Field(default="", max_length=180)
    resource: str = Field(min_length=2)
    action: str = Field(min_length=1)


class GroupRoleImport(BaseModel):
    externalGroupId: str = Field(min_length=1)
    roleName: str = Field(min_length=2)


class AccessModelImport(BaseModel):
    resources: list[ResourceImport] = Field(default_factory=list, max_length=100)
    roles: list[RoleImport] = Field(default_factory=list, max_length=100)
    endpointMappings: list[EndpointMappingImport] = Field(default_factory=list, max_length=500)
    groupRoleMappings: list[GroupRoleImport] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def nonempty_unique(self):
        if not (self.resources or self.roles or self.endpointMappings or self.groupRoleMappings):
            raise ValueError("Import at least one resource, role, endpoint mapping, or group mapping")
        if len({item.name for item in self.resources}) != len(self.resources):
            raise ValueError("Resource names must be unique")
        if len({item.name for item in self.roles}) != len(self.roles):
            raise ValueError("Role names must be unique")
        if len({(item.method, item.path) for item in self.endpointMappings}) != len(self.endpointMappings):
            raise ValueError("Endpoint method and path pairs must be unique")
        return self


class OpenAPIImport(BaseModel):
    appId: str
    document: dict[str, Any]


class OpenAPIUrlImport(BaseModel):
    appId: str = "primary"
    url: str = Field(min_length=8, max_length=500)
    verifyTls: bool = True


class DecisionRequest(BaseModel):
    appId: str
    principal: str = Field(min_length=1)
    resource: str = Field(min_length=1)
    action: str = Field(min_length=1)
    scope: str = ""
    context: dict[str, Any] = Field(default_factory=dict)


class DecisionResponse(BaseModel):
    decision: Literal["ALLOW", "DENY"]
    reason: str
    matchedPolicy: str
    trace: list[str]
    enforcementMode: str | None = None


class AssignmentWrite(BaseModel):
    user_id: str
    role_id: str
    scope_instance_id: str | None = None


class GroupRoleWrite(BaseModel):
    group_id: str
    role_id: str


class PermissionGrantWrite(BaseModel):
    role_id: str
    permission_id: str


class BulkWrite(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=100)
    status: Literal["Active", "Paused", "Draft"]


class SettingsWrite(BaseModel):
    organization: str = Field(min_length=2, max_length=180)
    region: str
    defaultDecision: Literal["Deny"] = "Deny"
    sessionMinutes: int = Field(ge=5, le=1440)
    syncFrequency: str
    emailAlerts: bool
    auditRetention: str


class ErrorMessage(BaseModel):
    detail: str
