from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator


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


class RecordRead(BaseModel):
    id: str
    name: str
    description: str
    status: str
    type: str
    detail: str | None = None
    appId: str
    updatedAt: datetime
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


class OpenAPIImport(BaseModel):
    appId: str
    document: dict[str, Any]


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
