from contextlib import contextmanager
from fastapi import HTTPException
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api.schemas import RecordPatch
from app.core.db import TenantBase
from app.core.security import Principal
from app.models.tenant import Policy, Role, Scope
from app.services import catalog


def _make_db():
    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TenantBase.metadata.create_all(engine)
    return Session(engine, expire_on_commit=False)


def test_system_role_scope_and_policy_cannot_be_updated_or_deleted(monkeypatch):
    db = _make_db()
    actor = Principal(subject="admin", email=None, client_id=None, platform_admin=True, claims={})

    @contextmanager
    def scoped_db(app_id, central):
        yield db

    monkeypatch.setattr(catalog, "tenant_db", scoped_db)
    monkeypatch.setattr(catalog, "_effective_app_id", lambda app_id, central: "app-1")
    monkeypatch.setattr(catalog.cache, "invalidate_app", lambda app_id: None)

    sys_role = Role(name="sys-role", description="Locked role", type="System", status="Active")
    sys_scope = Scope(name="sys-scope", description="Locked scope", type="System", status="Active")
    sys_policy = Policy(name="sys-policy", description="Locked policy", type="System", effect="Deny", status="Active")
    custom_policy = Policy(name="custom-policy", description="Editable policy", type="Scope", effect="Allow", status="Active")
    db.add_all([sys_role, sys_scope, sys_policy, custom_policy])
    db.commit()

    for kind, row in [("roles", sys_role), ("scopes", sys_scope), ("policies", sys_policy)]:
        with pytest.raises(HTTPException) as upd_exc:
            catalog.update_record(kind, row.id, RecordPatch(description="hacked"), "app-1", db, actor)
        assert upd_exc.value.status_code == 403

        with pytest.raises(HTTPException) as del_exc:
            catalog.delete_record(kind, row.id, "app-1", db, actor)
        assert del_exc.value.status_code == 403

    # Non-system policy can still be deleted
    catalog.delete_record("policies", custom_policy.id, "app-1", db, actor)
    assert db.get(Policy, custom_policy.id) is None
