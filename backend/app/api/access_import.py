from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.api.schemas import AccessModelImport
from app.core.db import get_central_db
from app.core.security import Principal, require_admin
from app.services.access_import import import_access_model


router = APIRouter(prefix="/apps/{app_id}/access-model", tags=["Access model import"])


@router.post("/import")
def import_model(app_id: str, body: AccessModelImport, central: Session = Depends(get_central_db), actor: Principal = Depends(require_admin)):
    """Import configurable RBAC resources, grants, endpoints, and Keycloak group mappings into one application atomically."""
    return import_access_model(app_id, body, central, actor)
