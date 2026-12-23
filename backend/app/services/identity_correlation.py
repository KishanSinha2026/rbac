"""Tenant-scoped correlation by verified immutable identifiers, never by email."""
from datetime import datetime, timezone
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.tenant import User, UserIdentity


def normalize_ad_guid(value: object) -> str | None:
    try:
        return str(UUID(str(value))) if value else None
    except (ValueError, TypeError, AttributeError):
        return None


def find_correlated_user(db: Session, subject: str, issuer: str | None = None, ad_guid: str | None = None) -> User | None:
    """Resolve an authenticated subject or verified AD GUID in this application's DB."""
    issuer = issuer.rstrip("/") if issuer else None
    subject_link = db.scalar(select(UserIdentity).where(UserIdentity.issuer == issuer, UserIdentity.subject == subject)) if issuer else None
    guid_link = db.scalar(select(UserIdentity).where(UserIdentity.ad_object_guid == ad_guid)) if ad_guid else None
    if subject_link and guid_link and subject_link.user_id != guid_link.user_id:
        raise HTTPException(status_code=409, detail="Verified identity links conflict; administrator review required")
    link = subject_link or guid_link
    direct_user = db.scalar(select(User).where(User.subject == subject))
    if link:
        if direct_user and direct_user.id != link.user_id:
            raise HTTPException(status_code=409, detail="Verified identity conflicts with an existing subject; administrator review required")
        return db.get(User, link.user_id)
    user = direct_user
    if user and issuer:
        other_issuer = db.scalar(select(UserIdentity.id).where(
            UserIdentity.user_id == user.id, UserIdentity.issuer.is_not(None), UserIdentity.issuer != issuer
        ))
        if other_issuer:
            raise HTTPException(status_code=409, detail="Subject belongs to a different issuer")
    if not user and ad_guid:
        user = db.scalar(select(User).where(User.subject == ad_guid))
    return user


def link_verified_identity(
    db: Session, user: User, *, issuer: str | None = None, subject: str | None = None,
    provider_alias: str | None = None, external_id: str | None = None, ad_guid: str | None = None,
) -> None:
    """Attach only trusted token claims or directory IDs to an already resolved user."""
    if not ((issuer and subject) or (provider_alias and external_id) or ad_guid):
        return
    identities = []
    if issuer and subject:
        identities.append(("issuer", issuer.rstrip("/"), "subject", subject))
    if provider_alias and external_id:
        identities.append(("provider_alias", provider_alias, "external_id", external_id))
    if ad_guid:
        identities.append(("ad_object_guid", ad_guid, None, None))
    for first_key, first_value, second_key, second_value in identities:
        query = select(UserIdentity).where(getattr(UserIdentity, first_key) == first_value)
        if second_key:
            query = query.where(getattr(UserIdentity, second_key) == second_value)
        link = db.scalar(query)
        if link and link.user_id != user.id:
            raise HTTPException(status_code=409, detail="Verified identity is already linked to another user")
        if not link:
            link = UserIdentity(user_id=user.id, **{first_key: first_value}, **({second_key: second_value} if second_key else {}))
            link.verified_at = datetime.now(timezone.utc)
            db.add(link)
