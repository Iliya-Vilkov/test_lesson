"""Зависимости FastAPI: идентификация пользователя и проверка RBAC-прав."""

from collections.abc import Callable

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import (AccessRoleRule,
                     BusinessElement,
                     Session as UserSession, User)
from .security import TokenError, decode_access_token


class PermissionAction:
    """Константы действий для проверки разрешений."""

    READ = "read"
    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"


def get_db():
    """Возвращает сессию БД на время обработки запроса."""

    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _unauthorized(detail: str = "Not authenticated") -> HTTPException:
    """Формирует HTTP 401 с указанной причиной."""

    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)


def _forbidden(detail: str = "Forbidden") -> HTTPException:
    """Формирует HTTP 403 с указанной причиной."""

    return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail)


def get_current_user(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    """Определяет текущего пользователя по Bearer-токену и активной сессии."""

    if not authorization:
        raise _unauthorized("Missing Authorization header")

    prefix = "Bearer "
    if not authorization.startswith(prefix):
        raise _unauthorized("Invalid Authorization header")

    token = authorization[len(prefix):].strip()
    if not token:
        raise _unauthorized("Empty token")

    try:
        payload = decode_access_token(token)
    except TokenError as exc:
        raise _unauthorized(str(exc)) from exc

    user_id = int(payload["sub"])
    jti = payload["jti"]

    session = db.scalar(
        select(UserSession).where(
            UserSession.token_jti == jti,
            UserSession.is_active.is_(True),
        )
    )
    if not session:
        raise _unauthorized("Session is inactive")

    user = db.get(User, user_id)
    if not user or not user.is_active:
        raise _unauthorized("User not found or inactive")

    return user


def get_current_admin(
    current_user: User = Depends(get_current_user),
) -> User:
    """Проверяет, что текущий пользователь имеет роль admin."""

    if not any(role.code == "admin" for role in current_user.roles):
        raise _forbidden("Admin role required")
    return current_user


def _permission_matches(
        rule: AccessRoleRule, action: str, is_owner: bool) -> bool:
    """Сопоставляет действие и контекст владения с флагами в правиле."""

    if action == PermissionAction.CREATE:
        return rule.create_permission

    if action == PermissionAction.READ:
        if is_owner:
            return rule.read_permission
        return rule.read_all_permission

    if action == PermissionAction.UPDATE:
        if is_owner:
            return rule.update_permission
        return rule.update_all_permission

    if action == PermissionAction.DELETE:
        if is_owner:
            return rule.delete_permission
        return rule.delete_all_permission

    return False


def has_access(
    *,
    db: Session,
    user: User,
    element_code: str,
    action: str,
    owner_id: int | None = None,
) -> bool:
    """Проверяет, есть ли у пользователя доступ к действию над элементом."""

    element = db.scalar(
        select(BusinessElement).where(BusinessElement.code == element_code)
    )
    if not element:
        return False

    role_ids = [role.id for role in user.roles]
    if not role_ids:
        return False

    rules = db.scalars(
        select(AccessRoleRule).where(
            AccessRoleRule.element_id == element.id,
            AccessRoleRule.role_id.in_(role_ids),
        )
    ).all()

    if not rules:
        return False

    is_owner = owner_id is not None and owner_id == user.id

    return any(_permission_matches(rule, action, is_owner) for rule in rules)


def require_access(
    *,
    element_code: str,
    action: str,
    owner_id_getter: Callable[..., int | None] | None = None,
):
    """Фабрика dependency для декларативной проверки прав в endpoint-ах."""

    def dependency(
        db: Session = Depends(get_db),
        current_user: User = Depends(get_current_user),
        **kwargs,
    ) -> User:
        """Проверяет права и возвращает текущего пользователя при успехе."""

        owner_id = owner_id_getter(**kwargs) if owner_id_getter else None
        if not has_access(
            db=db,
            user=current_user,
            element_code=element_code,
            action=action,
            owner_id=owner_id,
        ):
            raise _forbidden()
        return current_user

    return dependency
