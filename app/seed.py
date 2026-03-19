"""Начальное заполнение ролей, элементов доступа,
правил и демо-пользователей."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AccessRoleRule, BusinessElement, Role, User
from .security import hash_password

ROLES = [
    ("admin", "Administrator"),
    ("manager", "Manager"),
    ("user", "User"),
    ("guest", "Guest"),
]

ELEMENTS = [
    ("users", "Users"),
    ("orders", "Orders"),
    ("access_rules", "Access Rules"),
]


def _ensure_roles(db: Session) -> dict[str, Role]:
    """Создает отсутствующие роли и возвращает их по коду."""

    result: dict[str, Role] = {}
    for code, title in ROLES:
        role = db.scalar(select(Role).where(Role.code == code))
        if not role:
            role = Role(code=code, title=title)
            db.add(role)
            db.flush()
        result[code] = role
    return result


def _ensure_elements(db: Session) -> dict[str, BusinessElement]:
    """Создает отсутствующие бизнес-элементы и возвращает их по коду."""

    result: dict[str, BusinessElement] = {}
    for code, title in ELEMENTS:
        element = db.scalar(
            select(BusinessElement).where(BusinessElement.code == code)
        )
        if not element:
            element = BusinessElement(code=code, title=title)
            db.add(element)
            db.flush()
        result[code] = element
    return result


def _upsert_rule(
    db: Session,
    role_id: int,
    element_id: int,
    **perms: bool,
) -> None:
    """Создает или обновляет правило доступа для роли и элемента."""

    rule = db.scalar(
        select(AccessRoleRule).where(
            AccessRoleRule.role_id == role_id,
            AccessRoleRule.element_id == element_id,
        )
    )
    if not rule:
        rule = AccessRoleRule(role_id=role_id, element_id=element_id)
        db.add(rule)

    for key, value in perms.items():
        setattr(rule, key, value)


def _ensure_users(db: Session, roles: dict[str, Role]) -> None:
    """Создает тестовых пользователей для демонстрации работы API."""

    admin = db.scalar(select(User).where(User.email == "admin@example.com"))
    if not admin:
        admin = User(
            first_name="System",
            last_name="Admin",
            middle_name=None,
            email="admin@example.com",
            password_hash=hash_password("Admin123!"),
            is_active=True,
        )
        admin.roles.append(roles["admin"])
        db.add(admin)

    demo_user = db.scalar(select(User).where(User.email == "user@example.com"))
    if not demo_user:
        demo_user = User(
            first_name="Demo",
            last_name="User",
            middle_name=None,
            email="user@example.com",
            password_hash=hash_password("User1234!"),
            is_active=True,
        )
        demo_user.roles.append(roles["user"])
        db.add(demo_user)


def seed_initial_data(db: Session) -> None:
    """Заполняет БД базовыми ролями, правилами доступа и демо-аккаунтами."""

    roles = _ensure_roles(db)
    elements = _ensure_elements(db)

    for element in elements.values():
        _upsert_rule(
            db,
            role_id=roles["admin"].id,
            element_id=element.id,
            read_permission=True,
            read_all_permission=True,
            create_permission=True,
            update_permission=True,
            update_all_permission=True,
            delete_permission=True,
            delete_all_permission=True,
        )

    _upsert_rule(
        db,
        role_id=roles["manager"].id,
        element_id=elements["orders"].id,
        read_permission=True,
        read_all_permission=True,
        create_permission=True,
        update_permission=True,
        update_all_permission=True,
        delete_permission=False,
        delete_all_permission=False,
    )

    _upsert_rule(
        db,
        role_id=roles["user"].id,
        element_id=elements["orders"].id,
        read_permission=True,
        read_all_permission=False,
        create_permission=True,
        update_permission=True,
        update_all_permission=False,
        delete_permission=True,
        delete_all_permission=False,
    )

    _upsert_rule(
        db,
        role_id=roles["guest"].id,
        element_id=elements["orders"].id,
        read_permission=False,
        read_all_permission=False,
        create_permission=False,
        update_permission=False,
        update_all_permission=False,
        delete_permission=False,
        delete_all_permission=False,
    )

    _ensure_users(db, roles)
    db.commit()
