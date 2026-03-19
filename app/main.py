"""Главный модуль FastAPI-приложения с auth, RBAC и mock-ресурсами."""

from typing import Any

from fastapi import Depends, FastAPI, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import Base, SessionLocal, engine
from .deps import (
    PermissionAction,
    get_current_admin,
    get_current_user,
    get_db,
    has_access,
)
from .models import AccessRoleRule, Role, Session as UserSession, User
from .schemas import (
    LoginOut,
    MessageOut,
    MockOrderCreateIn,
    MockOrderOut,
    MockOrderUpdateIn,
    RoleOut,
    RuleOut,
    RuleUpdateIn,
    UserLoginIn,
    UserOut,
    UserRegisterIn,
    UserRoleAssignIn,
    UserUpdateIn,
)
from .security import create_access_token, hash_password, verify_password
from .seed import seed_initial_data

DEFAULT_TAG = "Кастомная система регистрации пользователей"

app = FastAPI(
    title="Кастомная система регистрации пользователей",
    version="1.0.0",
    openapi_tags=[
        {
            "name": DEFAULT_TAG,
            "description": "API пользовательского модуля, аутентификации и "
            "разграничения доступа.",
        }
    ],
)


@app.on_event("startup")
def on_startup() -> None:
    """Инициализирует структуру БД и seed-данные при старте сервера."""

    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_initial_data(db)


mock_orders: list[dict[str, Any]] = [
    {"id": 1, "owner_id": 2, "title": "Demo order by demo user"},
    {"id": 2, "owner_id": 1, "title": "Admin technical order"},
]


def _find_order(order_id: int) -> dict[str, Any] | None:
    """Ищет mock-заказ по идентификатору в in-memory списке."""

    for order in mock_orders:
        if order["id"] == order_id:
            return order
    return None


@app.get(
    "/health",
    response_model=MessageOut,
    tags=[DEFAULT_TAG],
    summary="Проверка доступности",
    description="Проверка доступности сервиса.",
    operation_id="Проверка_доступности",
)
def health() -> MessageOut:
    """Возвращает статус доступности сервиса."""

    return MessageOut(message="ok")


@app.post(
    "/auth/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    tags=[DEFAULT_TAG],
    summary="Регистрация",
    description="Регистрация нового пользователя по имени, email и паролю.",
    operation_id="Регистрация",
)
def register(payload: UserRegisterIn,
             db: Session = Depends(get_db)) -> UserOut:
    """Регистрирует пользователя и назначает базовую роль user."""

    if payload.password != payload.password_repeat:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Passwords do not match"
        )

    existing_user = db.scalar(select(User).where(User.email == payload.email))
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Email already exists"
        )

    user_role = db.scalar(select(Role).where(Role.code == "user"))
    if not user_role:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Role not initialized",
        )

    user = User(
        first_name=payload.first_name,
        last_name=payload.last_name,
        middle_name=payload.middle_name,
        email=payload.email,
        password_hash=hash_password(payload.password),
        is_active=True,
    )
    user.roles.append(user_role)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@app.post(
    "/auth/login",
    response_model=LoginOut,
    tags=[DEFAULT_TAG],
    summary="Вход",
    description="Вход пользователя по email и паролю с выдачей JWT токена.",
    operation_id="Вход",
)
def login(payload: UserLoginIn, db: Session = Depends(get_db)) -> LoginOut:
    """Аутентифицирует пользователя и создает JWT + серверную сессию."""

    user = db.scalar(select(User).where(User.email == payload.email))
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="User is inactive"
        )

    token, jti, expire_at = create_access_token(user_id=user.id)
    session = UserSession(
        user_id=user.id, token_jti=jti, expires_at=expire_at, is_active=True
    )
    db.add(session)
    db.commit()

    return LoginOut(access_token=token)


@app.post(
    "/auth/logout",
    response_model=MessageOut,
    tags=[DEFAULT_TAG],
    summary="Выход",
    description=(
        "Выход пользователя из системы с деактивацией активных сессий."
    ),
    operation_id="Выход",
)
def logout(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageOut:
    """Деактивирует активные сессии текущего пользователя."""

    active_sessions = db.scalars(
        select(UserSession).where(
            UserSession.user_id == current_user.id,
            UserSession.is_active.is_(True),
        )
    ).all()
    for session in active_sessions:
        session.is_active = False
    db.commit()
    return MessageOut(message="Logged out")


@app.get(
    "/users/me",
    response_model=UserOut,
    tags=[DEFAULT_TAG],
    summary="Получение профиля",
    description=(
        "Получение профиля текущего аутентифицированного пользователя."
    ),
    operation_id="Получение_профиля",
)
def get_me(current_user: User = Depends(get_current_user)) -> UserOut:
    """Возвращает профиль текущего аутентифицированного пользователя."""

    return current_user


@app.patch(
    "/users/me",
    response_model=UserOut,
    tags=[DEFAULT_TAG],
    summary="Обновление профиля",
    description="Частичное обновление данных профиля текущего пользователя.",
    operation_id="Обновление_профиля",
)
def update_me(
    payload: UserUpdateIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserOut:
    """Обновляет профиль текущего пользователя частично (PATCH)."""

    updates = payload.model_dump(exclude_none=True)
    for key, value in updates.items():
        setattr(current_user, key, value)

    db.add(current_user)
    db.commit()
    db.refresh(current_user)
    return current_user


@app.delete(
    "/users/me",
    response_model=MessageOut,
    tags=[DEFAULT_TAG],
    summary="Удаление профиля",
    description=(
        "Мягкое удаление аккаунта: пользователь деактивируется и больше не "
        "может войти в систему."
    ),
    operation_id="Удаление_профиля",
)
def soft_delete_me(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageOut:
    """Выполняет мягкое удаление пользователя и завершает его сессии."""

    current_user.is_active = False
    sessions = db.scalars(
        select(UserSession).where(UserSession.user_id == current_user.id)
    ).all()
    for session in sessions:
        session.is_active = False

    db.add(current_user)
    db.commit()
    return MessageOut(message="User deactivated")


@app.get(
    "/admin/rules",
    response_model=list[RuleOut],
    tags=[DEFAULT_TAG],
    summary="Список правил",
    description=(
        "Получение списка правил доступа RBAC "
        "(только для администратора)."
    ),
    operation_id="Список_правил",
)
def list_rules(
    _: User = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> list[RuleOut]:
    """Возвращает список всех RBAC-правил (доступно только admin)."""

    rules = db.scalars(select(AccessRoleRule)).all()
    result: list[RuleOut] = []
    for rule in rules:
        result.append(
            RuleOut(
                id=rule.id,
                role_id=rule.role_id,
                role_code=rule.role.code,
                element_id=rule.element_id,
                element_code=rule.element.code,
                read_permission=rule.read_permission,
                read_all_permission=rule.read_all_permission,
                create_permission=rule.create_permission,
                update_permission=rule.update_permission,
                update_all_permission=rule.update_all_permission,
                delete_permission=rule.delete_permission,
                delete_all_permission=rule.delete_all_permission,
            )
        )
    return result


@app.patch(
    "/admin/rules/{rule_id}",
    response_model=RuleOut,
    tags=[DEFAULT_TAG],
    summary="Обновление правила",
    description=(
        "Изменение флагов прав для конкретного правила доступа (admin)."
    ),
    operation_id="Обновление_правила",
)
def update_rule(
    rule_id: int,
    payload: RuleUpdateIn,
    _: User = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> RuleOut:
    """Обновляет флаги разрешений конкретного правила (только admin)."""

    rule = db.get(AccessRoleRule, rule_id)
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found"
        )

    for key, value in payload.model_dump().items():
        setattr(rule, key, value)

    db.add(rule)
    db.commit()
    db.refresh(rule)

    return RuleOut(
        id=rule.id,
        role_id=rule.role_id,
        role_code=rule.role.code,
        element_id=rule.element_id,
        element_code=rule.element.code,
        read_permission=rule.read_permission,
        read_all_permission=rule.read_all_permission,
        create_permission=rule.create_permission,
        update_permission=rule.update_permission,
        update_all_permission=rule.update_all_permission,
        delete_permission=rule.delete_permission,
        delete_all_permission=rule.delete_all_permission,
    )


@app.get(
    "/admin/users/{user_id}/roles",
    response_model=list[RoleOut],
    tags=[DEFAULT_TAG],
    summary="Получение ролей",
    description=(
        "Получение текущих ролей пользователя (только для администратора)."
    ),
    operation_id="Получение_ролей",
)
def get_user_roles(
    user_id: int,
    _: User = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> list[RoleOut]:
    """Возвращает роли выбранного пользователя (только admin)."""

    user = db.get(User, user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
        )
    return user.roles


@app.put(
    "/admin/users/{user_id}/roles",
    response_model=list[RoleOut],
    tags=[DEFAULT_TAG],
    summary="Установка ролей",
    description=(
        "Назначение набора ролей пользователю "
        "(только для администратора)."
    ),
    operation_id="Установка_ролей",
)
def set_user_roles(
    user_id: int,
    payload: UserRoleAssignIn,
    _: User = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> list[RoleOut]:
    """Переназначает набор ролей пользователю (только admin)."""

    user = db.get(User, user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
        )

    roles = db.scalars(
        select(Role).where(Role.code.in_(payload.role_codes))
    ).all()
    if len(roles) != len(set(payload.role_codes)):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="One or more role codes are invalid",
        )

    user.roles = roles
    db.add(user)
    db.commit()
    db.refresh(user)
    return user.roles


@app.get(
    "/mock/orders",
    response_model=list[MockOrderOut],
    tags=[DEFAULT_TAG],
    summary="Список заказов",
    description=(
        "Получение списка заказов с учетом прав роли и владения объектом."
    ),
    operation_id="Список_заказов",
)
def list_orders(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[MockOrderOut]:
    """Возвращает список заказов по правилам доступа текущей роли."""

    can_read_all = has_access(
        db=db,
        user=current_user,
        element_code="orders",
        action=PermissionAction.READ,
        owner_id=-1,
    )
    if can_read_all:
        return [MockOrderOut(**order) for order in mock_orders]

    can_read_own = has_access(
        db=db,
        user=current_user,
        element_code="orders",
        action=PermissionAction.READ,
        owner_id=current_user.id,
    )
    if not can_read_own:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Forbidden")

    return [
        MockOrderOut(**order)
        for order in mock_orders
        if order["owner_id"] == current_user.id
    ]


@app.get(
    "/mock/orders/{order_id}",
    response_model=MockOrderOut,
    tags=[DEFAULT_TAG],
    summary="Получение заказа",
    description="Получение одного заказа при наличии прав на чтение.",
    operation_id="Получение_заказа",
)
def get_order(
    order_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MockOrderOut:
    """Возвращает конкретный заказ, если у пользователя есть права чтения."""

    order = _find_order(order_id)
    if not order:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Order not found"
        )

    if not has_access(
        db=db,
        user=current_user,
        element_code="orders",
        action=PermissionAction.READ,
        owner_id=order["owner_id"],
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Forbidden")

    return MockOrderOut(**order)


@app.post(
    "/mock/orders",
    response_model=MockOrderOut,
    status_code=status.HTTP_201_CREATED,
    tags=[DEFAULT_TAG],
    summary="Создание заказа",
    description="Создание нового mock-заказа при наличии прав на создание.",
    operation_id="Создание_заказа",
)
def create_order(
    payload: MockOrderCreateIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MockOrderOut:
    """Создает mock-заказ при наличии права создания для элемента orders."""

    if not has_access(
        db=db,
        user=current_user,
        element_code="orders",
        action=PermissionAction.CREATE,
        owner_id=current_user.id,
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden"
        )

    new_id = max([order["id"] for order in mock_orders], default=0) + 1
    order = {"id": new_id, "owner_id": current_user.id, "title": payload.title}
    mock_orders.append(order)
    return MockOrderOut(**order)


@app.patch(
    "/mock/orders/{order_id}",
    response_model=MockOrderOut,
    tags=[DEFAULT_TAG],
    summary="Обновление заказа",
    description="Обновление заказа при наличии прав на изменение.",
    operation_id="Обновление_заказа",
)
def update_order(
    order_id: int,
    payload: MockOrderUpdateIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MockOrderOut:
    """Обновляет mock-заказ при наличии соответствующего права."""

    order = _find_order(order_id)
    if not order:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Order not found"
        )

    if not has_access(
        db=db,
        user=current_user,
        element_code="orders",
        action=PermissionAction.UPDATE,
        owner_id=order["owner_id"],
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden"
        )

    order["title"] = payload.title
    return MockOrderOut(**order)


@app.delete(
    "/mock/orders/{order_id}",
    response_model=MessageOut,
    tags=[DEFAULT_TAG],
    summary="Удаление заказа",
    description="Удаление заказа при наличии прав на удаление.",
    operation_id="Удаление_заказа",
)
def delete_order(
    order_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageOut:
    """Удаляет mock-заказ при наличии соответствующего права."""

    order = _find_order(order_id)
    if not order:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Order not found"
        )

    if not has_access(
        db=db,
        user=current_user,
        element_code="orders",
        action=PermissionAction.DELETE,
        owner_id=order["owner_id"],
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden"
        )

    mock_orders.remove(order)
    return MessageOut(message="Order deleted")
