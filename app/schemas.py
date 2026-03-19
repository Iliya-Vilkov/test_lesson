"""Pydantic-схемы запросов и ответов API."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class MessageOut(BaseModel):
    """Универсальная схема текстового ответа."""

    message: str


class UserRegisterIn(BaseModel):
    """Данные для регистрации нового пользователя."""

    first_name: str = Field(min_length=1, max_length=120)
    last_name: str = Field(min_length=1, max_length=120)
    middle_name: str | None = Field(default=None, max_length=120)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    password_repeat: str = Field(min_length=8, max_length=128)


class UserLoginIn(BaseModel):
    """Данные для входа пользователя в систему."""

    email: EmailStr
    password: str


class UserUpdateIn(BaseModel):
    """Поля частичного обновления профиля пользователя."""

    first_name: str | None = Field(default=None, min_length=1, max_length=120)
    last_name: str | None = Field(default=None, min_length=1, max_length=120)
    middle_name: str | None = Field(default=None, max_length=120)


class UserOut(BaseModel):
    """Публичное представление пользователя в ответе API."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    first_name: str
    last_name: str
    middle_name: str | None
    email: EmailStr
    is_active: bool


class LoginOut(BaseModel):
    """Ответ успешной аутентификации с access token."""

    access_token: str
    token_type: str = "bearer"


class RoleOut(BaseModel):
    """Схема роли пользователя."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    code: str
    title: str


class RuleOut(BaseModel):
    """Схема правила доступа роли к бизнес-элементу."""

    id: int
    role_id: int
    role_code: str
    element_id: int
    element_code: str
    read_permission: bool
    read_all_permission: bool
    create_permission: bool
    update_permission: bool
    update_all_permission: bool
    delete_permission: bool
    delete_all_permission: bool


class RuleUpdateIn(BaseModel):
    """Схема изменения флагов разрешений для правила доступа."""

    read_permission: bool
    read_all_permission: bool
    create_permission: bool
    update_permission: bool
    update_all_permission: bool
    delete_permission: bool
    delete_all_permission: bool


class UserRoleAssignIn(BaseModel):
    """Список кодов ролей для назначения пользователю."""

    role_codes: list[str] = Field(default_factory=list)


class SessionOut(BaseModel):
    """Схема серверной сессии пользователя."""

    id: int
    expires_at: datetime


class MockOrderCreateIn(BaseModel):
    """Схема создания mock-заказа."""

    title: str = Field(min_length=1, max_length=200)


class MockOrderUpdateIn(BaseModel):
    """Схема обновления mock-заказа."""

    title: str = Field(min_length=1, max_length=200)


class MockOrderOut(BaseModel):
    """Схема mock-заказа в ответах API."""

    id: int
    owner_id: int
    title: str
