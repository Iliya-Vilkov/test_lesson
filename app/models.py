"""ORM-модели пользователей, ролей, сессий и RBAC-правил."""

from datetime import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Table,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from .db import Base

user_roles = Table(
    "user_roles",
    Base.metadata,
    Column("user_id", ForeignKey("users.id"), primary_key=True),
    Column("role_id", ForeignKey("roles.id"), primary_key=True),
)


class User(Base):
    """Пользователь системы с базовыми профилем и статусом активности."""

    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    first_name = Column(String(120), nullable=False)
    last_name = Column(String(120), nullable=False)
    middle_name = Column(String(120), nullable=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(
        DateTime, default=datetime.utcnow,
        onupdate=datetime.utcnow,
        nullable=False
    )

    roles = relationship("Role", secondary=user_roles, back_populates="users")
    sessions = relationship(
        "Session", back_populates="user", cascade="all, delete-orphan"
    )


class Session(Base):
    """Серверная сессия пользователя, связанная с JWT через jti."""

    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer,
                     ForeignKey("users.id"),
                     nullable=False,
                     index=True)
    token_jti = Column(String(64), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    user = relationship("User", back_populates="sessions")


class Role(Base):
    """Роль пользователя в системе (admin, manager, user, guest)."""

    __tablename__ = "roles"

    id = Column(Integer, primary_key=True, index=True)
    code = Column(String(64), unique=True, nullable=False, index=True)
    title = Column(String(120), nullable=False)

    users = relationship("User", secondary=user_roles, back_populates="roles")
    rules = relationship(
        "AccessRoleRule", back_populates="role", cascade="all, delete-orphan"
    )


class BusinessElement(Base):
    """Бизнес-элемент, к которому настраиваются правила доступа."""

    __tablename__ = "business_elements"

    id = Column(Integer, primary_key=True, index=True)
    code = Column(String(64), unique=True, nullable=False, index=True)
    title = Column(String(120), nullable=False)

    rules = relationship(
        "AccessRoleRule",
        back_populates="element",
        cascade="all, delete-orphan"
    )


class AccessRoleRule(Base):
    """Правило доступа роли к бизнес-элементу с набором разрешений."""

    __tablename__ = "access_role_rules"
    __table_args__ = (
        UniqueConstraint("role_id", "element_id", name="uq_role_element"),
    )

    id = Column(Integer, primary_key=True, index=True)
    role_id = Column(Integer, ForeignKey("roles.id"), nullable=False)
    element_id = Column(Integer,
                        ForeignKey("business_elements.id"),
                        nullable=False)

    read_permission = Column(Boolean, default=False, nullable=False)
    read_all_permission = Column(Boolean, default=False, nullable=False)
    create_permission = Column(Boolean, default=False, nullable=False)
    update_permission = Column(Boolean, default=False, nullable=False)
    update_all_permission = Column(Boolean, default=False, nullable=False)
    delete_permission = Column(Boolean, default=False, nullable=False)
    delete_all_permission = Column(Boolean, default=False, nullable=False)

    role = relationship("Role", back_populates="rules")
    element = relationship("BusinessElement", back_populates="rules")
