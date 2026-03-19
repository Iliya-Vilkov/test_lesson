"""Утилиты безопасности: хэширование паролей и работа с JWT."""

import os
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from jose import JWTError, jwt
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

JWT_SECRET = os.getenv("JWT_SECRET", "dev_only_change_me")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(
    os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60")
)


class TokenError(Exception):
    """Исключение для ошибок декодирования или валидации токена."""


def hash_password(password: str) -> str:
    """Возвращает bcrypt-хэш для переданного пароля."""

    return pwd_context.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Проверяет соответствие открытого пароля сохраненному хэшу."""

    return pwd_context.verify(plain_password, password_hash)


def create_access_token(
    *, user_id: int, expires_delta: timedelta | None = None
) -> tuple[str, str, datetime]:
    """Создает JWT access token и возвращает токен, jti и время истечения."""

    now = datetime.now(timezone.utc)
    expire = now + (
        expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    jti = uuid4().hex
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return token, jti, expire.replace(tzinfo=None)


def decode_access_token(token: str) -> dict[str, Any]:
    """Декодирует JWT и проверяет наличие обязательных claims."""

    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except JWTError as exc:
        raise TokenError("Invalid token") from exc

    if "sub" not in payload or "jti" not in payload:
        raise TokenError("Invalid token payload")

    return payload
