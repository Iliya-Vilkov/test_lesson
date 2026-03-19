# Тестовое задание Effective Mobile

Проект реализует backend-приложение с собственной системой:
- аутентификации (регистрация, вход, выход, поддержка пользовательской сессии);
- авторизации (RBAC с проверкой прав на действия);
- администрирования правил доступа через API;
- демонстрационных бизнес-ресурсов (Mock View), защищенных правилами доступа.

Важно: в рамках задания логика не завязана на "из коробки"-механизмы фреймворка, а реализована явно в коде приложения.

Стек:
- FastAPI
- SQLAlchemy
- PostgreSQL (основная БД; настраивается через переменные окружения)
- JWT
- bcrypt (через passlib)
- Docker & Docker Compose (для контейнеризации)

## 1. Реализованная схема БД и модель доступа

### Таблица users
- id
- first_name, last_name, middle_name
- email (уникальный)
- password_hash
- is_active (флаг мягкого удаления)
- created_at, updated_at

### Таблица sessions
- id
- user_id -> users.id
- token_jti (уникальный идентификатор токена)
- expires_at
- is_active
- created_at

### Таблица roles
- id
- code (admin, manager, user, guest)
- title

### Таблица user_roles
- user_id -> users.id
- role_id -> roles.id

### Таблица business_elements
- id
- code (users, orders, access_rules)
- title

### Таблица access_role_rules
- id
- role_id -> roles.id
- element_id -> business_elements.id
- read_permission
- read_all_permission
- create_permission
- update_permission
- update_all_permission
- delete_permission
- delete_all_permission

Ограничение уникальности:
- одна запись правил на пару (role_id, element_id).

## 2. Логика аутентификации и авторизации

Для каждого защищенного запроса:
1. Пользователь определяется по заголовку Authorization: Bearer <token>.
2. Проверяется подпись JWT и обязательные claims (sub, jti).
3. Проверяется активная серверная сессия по jti в таблице sessions.
4. Проверяется активность пользователя (is_active=True).
5. Выполняется проверка RBAC-прав роли пользователя на нужный business element и действие.

Возвращаемые статусы:
- 401 Unauthorized, если не удалось определить валидного пользователя (нет/битый токен, сессия неактивна и т.д.).
- 403 Forbidden, если пользователь определен, но прав на запрошенное действие нет.

## 3. Seed-данные для демонстрации

При старте приложения автоматически создаются:
- роли: admin, manager, user, guest;
- элементы: users, orders, access_rules;
- базовые правила доступа:
  - admin: полный доступ ко всем элементам;
  - manager: расширенный доступ к orders без удаления;
  - user: операции только со своими orders;
  - guest: доступа к orders нет;
- тестовые пользователи:
  - admin@example.com / Admin123!
  - user@example.com / User1234!

## 4. Реализованные API-модули

### Модуль взаимодействия с пользователем
- POST /auth/register
- POST /auth/login
- POST /auth/logout
- GET /users/me
- PATCH /users/me
- DELETE /users/me

DELETE /users/me реализует мягкое удаление:
- пользователю ставится is_active=False;
- его сессии деактивируются;
- повторный login становится невозможен.

### Модуль управления правилами доступа (только для admin)
- GET /admin/rules
- PATCH /admin/rules/{rule_id}
- GET /admin/users/{user_id}/roles
- PUT /admin/users/{user_id}/roles

### Модуль mock бизнес-объектов
- GET /mock/orders
- GET /mock/orders/{order_id}
- POST /mock/orders
- PATCH /mock/orders/{order_id}
- DELETE /mock/orders/{order_id}

Технический endpoint:
- GET /health

## 5. Как запустить проект

### Вариант 1: Локальный запуск (требуется местная БД PostgreSQL)

1. Создать виртуальное окружение и установить зависимости:
```bash
python -m venv .venv
source .venv/Scripts/activate  # или .venv\Scripts\activate на Windows
pip install -r requirements.txt
```

2. Подготовить переменные окружения:
```bash
cp .env.example .env
```

3. Убедиться, что PostgreSQL запущен и доступен на localhost:5432 (с учетом данных в .env).

4. Запустить приложение:
```bash
uvicorn app.main:app --reload
```

5. Открыть документацию:
- http://127.0.0.1:8000/docs

### Вариант 2: Docker Compose (рекомендуется)

1. Убедиться, что установлены Docker и Docker Compose.

2. Запустить проект:
```bash
docker-compose up --build
```

3. Приложение и БД запустятся автоматически:
   - API: http://127.0.0.1:8000
   - Swagger UI: http://127.0.0.1:8000/docs
   - PostgreSQL на localhost:5432

4. Для остановки:
```bash
docker-compose down  # или docker-compose down -v для удаления томов
```

## 6. Ключевые акценты для защиты задания в Effective Mobile

- Аутентификация и авторизация строго разделены.
- Logout реализован через серверную инвалидацию сессии, а не только через ожидание exp токена.
- Мягкое удаление пользователя сохраняет данные в БД и соответствует требованию задания.
- RBAC настроен через отдельные таблицы и может управляться через админский API.
- Для демонстрации бизнес-доступа реализованы mock ресурсы с корректными ответами 401/403.
