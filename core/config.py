"""
Модуль конфигурации комплекса защиты баз данных (DBSecGuard)
Содержит настройки подключения, параметры криптографической защиты,
правила сигнатурного анализа и пороговые значения системы обнаружения атак
"""
import os
from dataclasses import dataclass, field

@dataclass
class DatabaseConfig:
    host: str = os.getenv("DB_HOST", "localhost")
    port: int = int(os.getenv("DB_PORT", "5432"))
    dbname: str = os.getenv("DB_NAME", "test")

    # Служебное подключение - суперпользователь.
    user: str = os.getenv("DB_USER", "sa")
    password: str = os.getenv("DB_PASS", "1234")

    # Пароли ролей PostgreSQL (из secrets.env, генерируются generate_secrets.py)
    auditor_password: str = os.getenv("DB_AUDITOR_PASSWORD", "")
    security_admin_password: str = os.getenv("DB_SECURITY_ADMIN_PASSWORD", "")
    operator_password: str = os.getenv("DB_OPERATOR_PASSWORD", "")
    reference_admin_password: str = os.getenv("DB_REFERENCE_ADMIN_PASSWORD", "")
