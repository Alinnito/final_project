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
    admin_password: str = os.getenv("DB_ADMIN_PASSWORD", "")
    security_officer_password: str = os.getenv("DB_SECURITY_OFFICER_PASSWORD", "")
    teacher_password: str = os.getenv("DB_TEACHER_PASSWORD", "")
    student_password: str = os.getenv("DB_STUDENT_PASSWORD", "")
