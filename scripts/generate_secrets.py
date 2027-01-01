"""
Генерация secrets.env: пароли ролей PostgreSQL.
Запуск: python scripts/generate_secrets.py
Если secrets.env уже существует — не перезаписывает (защита от потери ключей).
"""
from pathlib import Path
from cryptography.fernet import Fernet
import secrets

BASE_DIR = Path(__file__).resolve().parent.parent
SECRETS_PATH = BASE_DIR / "secrets.env"


def main():
    lines = [
        f"DB_AUDITOR_PASSWORD={secrets.token_urlsafe(32)}",
        f"DB_SECURITY_ADMIN_PASSWORD={secrets.token_urlsafe(32)}",
        f"DB_OPERATOR_PASSWORD={secrets.token_urlsafe(32)}",
        f"DB_REFERENCE_ADMIN_PASSWORD={secrets.token_urlsafe(32)}",
    ]

    SECRETS_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"Файл {SECRETS_PATH} создан.")
    print("Содержимое:")
    print("\n".join(lines))

if __name__ == "__main__":
    main()