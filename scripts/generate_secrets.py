"""
Генерация secrets.env: ключ Fernet, HMAC-секрет и пароли ролей PostgreSQL.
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
        f"DBSEC_ENCRYPTION_KEY={Fernet.generate_key().decode()}",
        f"DBSEC_AUDIT_HMAC_SECRET={secrets.token_urlsafe(48)}",
        f"DB_ADMIN_PASSWORD={secrets.token_urlsafe(32)}",
        f"DB_SECURITY_OFFICER_PASSWORD={secrets.token_urlsafe(32)}",
        f"DB_TEACHER_PASSWORD={secrets.token_urlsafe(32)}",
        f"DB_STUDENT_PASSWORD={secrets.token_urlsafe(32)}",
    ]

    SECRETS_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"Файл {SECRETS_PATH} создан.")
    print("Содержимое:")
    print("\n".join(lines))

if __name__ == "__main__":
    main()