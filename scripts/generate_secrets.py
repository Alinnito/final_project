"""
Генерация secrets.env: ключ Fernet, HMAC-секрет и пароли ролей PostgreSQL.
Запуск: python scripts/generate_secrets.py
Если secrets.env уже существует — не перезаписывает (защита от потери ключей).
"""
import stat
from pathlib import Path
from cryptography.fernet import Fernet
import secrets

BASE_DIR = Path(__file__).resolve().parent.parent
SECRETS_PATH = BASE_DIR / "secrets.env"


def main():
    if SECRETS_PATH.exists():
        print(f"Файл {SECRETS_PATH} уже существует.")
        print("Если хотите пересоздать — удалите его вручную и запустите скрипт снова.")
        print("ВНИМАНИЕ: пересоздание ключа шифрования сделает существующие")
        print("зашифрованные данные нечитаемыми!")
        return

    lines = [
        "# Сгенерировано автоматически. НЕ КОММИТИТЬ В GIT!",
        f"DBSEC_ENCRYPTION_KEY={Fernet.generate_key().decode()}",
        f"DBSEC_AUDIT_HMAC_SECRET={secrets.token_urlsafe(48)}",
        f"DB_ADMIN_PASSWORD={secrets.token_urlsafe(32)}",
        f"DB_SECURITY_OFFICER_PASSWORD={secrets.token_urlsafe(32)}",
        f"DB_OPERATOR_PASSWORD={secrets.token_urlsafe(32)}",
        f"DB_GUEST_PASSWORD={secrets.token_urlsafe(32)}",
    ]

    SECRETS_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Ограничить права на файл (Linux/macOS). На Windows no-op.
    try:
        SECRETS_PATH.chmod(stat.S_IRUSR | stat.S_IWUSR)  # 0600
    except Exception:
        pass

    print(f"Файл {SECRETS_PATH} создан.")
    print("Содержимое:")
    print("\n".join(lines))

if __name__ == "__main__":
    main()