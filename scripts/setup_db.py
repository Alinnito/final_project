"""
Инициализация БД DBSecGuard:
- создание таблиц (sql/init_postgres.sql)
- создание ролей PostgreSQL (db_admin, db_security_officer, db_teacher, db_student)
- выдача прав (GRANT/REVOKE)
- включение RLS и создание политик
- заполнение тестовых данных (users с Argon2id, teachers/students с шифрованием)

Подключается под postgres (DatabaseConfig.user/password).
Запуск: python scripts/setup_db.py
"""
import sys
from pathlib import Path
from dotenv import load_dotenv
import psycopg2
from psycopg2 import sql
from argon2 import PasswordHasher

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / "secrets.env")

sys.path.insert(0, str(BASE_DIR))
from core.config import DatabaseConfig

def execute_sql_file(cur, relative_path: str):
    path = BASE_DIR / relative_path
    if not path.is_file():
        raise FileNotFoundError(f"Не найден обязательный SQL-файл: {path}")

    cur.execute(path.read_text(encoding="utf-8"))

def set_role_password(cur, role: str, password: str):
    cur.execute(
        sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD %s").format(sql.Identifier(role)),
        (password,),
    )

def seed_demo_users(cur):
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] != 0:
        return

    password_hasher = PasswordHasher()
    demo_users = [
        ("admin_root", "AdminPass2026!", 1, None, None, 1),
        ("sec_officer", "SecOfficer2026!", 2, None, None, 2),
        ("teacher_ivanov", "Teacher2026!", 3, 1, None, None),
        ("student_smirnov", "Student2026!", 4, None, 1, None),
    ]

    for username, plaintext_password, role_id, teacher_id, student_id, staff_id in demo_users:
        password_hash = password_hasher.hash(plaintext_password)
        cur.execute(
            """
            INSERT INTO users
                (username, password_hash, role_id, teacher_id, student_id, staff_id)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (username, password_hash, role_id, teacher_id, student_id, staff_id),
        )

    cur.execute(
        "SELECT setval('users_id_seq', COALESCE((SELECT MAX(id) FROM users), 1))"
    )

def main():
    cfg = DatabaseConfig()
    role_passwords = {
        "db_admin": cfg.admin_password,
        "db_security_officer": cfg.security_officer_password,
        "db_teacher": cfg.teacher_password,
        "db_student": cfg.student_password,
    }

    missing = [role for role, password in role_passwords.items() if not password]
    if missing:
        print(f"ОШИБКА: не заданы пароли для ролей: {', '.join(missing)}")
        sys.exit(1)

    conn = psycopg2.connect(
        host=cfg.host, port=cfg.port, dbname=cfg.dbname,
        user=cfg.user, password=cfg.password,
    )

    try:
        conn.autocommit = True
        with conn.cursor() as cur:
            execute_sql_file(cur, "sql/init_postgres.sql")
            execute_sql_file(cur, "sql/roles.sql")

            for role, password in role_passwords.items():
                set_role_password(cur, role, password)

            execute_sql_file(cur, "sql/triggers.sql")
            execute_sql_file(cur, "sql/permissions.sql")
            execute_sql_file(cur, "sql/seed_data.sql")
            execute_sql_file(cur, "sql/masking_functions.sql")
            execute_sql_file(cur, "sql/masking_views.sql")
            execute_sql_file(cur, "sql/masking_permissions.sql")
            seed_demo_users(cur)
    finally:
        conn.close()


if __name__ == "__main__":
    main()