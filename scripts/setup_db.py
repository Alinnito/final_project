"""
Инициализация БД DBSecGuard:
- создание таблиц (sql/init_postgres.sql)
- создание ролей PostgreSQL (db_admin, db_security_officer, db_operator, db_guest)
- выдача прав (GRANT/REVOKE)
- включение RLS и создание политик
- заполнение тестовых данных (users с Argon2id, employees/students с шифрованием)

Подключается под postgres (DatabaseConfig.user/password).
Запуск: python scripts/setup_db.py
"""
import sys
from pathlib import Path
from dotenv import load_dotenv
import psycopg2
from argon2 import PasswordHasher

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / "secrets.env")

sys.path.insert(0, str(BASE_DIR))
from core.config import DatabaseConfig
from core.crypto_engine import CryptoEngine

ph = PasswordHasher()
crypto = CryptoEngine()


def create_or_update_role(cur, role: str, password: str):
    cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,))
    if cur.fetchone():
        cur.execute(f"ALTER ROLE {role} WITH LOGIN PASSWORD %s", (password,))
    else:
        cur.execute(f"CREATE ROLE {role} WITH LOGIN PASSWORD %s", (password,))


def execute_sql_script(cur, sql_path: Path):
    """Выполняет SQL-файл по операторам"""
    if not sql_path.exists():
        print(f"  Файл {sql_path} не найден — пропускаем")
        return
    sql_text = sql_path.read_text(encoding="utf-8")
    for stmt in sql_text.split(";"):
        stmt = stmt.strip()
        if stmt:
            cur.execute(stmt)


def main():
    cfg = DatabaseConfig()

    role_passwords = {
        "db_admin": cfg.admin_password,
        "db_security_officer": cfg.security_officer_password,
        "db_operator": cfg.operator_password,
        "db_guest": cfg.guest_password,
    }
    missing = [k for k, v in role_passwords.items() if not v]
    if missing:
        print(f"ОШИБКА: не заданы пароли для ролей: {', '.join(missing)}")
        print("Добавьте их в secrets.env (DB_ADMIN_PASSWORD и т.д.) и повторите.")
        sys.exit(1)

    conn = psycopg2.connect(
        host=cfg.host, port=cfg.port, dbname=cfg.dbname,
        user=cfg.user, password=cfg.password,
    )
    conn.autocommit = True  # CREATE/ALTER ROLE не транзакционны
    cur = conn.cursor()

    # 1. Таблицы
    execute_sql_script(cur, BASE_DIR / "sql" / "init_postgres.sql")

    # 2. Роли
    for role, pwd in role_passwords.items():
        create_or_update_role(cur, role, pwd)

    # 3. Права
    cur.execute(f"""
        GRANT CONNECT ON DATABASE {cfg.dbname} TO
            db_admin, db_security_officer, db_operator, db_guest;
        GRANT USAGE ON SCHEMA public TO
            db_admin, db_security_officer, db_operator, db_guest;
        REVOKE CREATE ON SCHEMA public FROM PUBLIC;
        REVOKE ALL ON DATABASE {cfg.dbname} FROM PUBLIC;

        GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO db_admin;
        GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO db_admin;

        GRANT SELECT ON employees, students, departments, roles TO db_security_officer;
        GRANT SELECT ON audit_logs TO db_security_officer;

        GRANT SELECT (id, full_name, group_name, department_id) ON students TO db_operator;
        GRANT SELECT (id, full_name, department_id) ON employees TO db_operator;
        GRANT INSERT, UPDATE ON students TO db_operator;
        GRANT USAGE, SELECT ON SEQUENCE students_id_seq TO db_operator;

        GRANT SELECT (id, full_name, group_name) ON students TO db_guest;
        GRANT SELECT (id, name, code) ON departments TO db_guest;
    """)

    # 4. RLS
    cur.execute("""
        ALTER TABLE employees ENABLE ROW LEVEL SECURITY;
        ALTER TABLE employees FORCE ROW LEVEL SECURITY;
        ALTER TABLE students ENABLE ROW LEVEL SECURITY;
        ALTER TABLE students FORCE ROW LEVEL SECURITY;
    """)

    # 5. Политики RLS
    policies = [
        ("employees", "emp_admin_all", "FOR ALL TO db_admin USING (true)"),
        ("employees", "emp_sec_all", "FOR SELECT TO db_security_officer USING (true)"),
        ("employees", "emp_operator_dept",
         "FOR ALL TO db_operator USING "
         "(department_id = NULLIF(current_setting('app.current_department_id', true), '')::int)"),
        ("employees", "emp_guest_deny", "FOR SELECT TO db_guest USING (false)"),
        ("students", "stud_admin_all", "FOR ALL TO db_admin USING (true)"),
        ("students", "stud_sec_all", "FOR SELECT TO db_security_officer USING (true)"),
        ("students", "stud_operator_dept",
         "FOR ALL TO db_operator USING "
         "(department_id = NULLIF(current_setting('app.current_department_id', true), '')::int)"),
        ("students", "stud_guest_deny", "FOR SELECT TO db_guest USING (false)"),
    ]
    for table, name, body in policies:
        cur.execute(f"DROP POLICY IF EXISTS {name} ON {table};")
        cur.execute(f"CREATE POLICY {name} ON {table} {body};")

    # 6. Тестовые данные: users с Argon2id
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        users = [
            ("admin_root", "AdminPass2026!", 1, 1),
            ("sec_officer", "SecOfficer2026!", 2, 1),
            ("operator_dept", "Operator2026!", 3, 2),
            ("guest_user", "Guest2026!", 4, 1),
            ("sa", "1234", 1, 1),
        ]
        for username, pwd, role_id, dept_id in users:
            cur.execute(
                "INSERT INTO users (username, password_hash, role_id, department_id) "
                "VALUES (%s, %s, %s, %s)",
                (username, ph.hash(pwd), role_id, dept_id)
            )

    # 7. Тестовые данные: employees с шифрованием
    cur.execute("SELECT COUNT(*) FROM employees")
    if cur.fetchone()[0] == 0:
        emp_data = [
            (1, "Иванов Алексей Сергеевич", crypto.encrypt_field("4510 123456"),
             "+7 (916) 111-22-33", "a.ivanov@university.ru",
             crypto.encrypt_field("145000"), 1),
            (2, "Петрова Елена Михайловна", crypto.encrypt_field("4512 789012"),
             "+7 (926) 444-55-66", "e.petrova@university.ru",
             crypto.encrypt_field("95000"), 2),
            (3, "Сидоров Дмитрий Павлович", crypto.encrypt_field("4515 345678"),
             "+7 (903) 777-88-99", "d.sidorov@university.ru",
             crypto.encrypt_field("120000"), 3),
        ]
        cur.executemany(
            "INSERT INTO employees (id, full_name, passport_encrypted, phone, email, salary_encrypted, department_id) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            emp_data
        )

    # 8. Тестовые данные: students с шифрованием
    cur.execute("SELECT COUNT(*) FROM students")
    if cur.fetchone()[0] == 0:
        stud_data = [
            (1, "Смирнов Максим Игоревич", "БИБ-21", crypto.encrypt_field("4618 901234"),
             "+7 (999) 123-45-67", "m.smirnov@stud.ru",
             crypto.encrypt_field("12500"), 2),
            (2, "Ковалева Анна Викторовна", "БИБ-21", crypto.encrypt_field("4619 567890"),
             "+7 (999) 765-43-21", "a.kovaleva@stud.ru",
             crypto.encrypt_field("18000"), 2),
            (3, "Васильев Артем Олегович", "БИБ-22", crypto.encrypt_field("4620 112233"),
             "+7 (985) 333-22-11", "a.vasiliev@stud.ru",
             crypto.encrypt_field("15000"), 2),
        ]
        cur.executemany(
            "INSERT INTO students (id, full_name, group_name, passport_encrypted, phone, email, scholarship_encrypted, department_id) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            stud_data
        )

    # 9. Сброс последовательностей (чтобы новые INSERT не падали)
    cur.execute("SELECT setval('students_id_seq',  (SELECT COALESCE(MAX(id), 1) FROM students))")
    cur.execute("SELECT setval('employees_id_seq', (SELECT COALESCE(MAX(id), 1) FROM employees))")
    cur.execute("SELECT setval('users_id_seq',     (SELECT COALESCE(MAX(id), 1) FROM users))")
    cur.execute("SELECT setval('audit_logs_id_seq',(SELECT COALESCE(MAX(id), 1) FROM audit_logs))")

    conn.close()


if __name__ == "__main__":
    main()