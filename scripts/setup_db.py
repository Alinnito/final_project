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


def execute_sql_file(cur, sql_path: Path):
    """Выполняет SQL-файл целиком (без разбиения по ';')."""
    if not sql_path.exists():
        print(f"  Файл {sql_path} не найден — пропускаем")
        return
    sql_text = sql_path.read_text(encoding="utf-8")
    cur.execute(sql_text)


def main():
    cfg = DatabaseConfig()

    role_passwords = {
        "db_admin": cfg.admin_password,
        "db_security_officer": cfg.security_officer_password,
        "db_teacher": cfg.teacher_password,
        "db_student": cfg.student_password,
    }
    missing = [k for k, v in role_passwords.items() if not v]
    if missing:
        print(f"ОШИБКА: не заданы пароли для ролей: {', '.join(missing)}")
        sys.exit(1)

    conn = psycopg2.connect(
        host=cfg.host, port=cfg.port, dbname=cfg.dbname,
        user=cfg.user, password=cfg.password,
    )
    conn.autocommit = True  # CREATE/ALTER ROLE не транзакционны
    cur = conn.cursor()

    # Таблицы
    execute_sql_script(cur, BASE_DIR / "sql" / "init_postgres.sql")

    # Сгенерировать ключ HMAC
    cur.execute(
        "INSERT INTO security_secrets (name, value) "
        "VALUES ('audit_hmac_secret', encode(gen_random_bytes(32), 'hex')) "
        "ON CONFLICT (name) DO NOTHING"
    )

    # Триггеры
    execute_sql_file(cur, BASE_DIR / "sql" / "triggers.sql")

    # Роли
    for role, pwd in role_passwords.items():
        create_or_update_role(cur, role, pwd)

    # Права
    cur.execute(f"""
        GRANT CONNECT ON DATABASE {cfg.dbname} TO
            db_admin, db_security_officer, db_teacher, db_student;
        GRANT USAGE ON SCHEMA public TO
            db_admin, db_security_officer, db_teacher, db_student;
        REVOKE CREATE ON SCHEMA public FROM PUBLIC;
        REVOKE ALL ON DATABASE {cfg.dbname} FROM PUBLIC;

        GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO db_admin;
        GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO db_admin;
        
        GRANT SELECT ON departments, teachers, students, positions,
            classrooms, subjects, lessons, roles, users TO db_security_officer;
        GRANT SELECT, INSERT ON audit_logs TO db_security_officer;
        GRANT USAGE, SELECT ON SEQUENCE audit_logs_id_seq TO db_security_officer;
        GRANT SELECT ON grades, attendance TO db_security_officer;
        GRANT SELECT ON staff TO db_security_officer;
        
        GRANT SELECT ON departments, positions, classrooms, subjects TO db_teacher;
        GRANT SELECT (id, last_name, first_name, middle_name, department_id, position_id) ON teachers TO db_teacher;
        GRANT SELECT (id, last_name, first_name, middle_name, group_id, department_id) ON students TO db_teacher;
        GRANT SELECT ON lessons, groups TO db_teacher;
        GRANT INSERT ON audit_logs TO db_teacher;
        GRANT USAGE, SELECT ON SEQUENCE audit_logs_id_seq TO db_teacher;
        GRANT SELECT, INSERT, UPDATE ON grades TO db_teacher;
        GRANT USAGE, SELECT ON SEQUENCE grades_id_seq TO db_teacher;
        GRANT SELECT, INSERT, UPDATE ON attendance TO db_teacher;
        GRANT USAGE, SELECT ON SEQUENCE attendance_id_seq TO db_teacher;
        
        GRANT SELECT ON departments, positions, classrooms, subjects TO db_student;
        GRANT SELECT (id, last_name, first_name, middle_name, group_id, department_id) ON students TO db_student;
        GRANT SELECT ON lessons TO db_student;
        GRANT INSERT ON audit_logs TO db_student;
        GRANT USAGE, SELECT ON SEQUENCE audit_logs_id_seq TO db_student;
        GRANT SELECT ON grades, attendance, groups TO db_student;
        
        GRANT EXECUTE ON FUNCTION compute_audit_hmac(TEXT)
        TO db_admin, db_security_officer, db_teacher, db_student;
        
        GRANT EXECUTE ON FUNCTION update_own_password(TEXT)
            TO db_admin, db_security_officer, db_teacher, db_student;
        GRANT EXECUTE ON FUNCTION get_own_password_hash()
            TO db_admin, db_security_officer, db_teacher, db_student;

        GRANT EXECUTE ON FUNCTION update_any_password(TEXT, TEXT)
            TO db_admin;
    """)

    # RLS
    cur.execute("""
        ALTER TABLE teachers ENABLE ROW LEVEL SECURITY;
        ALTER TABLE teachers FORCE ROW LEVEL SECURITY;
        ALTER TABLE students ENABLE ROW LEVEL SECURITY;
        ALTER TABLE students FORCE ROW LEVEL SECURITY;
        ALTER TABLE users ENABLE ROW LEVEL SECURITY;
        ALTER TABLE users FORCE ROW LEVEL SECURITY;
        ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
        ALTER TABLE grades ENABLE ROW LEVEL SECURITY;
        ALTER TABLE grades FORCE ROW LEVEL SECURITY;
        ALTER TABLE attendance ENABLE ROW LEVEL SECURITY;
        ALTER TABLE attendance FORCE ROW LEVEL SECURITY;
        ALTER TABLE staff ENABLE ROW LEVEL SECURITY;
        ALTER TABLE staff FORCE ROW LEVEL SECURITY;
    """)

    # Политики RLS
    policies = [
        ("teachers", "teach_admin_all", "FOR ALL TO db_admin USING (true)"),
        ("teachers", "teach_sec_all", "FOR SELECT TO db_security_officer USING (true)"),
        ("teachers", "teach_teacher_dept",
         "FOR SELECT TO db_teacher USING "
         "(department_id = NULLIF(current_setting('app.current_department_id', true), '')::int)"),
        ("teachers", "teach_student_deny", "FOR SELECT TO db_student USING (false)"),

        ("students", "stud_admin_all", "FOR ALL TO db_admin USING (true)"),
        ("students", "stud_sec_all", "FOR SELECT TO db_security_officer USING (true)"),
        ("students", "stud_teacher_dept",
         "FOR SELECT TO db_teacher USING "
         "(department_id = NULLIF(current_setting('app.current_department_id', true), '')::int)"),
        ("students", "stud_student_own",
         "FOR SELECT TO db_student USING "
         "(id = NULLIF(current_setting('app.current_student_id', true), '')::int)"),

        ("users", "users_admin_all", "FOR ALL TO db_admin USING (true)"),
        ("users", "users_sec_all", "FOR SELECT TO db_security_officer USING (true)"),
        ("users", "users_teacher_deny", "FOR SELECT TO db_teacher USING (false)"),
        ("users", "users_student_deny", "FOR SELECT TO db_student USING (false)"),

        ("audit_logs", "audit_admin_all", "FOR ALL TO db_admin USING (true)"),
        ("audit_logs", "audit_sec_all", "FOR ALL TO db_security_officer USING (true)"),
        ("audit_logs", "audit_teacher_deny", "FOR SELECT TO db_teacher USING (false)"),
        ("audit_logs", "audit_teacher_insert", "FOR INSERT TO db_teacher WITH CHECK (true)"),
        ("audit_logs", "audit_student_deny", "FOR SELECT TO db_student USING (false)"),
        ("audit_logs", "audit_student_insert", "FOR INSERT TO db_student WITH CHECK (true)"),

        ("grades", "grades_admin_all", "FOR ALL TO db_admin USING (true)"),
        ("grades", "grades_sec_all", "FOR SELECT TO db_security_officer USING (true)"),
        ("grades", "grades_teacher_dept",
         "FOR ALL TO db_teacher USING "
         "(student_id IN (SELECT id FROM students WHERE department_id = "
         "NULLIF(current_setting('app.current_department_id', true), '')::int))"),
        ("grades", "grades_student_own",
         "FOR SELECT TO db_student USING "
         "(student_id = NULLIF(current_setting('app.current_student_id', true), '')::int)"),

        ("attendance", "attendance_admin_all", "FOR ALL TO db_admin USING (true)"),
        ("attendance", "attendance_sec_all", "FOR SELECT TO db_security_officer USING (true)"),
        ("attendance", "attendance_teacher_dept",
         "FOR ALL TO db_teacher USING "
         "(student_id IN (SELECT id FROM students WHERE department_id = "
         "NULLIF(current_setting('app.current_department_id', true), '')::int))"),
        ("attendance", "attendance_student_own",
         "FOR SELECT TO db_student USING "
         "(student_id = NULLIF(current_setting('app.current_student_id', true), '')::int)"),

        ("staff", "staff_admin_all", "FOR ALL TO db_admin USING (true)"),
        ("staff", "staff_sec_all", "FOR SELECT TO db_security_officer USING (true)"),
        ("staff", "staff_teacher_deny", "FOR SELECT TO db_teacher USING (false)"),
        ("staff", "staff_student_deny", "FOR SELECT TO db_student USING (false)"),
    ]
    for table, name, body in policies:
        cur.execute(f"DROP POLICY IF EXISTS {name} ON {table};")
        cur.execute(f"CREATE POLICY {name} ON {table} {body};")

    # Тестовые данные: teachers с шифрованием
    cur.execute("SELECT COUNT(*) FROM teachers")
    if cur.fetchone()[0] == 0:
        teach_data = [
            (1, "Иванов", "Алексей", "Сергеевич", crypto.encrypt_field("4510 123456"),
             "+7 (916) 111-22-33", "a.ivanov@university.ru",
             crypto.encrypt_field("145000"), 2, 1, "2020-09-01", None),
            (2, "Петрова", "Елена", "Михайловна", crypto.encrypt_field("4512 789012"),
             "+7 (926) 444-55-66", "e.petrova@university.ru",
             crypto.encrypt_field("95000"), 2, 2, "2021-09-01", None),
            (3, "Сидоров", "Дмитрий", "Павлович", crypto.encrypt_field("4515 345678"),
             "+7 (903) 777-88-99", "d.sidorov@university.ru",
             crypto.encrypt_field("120000"), 3, 3, "2022-09-01", None),
        ]
        cur.executemany(
            "INSERT INTO teachers (id, last_name, first_name, middle_name, passport_encrypted, phone, email, "
            "salary_encrypted, department_id, position_id, hire_date, dismissal_date) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            teach_data
        )

    # Тестовые данные: students с шифрованием
    cur.execute("SELECT COUNT(*) FROM students")
    if cur.fetchone()[0] == 0:
        stud_data = [
            (1, "Смирнов", "Максим", "Игоревич", 1, crypto.encrypt_field("4618 901234"),
             "+7 (999) 123-45-67", "m.smirnov@stud.ru",
             crypto.encrypt_field("12500"), 2),
            (2, "Ковалева", "Анна", "Викторовна", 1, crypto.encrypt_field("4619 567890"),
             "+7 (999) 765-43-21", "a.kovaleva@stud.ru",
             crypto.encrypt_field("18000"), 2),
            (3, "Васильев", "Артем", "Олегович", 2, crypto.encrypt_field("4620 112233"),
             "+7 (985) 333-22-11", "a.vasiliev@stud.ru",
             crypto.encrypt_field("15000"), 2),
            (4, "Морозова", "Ольга", "Дмитриевна", 3, crypto.encrypt_field("4621 445566"),
             "+7 (977) 555-66-77", "o.morozova@stud.ru",
             crypto.encrypt_field("14000"), 3),
        ]
        cur.executemany(
            "INSERT INTO students (id, last_name, first_name, middle_name, group_id, passport_encrypted, phone, "
            "email, scholarship_encrypted, department_id) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            stud_data
        )

    # Тестовые данные: staff
    cur.execute("SELECT COUNT(*) FROM staff")
    if cur.fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO staff (id, last_name, first_name, middle_name, position_id, department_id, phone, email, hire_date) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            [
                (1, "Соколов", "Игорь", "Владимирович", 3, 1, "+7 (916) 000-11-22",
                 "i.sokolov@university.ru", "2019-01-15"),
                (2, "Морозов", "Дмитрий", "Андреевич", 4, 1, "+7 (916) 000-33-44",
                 "d.morozov@university.ru", "2020-06-01"),
            ]
        )

    # Тестовые данные: lessons
    cur.execute("SELECT COUNT(*) FROM lessons")
    if cur.fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO lessons (subject_id, teacher_id, classroom_id, lesson_date, start_time, end_time, group_id) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            [
                (1, 1, 1, "2027-01-15", "09:00", "10:30", 1),
                (2, 2, 2, "2027-01-15", "10:45", "12:15", 1),
                (3, 3, 3, "2027-01-16", "09:00", "10:30", 2),
                (4, 1, 1, "2027-01-16", "10:45", "12:15", 3),
            ]
        )

    # Тестовые данные: grades
    cur.execute("SELECT COUNT(*) FROM grades")
    if cur.fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO grades (student_id, subject_id, grade, grade_date, teacher_id, comment) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            [
                (1, 1, 5, "2026-01-20", 1, "Отлично"),
                (1, 2, 4, "2026-01-22", 2, "Хорошо"),
                (2, 1, 4, "2026-01-20", 1, "Хорошо"),
                (3, 3, 3, "2026-01-23", 3, "Удовлетворительно"),
                (4, 4, 5, "2026-01-24", 1, "Отлично"),
            ]
        )

    # Тестовые данные: attendance
    cur.execute("SELECT COUNT(*) FROM attendance")
    if cur.fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO attendance (student_id, lesson_id, status, note) "
            "VALUES (%s, %s, %s, %s)",
            [
                (1, 1, "Присутствовал", None),
                (2, 1, "Присутствовал", None),
                (3, 1, "Отсутствовал", "Болезнь"),
                (1, 2, "Присутствовал", None),
                (2, 2, "Опоздал", "Опоздала на 10 мин"),
                (4, 4, "Присутствовал", None),
            ]
        )

    # Тестовые данные: users с Argon2id
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        users = [
            # username, password, role_id, teacher_id, student_id, staff_id
            ("admin_root", "AdminPass2026!", 1, None, None, 1),
            ("sec_officer", "SecOfficer2026!", 2, None, None, 2),
            ("teacher_ivanov", "Teacher2026!", 3, 1, None, None),
            ("student_smirnov", "Student2026!", 4, None, 1, None),
        ]
        for username, pwd, role_id, teach_id, stud_id, stf_id in users:
            cur.execute(
                "INSERT INTO users (username, password_hash, role_id, teacher_id, student_id, staff_id) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (username, ph.hash(pwd), role_id, teach_id, stud_id, stf_id)
            )

    # Сброс последовательностей (чтобы новые INSERT не падали)
    cur.execute("SELECT setval('students_id_seq', (SELECT COALESCE(MAX(id), 1) FROM students))")
    cur.execute("SELECT setval('teachers_id_seq', (SELECT COALESCE(MAX(id), 1) FROM teachers))")
    cur.execute("SELECT setval('users_id_seq', (SELECT COALESCE(MAX(id), 1) FROM users))")
    cur.execute("SELECT setval('lessons_id_seq', (SELECT COALESCE(MAX(id), 1) FROM lessons))")
    cur.execute("SELECT setval('audit_logs_id_seq', (SELECT COALESCE(MAX(id), 1) FROM audit_logs))")
    cur.execute("SELECT setval('grades_id_seq', (SELECT COALESCE(MAX(id), 1) FROM grades))")
    cur.execute("SELECT setval('attendance_id_seq', (SELECT COALESCE(MAX(id), 1) FROM attendance))")
    cur.execute("SELECT setval('staff_id_seq', (SELECT COALESCE(MAX(id), 1) FROM staff))")

    conn.close()


if __name__ == "__main__":
    main()