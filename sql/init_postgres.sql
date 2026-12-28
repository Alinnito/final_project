CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Таблица секретов
CREATE TABLE IF NOT EXISTS security_secrets (
    name TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
REVOKE ALL ON security_secrets FROM PUBLIC;

-- Подразделения
CREATE TABLE IF NOT EXISTS departments (
    id SERIAL PRIMARY KEY,
    name VARCHAR(128) NOT NULL,
    code VARCHAR(32) NOT NULL UNIQUE,
    confidentiality_level INT DEFAULT 1
);

-- Должности
CREATE TABLE IF NOT EXISTS positions (
    id SERIAL PRIMARY KEY,
    title VARCHAR(128) NOT NULL,
    description TEXT
);

-- Группы
CREATE TABLE IF NOT EXISTS groups (
    id SERIAL PRIMARY KEY,
    name VARCHAR(32) NOT NULL UNIQUE,
    department_id INT NOT NULL REFERENCES departments(id),
    year INT
);

-- Преподаватели
CREATE TABLE IF NOT EXISTS teachers (
    id SERIAL PRIMARY KEY,
    last_name  VARCHAR(64) NOT NULL,
    first_name VARCHAR(64) NOT NULL,
    middle_name VARCHAR(64),
    passport_encrypted TEXT NOT NULL,
    phone VARCHAR(32) NOT NULL,
    email VARCHAR(64) NOT NULL,
    salary_encrypted TEXT NOT NULL,
    department_id INT NOT NULL REFERENCES departments(id),
    position_id INT NOT NULL REFERENCES positions(id),
    hire_date DATE NOT NULL DEFAULT CURRENT_DATE,
    dismissal_date DATE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_dismissal_after_hire
        CHECK (dismissal_date IS NULL OR dismissal_date >= hire_date)
);

-- Студенты
CREATE TABLE IF NOT EXISTS students (
    id SERIAL PRIMARY KEY,
    last_name  VARCHAR(64) NOT NULL,
    first_name VARCHAR(64) NOT NULL,
    middle_name VARCHAR(64),
    group_id INT REFERENCES groups(id),
    passport_encrypted TEXT NOT NULL,
    phone VARCHAR(32) NOT NULL,
    email VARCHAR(64) NOT NULL,
    scholarship_encrypted TEXT NOT NULL,
    department_id INT NOT NULL REFERENCES departments(id)
);

-- Сотрудники (администраторы, офицеры ИБ)
CREATE TABLE IF NOT EXISTS staff (
    id SERIAL PRIMARY KEY,
    last_name  VARCHAR(64) NOT NULL,
    first_name VARCHAR(64) NOT NULL,
    middle_name VARCHAR(64),
    position_id INT NOT NULL REFERENCES positions(id),
    department_id INT NOT NULL REFERENCES departments(id),
    phone VARCHAR(32),
    email VARCHAR(64),
    hire_date DATE NOT NULL DEFAULT CURRENT_DATE,
    dismissal_date DATE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_staff_dismissal_after_hire
        CHECK (dismissal_date IS NULL OR dismissal_date >= hire_date)
);

-- Справочник дисциплин
CREATE TABLE IF NOT EXISTS subjects (
    id SERIAL PRIMARY KEY,
    name VARCHAR(128) NOT NULL UNIQUE,
    code VARCHAR(32) UNIQUE,
    description TEXT
);

-- Кабинеты
CREATE TABLE IF NOT EXISTS classrooms (
    id SERIAL PRIMARY KEY,
    number VARCHAR(16) NOT NULL UNIQUE,
    building VARCHAR(64),
    capacity INT
);

-- Занятия
CREATE TABLE IF NOT EXISTS lessons (
    id SERIAL PRIMARY KEY,
    subject_id INT NOT NULL REFERENCES subjects(id) ON DELETE RESTRICT,
    teacher_id INT NOT NULL REFERENCES teachers(id) ON DELETE RESTRICT,
    classroom_id INT NOT NULL REFERENCES classrooms(id) ON DELETE RESTRICT,
    lesson_date DATE NOT NULL,
    start_time TIME NOT NULL,
    end_time TIME NOT NULL,
    group_id INT REFERENCES groups(id),
    CONSTRAINT chk_lesson_time CHECK (end_time > start_time)
);

-- Роли
CREATE TABLE IF NOT EXISTS roles (
    id SERIAL PRIMARY KEY,
    code VARCHAR(32) NOT NULL UNIQUE,
    name VARCHAR(64) NOT NULL,
    description TEXT
);

-- Пользователи
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    password_hash VARCHAR(128) NOT NULL,
    role_id INT NOT NULL REFERENCES roles(id),
    teacher_id INT REFERENCES teachers(id),
    student_id INT REFERENCES students(id),
    staff_id INT REFERENCES staff(id),
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Оценки
CREATE TABLE IF NOT EXISTS grades (
    id SERIAL PRIMARY KEY,
    student_id INT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    subject_id INT NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
    grade INT NOT NULL CHECK (grade BETWEEN 2 AND 5),
    grade_date DATE NOT NULL DEFAULT CURRENT_DATE,
    teacher_id INT REFERENCES teachers(id),
    comment TEXT,
    UNIQUE (student_id, subject_id, grade_date)
);

-- Посещаемость
CREATE TABLE IF NOT EXISTS attendance (
    id SERIAL PRIMARY KEY,
    student_id INT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    lesson_id INT NOT NULL REFERENCES lessons(id) ON DELETE CASCADE,
    status VARCHAR(16) NOT NULL CHECK (status IN ('Присутствовал', 'Отсутствовал', 'Опоздал', 'Нет по уважительной причине')),
    note TEXT,
    UNIQUE (student_id, lesson_id)
);

-- Журнал аудит
CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    event_time TIMESTAMPTZ NOT NULL DEFAULT now(),
    username VARCHAR(64) NOT NULL,
    client_ip VARCHAR(45) NOT NULL,
    operation_type VARCHAR(16) NOT NULL CHECK (operation_type IN (
        'SELECT','INSERT','UPDATE','DELETE','DROP','ALTER','CREATE','TRUNCATE'
    )),
    query_text TEXT,
    table_name TEXT,
    record_id INT,
    old_data JSONB,
    new_data JSONB,
    risk_score INT DEFAULT 0,
    is_blocked BOOLEAN DEFAULT FALSE,
    incident_type VARCHAR(64),
    prev_hash VARCHAR(64) NOT NULL,
    integrity_hmac VARCHAR(64) NOT NULL
);

INSERT INTO subjects (id, name, code, description) VALUES
    (1, 'Основы информационной безопасности', 'IB101', 'Базовый курс ИБ'),
    (2, 'Криптография', 'CR201', 'Симметричные и асимметричные шифры'),
    (3, 'Программирование', 'PR101', 'Основы программирования'),
    (4, 'Математический анализ', 'MA101', 'Дифференциальное и интегральное исчисление')
ON CONFLICT (id) DO NOTHING;

INSERT INTO departments (id, name, code, confidentiality_level) VALUES
    (1, 'Управление информационной безопасности', 'CISO', 3),
    (2, 'Кафедра кибербезопасности', 'KIB', 2),
    (3, 'Кафедра прикладной математики', 'KPM', 2)
ON CONFLICT (id) DO NOTHING;

INSERT INTO roles (id, code, name, description) VALUES
    (1, 'admin', 'Администратор', 'Полный доступ'),
    (2, 'security_officer', 'Офицер ИБ', 'Настройка ИБ и аудит'),
    (3, 'teacher', 'Преподаватель', 'Свои студенты, своё расписание'),
    (4, 'student', 'Студент', 'Только свои данные')
ON CONFLICT (id) DO NOTHING;

INSERT INTO positions (id, title, description) VALUES
    (1, 'Профессор', 'Высшая должность'),
    (2, 'Преподаватель', 'Базовая должность'),
    (3, 'Администратор БД', 'Администрирование СУБД'),
    (4, 'Офицер информационной безопасности', 'Обеспечение ИБ')
ON CONFLICT (id) DO NOTHING;

INSERT INTO classrooms (id, number, building, capacity) VALUES
    (1, '101', 'Корпус А', 30),
    (2, '202', 'Корпус Б', 25),
    (3, '303', 'Корпус В', 40)
ON CONFLICT (id) DO NOTHING;

INSERT INTO groups (id, name, department_id, year) VALUES
    (1, 'БИБ-21', 2, 2021),
    (2, 'БИБ-22', 2, 2022),
    (3, 'ПМ-21', 3, 2021)
ON CONFLICT (id) DO NOTHING;

SELECT setval('subjects_id_seq', (SELECT COALESCE(MAX(id), 1) FROM subjects));
SELECT setval('departments_id_seq', (SELECT COALESCE(MAX(id), 1) FROM departments));
SELECT setval('roles_id_seq', (SELECT COALESCE(MAX(id), 1) FROM roles));
SELECT setval('positions_id_seq', (SELECT COALESCE(MAX(id), 1) FROM positions));
SELECT setval('classrooms_id_seq', (SELECT COALESCE(MAX(id), 1) FROM classrooms));
SELECT setval('groups_id_seq', (SELECT COALESCE(MAX(id), 1) FROM groups));