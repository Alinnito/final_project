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
    title VARCHAR(128) NOT NULL UNIQUE,
    description TEXT
);

-- Форма обучения
CREATE TABLE IF NOT EXISTS education_forms (
    id SERIAL PRIMARY KEY,
    title VARCHAR(128) NOT NULL UNIQUE,
    description TEXT
);

-- Уровни образования
CREATE TABLE IF NOT EXISTS education_levels (
    id SERIAL PRIMARY KEY,
    title VARCHAR(128) NOT NULL UNIQUE,
    description TEXT
);

-- Специальности и направления
CREATE TABLE IF NOT EXISTS specialties (
    id SERIAL PRIMARY KEY,
    title VARCHAR(128) NOT NULL,
    code VARCHAR(128) NOT NULL UNIQUE,
    id_education_levels INT NOT NULL REFERENCES education_levels(id),
    department_id INT NOT NULL REFERENCES departments(id),
    description TEXT
);

-- Преподаватели
CREATE TABLE IF NOT EXISTS teachers (
    id SERIAL PRIMARY KEY,
    last_name VARCHAR(64) NOT NULL,
    first_name VARCHAR(64) NOT NULL,
    middle_name VARCHAR(64),
    passport_encrypted TEXT NOT NULL,
    phone VARCHAR(32) NOT NULL,
    email VARCHAR(64) NOT NULL UNIQUE,
    birth_date DATE NOT NULL,
    salary_encrypted TEXT NOT NULL,
    department_id INT NOT NULL REFERENCES departments(id),
    position_id INT NOT NULL REFERENCES positions(id),
    academic_degree VARCHAR(100),
    academic_title VARCHAR(100),
    specialization VARCHAR(150),
    employment_type VARCHAR(50),
    hire_date DATE NOT NULL DEFAULT CURRENT_DATE,
    dismissal_date DATE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_dismissal_after_hire
        CHECK (dismissal_date IS NULL OR dismissal_date >= hire_date)
);

-- Группы
CREATE TABLE IF NOT EXISTS groups (
    id SERIAL PRIMARY KEY,
    name VARCHAR(32) NOT NULL UNIQUE,
    specialty_id INT NOT NULL REFERENCES specialties(id),
    admission_year INT NOT NULL,
    graduation_year INT,
    curator_teacher_id INT REFERENCES teachers(id)
);

-- Студенты
CREATE TABLE IF NOT EXISTS students (
    id SERIAL PRIMARY KEY,
    last_name VARCHAR(64) NOT NULL,
    first_name VARCHAR(64) NOT NULL,
    middle_name VARCHAR(64),
    group_id INT REFERENCES groups(id),
    specialty_id INT NOT NULL REFERENCES specialties(id),
    passport_encrypted TEXT NOT NULL,
    phone VARCHAR(32) NOT NULL,
    email VARCHAR(64) NOT NULL UNIQUE,
    birth_date DATE NOT NULL,
    scholarship_encrypted TEXT,
    enrollment_date DATE NOT NULL DEFAULT CURRENT_DATE,
    graduation_date DATE,
    id_education_form INT REFERENCES education_forms(id),
    CHECK (graduation_date IS NULL OR graduation_date >= enrollment_date)
);

-- Сотрудники
CREATE TABLE IF NOT EXISTS employees (
    id SERIAL PRIMARY KEY,
    last_name VARCHAR(64) NOT NULL,
    first_name VARCHAR(64) NOT NULL,
    middle_name VARCHAR(64),
    passport_encrypted TEXT NOT NULL,
    phone VARCHAR(32),
    email VARCHAR(64) NOT NULL UNIQUE,
    birth_date DATE NOT NULL,
    salary_encrypted TEXT,
    position_id INT NOT NULL REFERENCES positions(id),
    department_id INT NOT NULL REFERENCES departments(id),
    hire_date DATE NOT NULL DEFAULT CURRENT_DATE,
    dismissal_date DATE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (dismissal_date IS NULL OR dismissal_date >= hire_date)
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
    teacher_id INT UNIQUE REFERENCES teachers(id),
    student_id INT UNIQUE REFERENCES students(id),
    employee_id INT UNIQUE REFERENCES employees(id),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (num_nonnulls(teacher_id, student_id, employee_id) <= 1)
);

-- Сессии пользователей
CREATE TABLE IF NOT EXISTS user_sessions (
    id BIGSERIAL PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip_address INET NOT NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at TIMESTAMPTZ,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    CHECK (ended_at IS NULL OR ended_at >= started_at)
);

-- Журнал аудит
CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    event_time TIMESTAMPTZ NOT NULL DEFAULT now(),
    username VARCHAR(64) NOT NULL,
    operation_type VARCHAR(16) NOT NULL CHECK (operation_type IN (
        'SELECT','INSERT','UPDATE','DELETE','DROP','ALTER','CREATE','TRUNCATE'
    )),
    query_text TEXT,
    table_name TEXT,
    record_id INT,
    old_data JSONB,
    new_data JSONB,
    prev_hash VARCHAR(64) NOT NULL,
    integrity_hmac VARCHAR(64) NOT NULL,
    department_id  INT
);
