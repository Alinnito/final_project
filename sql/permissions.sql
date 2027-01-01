-- Права доступа, RLS и политики
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO db_auditor, db_security_admin, db_operator, db_reference_admin', current_database());
END;
$$;

-- Отзыв публичных прав и USAGE на схему
REVOKE ALL ON ALL TABLES    IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO db_auditor, db_security_admin, db_operator, db_reference_admin, db_crypto_owner;

-- SELECT на справочники
GRANT SELECT ON departments, positions, roles, education_forms, education_levels, specialties, groups
    TO db_auditor, db_security_admin, db_reference_admin, db_operator;

-- Пользователи (users)
GRANT SELECT (id, username, role_id, is_active, created_at,
              teacher_id, student_id, employee_id) ON users TO db_security_admin;
GRANT SELECT (id, username, role_id, is_active, created_at) ON users TO db_auditor;
GRANT INSERT, UPDATE (is_active, role_id) ON users TO db_security_admin;
GRANT USAGE, SELECT ON SEQUENCE users_id_seq TO db_security_admin;

-- Журнал аудита и сессии
GRANT SELECT ON audit_logs, user_sessions TO db_auditor, db_security_admin;
GRANT SELECT ON audit_logs TO db_reference_admin;
GRANT SELECT ON audit_logs TO db_operator;
GRANT SELECT ON audit_logs TO db_crypto_owner;

GRANT INSERT ON audit_logs TO db_crypto_owner;
GRANT USAGE, SELECT ON SEQUENCE audit_logs_id_seq TO db_crypto_owner;

-- Справочники: CRUD у db_reference_admin
GRANT INSERT, UPDATE, DELETE ON education_forms, education_levels, specialties, groups, departments, positions
    TO db_reference_admin;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO db_reference_admin;

-- Функции управления паролями
GRANT EXECUTE ON FUNCTION update_own_password(TEXT), get_own_password_hash()
    TO db_auditor, db_security_admin, db_operator, db_reference_admin;
GRANT EXECUTE ON FUNCTION update_any_password(TEXT, TEXT) TO db_security_admin;

-- Для работы с ПДн в своём подразделении (оператор)
GRANT SELECT, INSERT, UPDATE ON students, teachers, employees TO db_operator;
GRANT USAGE, SELECT ON SEQUENCE students_id_seq, teachers_id_seq, employees_id_seq TO db_operator;

-- Включение RLS
ALTER TABLE teachers ENABLE ROW LEVEL SECURITY;
ALTER TABLE teachers FORCE ROW LEVEL SECURITY;
ALTER TABLE students ENABLE ROW LEVEL SECURITY;
ALTER TABLE students FORCE ROW LEVEL SECURITY;
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE user_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_sessions FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

-- RLS-политики (users)
DROP POLICY IF EXISTS users_admin ON users;
DROP POLICY IF EXISTS users_security_read ON users;
DROP POLICY IF EXISTS users_auditor_read ON users;
DROP POLICY IF EXISTS users_security_admin ON users;
DROP POLICY IF EXISTS users_security_update ON users;
DROP POLICY IF EXISTS users_security_insert ON users;

CREATE POLICY users_security_admin ON users FOR SELECT TO db_security_admin USING (true);
CREATE POLICY users_security_update ON users FOR UPDATE TO db_security_admin USING (true) WITH CHECK (true);
CREATE POLICY users_security_insert ON users FOR INSERT TO db_security_admin WITH CHECK (true);
CREATE POLICY users_auditor_read ON users FOR SELECT TO db_auditor USING (true);

-- RLS-политики (для оператора по подразделению
DROP POLICY IF EXISTS teachers_operator_dept ON teachers;
DROP POLICY IF EXISTS employees_operator_dept ON employees;
DROP POLICY IF EXISTS students_operator_dept ON students;

CREATE POLICY teachers_operator_dept ON teachers FOR ALL TO db_operator
    USING (department_id = current_setting('app.current_department_id', true)::int)
    WITH CHECK (department_id = current_setting('app.current_department_id', true)::int);

CREATE POLICY employees_operator_dept ON employees FOR ALL TO db_operator
    USING (department_id = current_setting('app.current_department_id', true)::int)
    WITH CHECK (department_id = current_setting('app.current_department_id', true)::int);

CREATE POLICY students_operator_dept ON students FOR ALL TO db_operator
    USING (
        EXISTS (
            SELECT 1 FROM specialties sp
            WHERE sp.id = students.specialty_id
              AND sp.department_id = current_setting('app.current_department_id', true)::int
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1 FROM specialties sp
            WHERE sp.id = students.specialty_id
              AND sp.department_id = current_setting('app.current_department_id', true)::int
        )
    );

-- RLS-политики (user_sessions)
CREATE POLICY sessions_auditor_read ON user_sessions FOR SELECT TO db_auditor USING (true);

-- RLS-политики (audit_logs)
DROP POLICY IF EXISTS audit_security_admin_read ON audit_logs;
DROP POLICY IF EXISTS audit_auditor_read ON audit_logs;

CREATE POLICY audit_security_admin_read ON audit_logs FOR SELECT TO db_security_admin USING (true);
CREATE POLICY audit_auditor_read ON audit_logs FOR SELECT TO db_auditor USING (true);

-- Администратор справочников видит только записи по справочникам
CREATE POLICY audit_reference_admin_read ON audit_logs
    FOR SELECT TO db_reference_admin
    USING (table_name IN ('departments', 'positions',
                          'education_forms', 'education_levels',
                          'specialties', 'groups'));

-- Оператор видит историю только по «людям» своего подразделения
DROP POLICY IF EXISTS audit_operator_read ON audit_logs;
CREATE POLICY audit_operator_read ON audit_logs
    FOR SELECT TO db_operator
    USING (
        table_name IN ('students', 'teachers', 'employees')
        AND department_id = current_setting('app.current_department_id', true)::int
    );

-- Права на функции (HMAC и сессии)
DROP POLICY IF EXISTS audit_crypto_owner_select ON audit_logs;
DROP POLICY IF EXISTS audit_crypto_owner_insert ON audit_logs;

CREATE POLICY audit_crypto_owner_select ON audit_logs FOR SELECT TO db_crypto_owner USING (true);
CREATE POLICY audit_crypto_owner_insert ON audit_logs FOR INSERT TO db_crypto_owner WITH CHECK (true);

GRANT EXECUTE ON FUNCTION compute_audit_hmac(TEXT) TO db_security_admin, db_operator, db_auditor, db_reference_admin, db_crypto_owner;

GRANT EXECUTE ON FUNCTION log_user_session_start(INT, INET) TO db_auditor, db_security_admin, db_operator, db_reference_admin;
GRANT EXECUTE ON FUNCTION log_user_session_end(BIGINT) TO db_auditor, db_security_admin, db_operator, db_reference_admin;
