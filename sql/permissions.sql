-- Права доступа, RLS и политики (после init_postgres.sql, roles.sql и triggers.sql)
DO $$ BEGIN
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO db_admin, db_security_officer, db_teacher, db_student', current_database());
END $$;

GRANT USAGE ON SCHEMA public TO db_admin, db_security_officer, db_teacher, db_student;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO db_admin;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO db_admin;

-- Ключ шифрования недоступен прикладным ролям напрямую
REVOKE ALL ON TABLE security_secrets FROM PUBLIC, db_admin,
    db_security_officer, db_teacher, db_student;
REVOKE ALL ON FUNCTION encrypt_sensitive_value(TEXT) FROM PUBLIC,
    db_admin, db_security_officer, db_teacher, db_student;
REVOKE ALL ON FUNCTION decrypt_sensitive_value(TEXT) FROM PUBLIC,
    db_teacher, db_student;
GRANT EXECUTE ON FUNCTION decrypt_sensitive_value(TEXT)
    TO db_admin, db_security_officer;

GRANT SELECT ON departments, teachers, students, positions,
    classrooms, subjects, lessons, roles TO db_security_officer;
GRANT SELECT (id, username, role_id, teacher_id, student_id, staff_id, is_active, created_at)
    ON users TO db_security_officer;
GRANT SELECT ON audit_logs TO db_security_officer;
GRANT INSERT ON audit_logs TO db_security_officer;
GRANT USAGE, SELECT ON SEQUENCE audit_logs_id_seq TO db_security_officer;
GRANT SELECT ON grades, attendance, staff TO db_security_officer;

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
GRANT EXECUTE ON FUNCTION update_any_password(TEXT, TEXT) TO db_admin;

-- Включение RLS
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

-- Политики построчного доступа
DROP POLICY IF EXISTS teach_admin_all ON teachers;
CREATE POLICY teach_admin_all ON teachers FOR ALL TO db_admin USING (true);
DROP POLICY IF EXISTS teach_sec_all ON teachers;
CREATE POLICY teach_sec_all ON teachers FOR SELECT TO db_security_officer USING (true);
DROP POLICY IF EXISTS teach_teacher_dept ON teachers;
CREATE POLICY teach_teacher_dept ON teachers FOR SELECT TO db_teacher USING (department_id = NULLIF(current_setting('app.current_department_id', true), '')::int);
DROP POLICY IF EXISTS teach_student_deny ON teachers;
CREATE POLICY teach_student_deny ON teachers FOR SELECT TO db_student USING (false);
DROP POLICY IF EXISTS stud_admin_all ON students;
CREATE POLICY stud_admin_all ON students FOR ALL TO db_admin USING (true);
DROP POLICY IF EXISTS stud_sec_all ON students;
CREATE POLICY stud_sec_all ON students FOR SELECT TO db_security_officer USING (true);
DROP POLICY IF EXISTS stud_teacher_dept ON students;
CREATE POLICY stud_teacher_dept ON students FOR SELECT TO db_teacher USING (department_id = NULLIF(current_setting('app.current_department_id', true), '')::int);
DROP POLICY IF EXISTS stud_student_own ON students;
CREATE POLICY stud_student_own ON students FOR SELECT TO db_student USING (id = NULLIF(current_setting('app.current_student_id', true), '')::int);
DROP POLICY IF EXISTS users_admin_all ON users;
CREATE POLICY users_admin_all ON users FOR ALL TO db_admin USING (true);
DROP POLICY IF EXISTS users_sec_all ON users;
CREATE POLICY users_sec_all ON users FOR SELECT TO db_security_officer USING (true);
DROP POLICY IF EXISTS users_teacher_deny ON users;
CREATE POLICY users_teacher_deny ON users FOR SELECT TO db_teacher USING (false);
DROP POLICY IF EXISTS users_student_deny ON users;
CREATE POLICY users_student_deny ON users FOR SELECT TO db_student USING (false);
DROP POLICY IF EXISTS audit_admin_all ON audit_logs;
CREATE POLICY audit_admin_all ON audit_logs FOR ALL TO db_admin USING (true);
DROP POLICY IF EXISTS audit_sec_all ON audit_logs;
CREATE POLICY audit_sec_all ON audit_logs FOR ALL TO db_security_officer USING (true);
DROP POLICY IF EXISTS audit_teacher_deny ON audit_logs;
CREATE POLICY audit_teacher_deny ON audit_logs FOR SELECT TO db_teacher USING (false);
DROP POLICY IF EXISTS audit_teacher_insert ON audit_logs;
CREATE POLICY audit_teacher_insert ON audit_logs FOR INSERT TO db_teacher WITH CHECK (true);
DROP POLICY IF EXISTS audit_student_deny ON audit_logs;
CREATE POLICY audit_student_deny ON audit_logs FOR SELECT TO db_student USING (false);
DROP POLICY IF EXISTS audit_student_insert ON audit_logs;
CREATE POLICY audit_student_insert ON audit_logs FOR INSERT TO db_student WITH CHECK (true);
DROP POLICY IF EXISTS grades_admin_all ON grades;
CREATE POLICY grades_admin_all ON grades FOR ALL TO db_admin USING (true);
DROP POLICY IF EXISTS grades_sec_all ON grades;
CREATE POLICY grades_sec_all ON grades FOR SELECT TO db_security_officer USING (true);
DROP POLICY IF EXISTS grades_teacher_dept ON grades;
CREATE POLICY grades_teacher_dept ON grades FOR ALL TO db_teacher USING (student_id IN (SELECT id FROM students WHERE department_id = NULLIF(current_setting('app.current_department_id', true), '')::int));
DROP POLICY IF EXISTS grades_student_own ON grades;
CREATE POLICY grades_student_own ON grades FOR SELECT TO db_student USING (student_id = NULLIF(current_setting('app.current_student_id', true), '')::int);
DROP POLICY IF EXISTS attendance_admin_all ON attendance;
CREATE POLICY attendance_admin_all ON attendance FOR ALL TO db_admin USING (true);
DROP POLICY IF EXISTS attendance_sec_all ON attendance;
CREATE POLICY attendance_sec_all ON attendance FOR SELECT TO db_security_officer USING (true);
DROP POLICY IF EXISTS attendance_teacher_dept ON attendance;
CREATE POLICY attendance_teacher_dept ON attendance FOR ALL TO db_teacher USING (student_id IN (SELECT id FROM students WHERE department_id = NULLIF(current_setting('app.current_department_id', true), '')::int));
DROP POLICY IF EXISTS attendance_student_own ON attendance;
CREATE POLICY attendance_student_own ON attendance FOR SELECT TO db_student USING (student_id = NULLIF(current_setting('app.current_student_id', true), '')::int);
DROP POLICY IF EXISTS staff_admin_all ON staff;
CREATE POLICY staff_admin_all ON staff FOR ALL TO db_admin USING (true);
DROP POLICY IF EXISTS staff_sec_all ON staff;
CREATE POLICY staff_sec_all ON staff FOR SELECT TO db_security_officer USING (true);
DROP POLICY IF EXISTS staff_teacher_deny ON staff;
CREATE POLICY staff_teacher_deny ON staff FOR SELECT TO db_teacher USING (false);
DROP POLICY IF EXISTS staff_student_deny ON staff;
CREATE POLICY staff_student_deny ON staff FOR SELECT TO db_student USING (false);
