-- Права владельца представлений
GRANT SELECT ON students, teachers, employees, groups, specialties, education_forms, education_levels, departments TO db_crypto_owner;
GRANT EXECUTE ON FUNCTION decrypt_sensitive_value(TEXT) TO db_crypto_owner;

-- RLS на исходных таблицах
ALTER TABLE students ENABLE ROW LEVEL SECURITY;
ALTER TABLE students FORCE ROW LEVEL SECURITY;
ALTER TABLE teachers ENABLE ROW LEVEL SECURITY;
ALTER TABLE teachers FORCE ROW LEVEL SECURITY;
ALTER TABLE employees ENABLE ROW LEVEL SECURITY;
ALTER TABLE employees FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS students_view_policy ON students;
CREATE POLICY students_view_policy ON students FOR SELECT TO db_crypto_owner
USING (session_user IN ('db_auditor', 'db_security_admin', 'db_operator', 'db_reference_admin'));

DROP POLICY IF EXISTS teachers_view_policy ON teachers;
CREATE POLICY teachers_view_policy ON teachers FOR SELECT TO db_crypto_owner
USING (session_user IN ('db_auditor', 'db_security_admin', 'db_operator', 'db_reference_admin'));

DROP POLICY IF EXISTS employees_view_policy ON employees;
CREATE POLICY employees_view_policy ON employees FOR SELECT TO db_crypto_owner
USING (session_user IN ('db_auditor', 'db_security_admin', 'db_operator', 'db_reference_admin'));

-- Представления с маскированными персональными данными
CREATE OR REPLACE VIEW students_masked WITH (security_barrier = true) AS
SELECT s.id, s.last_name, s.first_name, s.middle_name,
       g.name AS group_name,
       sp.title AS specialty,
       sp.code AS specialty_code,
       d.name AS department,
       ef.title AS education_form,
       mask_passport_encrypted(s.passport_encrypted) AS passport,
       mask_phone(s.phone) AS phone,
       mask_email(s.email) AS email,
       mask_salary_encrypted(s.scholarship_encrypted) AS scholarship,
       s.enrollment_date, s.graduation_date
FROM students s
LEFT JOIN groups g ON g.id = s.group_id
JOIN specialties sp ON sp.id = s.specialty_id
JOIN departments d ON d.id = sp.department_id
LEFT JOIN education_forms ef ON ef.id = s.id_education_form;

CREATE OR REPLACE VIEW teachers_masked WITH (security_barrier = true) AS
SELECT id, last_name, first_name, middle_name,
       mask_passport_encrypted(passport_encrypted) AS passport,
       mask_phone(phone) AS phone,
       mask_email(email) AS email,
       mask_salary_encrypted(salary_encrypted) AS salary,
       department_id, position_id, academic_degree, academic_title, specialization,
       employment_type, hire_date, dismissal_date, created_at
FROM teachers;

CREATE OR REPLACE VIEW employees_masked WITH (security_barrier = true) AS
SELECT id, last_name, first_name, middle_name,
       mask_passport_encrypted(passport_encrypted) AS passport,
       mask_phone(phone) AS phone,
       mask_email(email) AS email,
       mask_salary_encrypted(salary_encrypted) AS salary,
       position_id, department_id, hire_date, dismissal_date, created_at
FROM employees;

-- Владелец представлений и отзыв публичного доступа
ALTER VIEW students_masked  OWNER TO db_crypto_owner;
ALTER VIEW teachers_masked  OWNER TO db_crypto_owner;
ALTER VIEW employees_masked OWNER TO db_crypto_owner;
REVOKE ALL ON students_masked, teachers_masked, employees_masked FROM PUBLIC;
