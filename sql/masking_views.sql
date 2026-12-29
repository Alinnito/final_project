-- Представления с маскированными персональными данными

GRANT SELECT ON students, teachers, staff TO db_crypto_owner;
GRANT EXECUTE ON FUNCTION decrypt_sensitive_value(text) TO db_crypto_owner;

DROP POLICY IF EXISTS students_masked_view_access ON students;
CREATE POLICY students_masked_view_access ON students
FOR SELECT TO db_crypto_owner
USING (
    CASE session_user
        WHEN 'db_admin' THEN true
        WHEN 'db_security_officer' THEN true
        WHEN 'db_teacher' THEN department_id =
            NULLIF(current_setting('app.current_department_id', true), '')::int
        WHEN 'db_student' THEN id =
            NULLIF(current_setting('app.current_student_id', true), '')::int
        ELSE false
    END
);

DROP POLICY IF EXISTS teachers_masked_view_access ON teachers;
CREATE POLICY teachers_masked_view_access ON teachers
FOR SELECT TO db_crypto_owner
USING (
    CASE session_user
        WHEN 'db_admin' THEN true
        WHEN 'db_security_officer' THEN true
        WHEN 'db_teacher' THEN department_id =
            NULLIF(current_setting('app.current_department_id', true), '')::int
        ELSE false
    END
);

DROP POLICY IF EXISTS staff_masked_view_access ON staff;
CREATE POLICY staff_masked_view_access ON staff
FOR SELECT TO db_crypto_owner
USING (
    CASE session_user
        WHEN 'db_admin' THEN true
        WHEN 'db_security_officer' THEN true
        ELSE false
    END
);

CREATE OR REPLACE VIEW students_masked
WITH (security_barrier = true)
AS
SELECT
    s.id,
    s.last_name,
    s.first_name,
    s.middle_name,
    s.group_id,
    mask_passport(decrypt_sensitive_value(s.passport_encrypted)) AS passport,
    mask_phone(s.phone) AS phone,
    mask_email(s.email) AS email,
    mask_salary(decrypt_sensitive_value(s.scholarship_encrypted)) AS scholarship,
    s.department_id
FROM students AS s;

CREATE OR REPLACE VIEW teachers_masked
WITH (security_barrier = true)
AS
SELECT
    t.id,
    t.last_name,
    t.first_name,
    t.middle_name,
    mask_passport(decrypt_sensitive_value(t.passport_encrypted)) AS passport,
    mask_phone(t.phone) AS phone,
    mask_email(t.email) AS email,
    mask_salary(decrypt_sensitive_value(t.salary_encrypted)) AS salary,
    t.department_id,
    t.position_id,
    t.hire_date,
    t.dismissal_date,
    t.created_at
FROM teachers AS t;

CREATE OR REPLACE VIEW staff_masked
WITH (security_barrier = true)
AS
SELECT
    st.id,
    st.last_name,
    st.first_name,
    st.middle_name,
    st.position_id,
    st.department_id,
    mask_phone(st.phone) AS phone,
    mask_email(st.email) AS email,
    st.hire_date,
    st.dismissal_date,
    st.created_at
FROM staff AS st;

ALTER VIEW students_masked OWNER TO db_crypto_owner;
ALTER VIEW teachers_masked OWNER TO db_crypto_owner;
ALTER VIEW staff_masked OWNER TO db_crypto_owner;
REVOKE CREATE ON SCHEMA public FROM db_crypto_owner;