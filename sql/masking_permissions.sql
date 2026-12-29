REVOKE ALL PRIVILEGES ON TABLE students, teachers, staff
FROM db_security_officer, db_teacher, db_student;

-- Удаляем ранее выданные права на отдельные безопасные столбцы.
REVOKE SELECT (id, last_name, first_name, middle_name, group_id, department_id)
ON students FROM db_teacher, db_student;
REVOKE SELECT (id, last_name, first_name, middle_name, department_id, position_id)
ON teachers FROM db_teacher;

GRANT SELECT ON students_masked, teachers_masked, staff_masked
TO db_security_officer, db_teacher, db_student, db_admin;

-- Убираем возможность расшифровки у всех прикладных ролей, кроме администратора
REVOKE ALL ON FUNCTION decrypt_sensitive_value(text)
FROM PUBLIC, db_security_officer, db_teacher, db_student;
GRANT EXECUTE ON FUNCTION decrypt_sensitive_value(text) TO db_admin;

GRANT EXECUTE ON FUNCTION mask_phone(text),
    mask_email(text),
    mask_passport(text),
    mask_card(text),
    mask_salary(text),
    mask_inn_snils(text)
TO db_admin, db_security_officer, db_teacher, db_student, db_crypto_owner;
