-- Запрет прямого доступа к исходным таблицам ПДн
REVOKE ALL ON students, teachers, employees FROM db_auditor, db_reference_admin;

-- SELECT на маскированные представления
GRANT SELECT ON students_masked, teachers_masked, employees_masked
TO db_auditor, db_security_admin;

-- decrypt_sensitive_value
REVOKE ALL ON FUNCTION decrypt_sensitive_value(TEXT) FROM PUBLIC, db_auditor, db_security_admin, db_reference_admin;
GRANT EXECUTE ON FUNCTION decrypt_sensitive_value(TEXT) TO db_crypto_owner;
GRANT EXECUTE ON FUNCTION decrypt_sensitive_value(TEXT) TO db_operator;

-- расшифровать + замаскировать
GRANT EXECUTE ON FUNCTION mask_passport_encrypted(TEXT) TO db_auditor, db_security_admin, db_crypto_owner;
GRANT EXECUTE ON FUNCTION mask_salary_encrypted(TEXT) TO db_auditor, db_security_admin, db_crypto_owner;

-- mask_* (без шифрования)
GRANT EXECUTE ON FUNCTION mask_phone(TEXT), mask_email(TEXT) TO db_auditor, db_security_admin, db_crypto_owner;
GRANT EXECUTE ON FUNCTION mask_passport(TEXT), mask_salary(TEXT) TO db_crypto_owner;
