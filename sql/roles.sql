-- Роли
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'db_admin') THEN CREATE ROLE db_admin LOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'db_security_officer') THEN CREATE ROLE db_security_officer LOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'db_teacher') THEN CREATE ROLE db_teacher LOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'db_student') THEN CREATE ROLE db_student LOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'db_crypto_owner') THEN CREATE ROLE db_crypto_owner NOLOGIN; END IF;
END;
$$;
