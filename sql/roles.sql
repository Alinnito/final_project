-- Создание ролей
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'db_auditor') THEN CREATE ROLE db_auditor LOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'db_security_admin') THEN CREATE ROLE db_security_admin LOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'db_reference_admin') THEN CREATE ROLE db_reference_admin LOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'db_operator') THEN CREATE ROLE db_operator LOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'db_crypto_owner') THEN CREATE ROLE db_crypto_owner NOLOGIN; END IF;
END;
$$;

-- Атрибуты ролей
ALTER ROLE db_auditor NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
ALTER ROLE db_security_admin NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
ALTER ROLE db_reference_admin NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
ALTER ROLE db_operator NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
