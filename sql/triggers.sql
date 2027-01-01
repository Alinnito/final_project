-- Запрет изменения id (PK)
CREATE OR REPLACE FUNCTION prevent_id_change()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.id <> OLD.id THEN
        RAISE EXCEPTION 'Нельзя изменять первичный ключ id в таблице %', TG_TABLE_NAME;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Функции HMAC-аудита
-- Чтение секрета HMAC из security_secrets
CREATE OR REPLACE FUNCTION get_audit_hmac_secret()
RETURNS TEXT
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT value FROM security_secrets WHERE name = 'audit_hmac_secret';
$$ LANGUAGE sql;

-- Вычисление HMAC-SHA256 для строки данных
CREATE OR REPLACE FUNCTION compute_audit_hmac(p_data text)
RETURNS text
SECURITY DEFINER
SET search_path TO 'public'
AS $$
DECLARE
    v_secret text;
BEGIN
    v_secret := get_audit_hmac_secret();

    IF v_secret IS NULL OR v_secret = '' THEN
        RAISE EXCEPTION
            'Audit HMAC secret is missing or empty';
    END IF;

    RETURN encode(
        hmac(
            convert_to(p_data, 'UTF8'),
            convert_to(v_secret, 'UTF8'),
            'sha256'
        ),
        'hex'
    );
END;
$$ LANGUAGE plpgsql;

-- Пишет запись в audit_logs с HMAC-цепочкой
CREATE OR REPLACE FUNCTION audit_data_change()
RETURNS TRIGGER
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_prev_hash     TEXT;
    v_record_id     BIGINT;
    v_username      TEXT;
    v_data          TEXT;
    v_hmac          TEXT;
    v_department_id INT;
    v_new_data      JSONB;
    v_old_data      JSONB;
BEGIN
    SELECT integrity_hmac INTO v_prev_hash FROM audit_logs ORDER BY id DESC LIMIT 1;
    IF v_prev_hash IS NULL THEN
        v_prev_hash := 'GENESIS';
    END IF;

    SELECT nextval('audit_logs_id_seq') INTO v_record_id;
    v_username := session_user;

    -- department_id для RLS-фильтрации оператора
    IF TG_TABLE_NAME = 'students' THEN
        IF TG_OP = 'DELETE' THEN
            SELECT sp.department_id INTO v_department_id
              FROM specialties sp WHERE sp.id = OLD.specialty_id;
        ELSE
            SELECT sp.department_id INTO v_department_id
              FROM specialties sp WHERE sp.id = NEW.specialty_id;
        END IF;
    ELSIF TG_TABLE_NAME IN ('teachers', 'employees') THEN
        IF TG_OP = 'DELETE' THEN
            v_department_id := OLD.department_id;
        ELSE
            v_department_id := NEW.department_id;
        END IF;
    ELSE
        v_department_id := NULL;
    END IF;

    -- new_data/old_data; для users вырезаем password_hash
    IF TG_OP = 'INSERT' THEN
        v_new_data := to_jsonb(NEW);
        IF TG_TABLE_NAME = 'users' THEN
            v_new_data := v_new_data - 'password_hash';
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        v_old_data := to_jsonb(OLD);
        v_new_data := to_jsonb(NEW);
        IF TG_TABLE_NAME = 'users' THEN
            v_old_data := v_old_data - 'password_hash';
            v_new_data := v_new_data - 'password_hash';
        END IF;
    ELSIF TG_OP = 'DELETE' THEN
        v_old_data := to_jsonb(OLD);
        IF TG_TABLE_NAME = 'users' THEN
            v_old_data := v_old_data - 'password_hash';
        END IF;
    END IF;

    IF TG_OP = 'INSERT' THEN
        v_data := v_record_id::text || '|' || v_prev_hash || '|' || v_username || '|' ||
                  'INSERT' || '|' || '' || '|' || TG_TABLE_NAME || '|' ||
                  NEW.id::text || '|' || '' || '|' || v_new_data::text;
        v_hmac := compute_audit_hmac(v_data);
        INSERT INTO audit_logs (id, username, operation_type,
                                table_name, record_id, new_data, prev_hash, integrity_hmac,
                                department_id)
        VALUES (v_record_id, v_username, 'INSERT',
                TG_TABLE_NAME, NEW.id, v_new_data, v_prev_hash, v_hmac,
                v_department_id);
        RETURN NEW;

    ELSIF TG_OP = 'UPDATE' THEN
        v_data := v_record_id::text || '|' || v_prev_hash || '|' || v_username || '|' ||
                  'UPDATE' || '|' || '' || '|' || TG_TABLE_NAME || '|' ||
                  NEW.id::text || '|' || v_old_data::text || '|' || v_new_data::text;
        v_hmac := compute_audit_hmac(v_data);
        INSERT INTO audit_logs (id, username, operation_type,
                                table_name, record_id, old_data, new_data, prev_hash, integrity_hmac,
                                department_id)
        VALUES (v_record_id, v_username, 'UPDATE',
                TG_TABLE_NAME, NEW.id, v_old_data, v_new_data, v_prev_hash, v_hmac,
                v_department_id);
        RETURN NEW;

    ELSIF TG_OP = 'DELETE' THEN
        v_data := v_record_id::text || '|' || v_prev_hash || '|' || v_username || '|' ||
                  'DELETE' || '|' || '' || '|' || TG_TABLE_NAME || '|' ||
                  OLD.id::text || '|' || v_old_data::text || '|' || '';
        v_hmac := compute_audit_hmac(v_data);
        INSERT INTO audit_logs (id, username, operation_type,
                                table_name, record_id, old_data, prev_hash, integrity_hmac,
                                department_id)
        VALUES (v_record_id, v_username, 'DELETE',
                TG_TABLE_NAME, OLD.id, v_old_data, v_prev_hash, v_hmac,
                v_department_id);
        RETURN OLD;
    END IF;

    RETURN NULL;
END;
$$ LANGUAGE plpgsql;
ALTER FUNCTION audit_data_change() OWNER TO db_crypto_owner;

-- Смена только своего пароля
CREATE OR REPLACE FUNCTION update_own_password(p_new_hash TEXT)
RETURNS BOOLEAN
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_username TEXT;
    v_count INT;
BEGIN
    v_username := current_setting('app.current_username', true);
    IF v_username IS NULL OR v_username = '' THEN
        RAISE EXCEPTION 'app.current_username не установлен';
    END IF;

    UPDATE users SET password_hash = p_new_hash WHERE username = v_username;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count > 0;
END;
$$ LANGUAGE plpgsql;

-- Сброс паролей другим
CREATE OR REPLACE FUNCTION update_any_password(p_username TEXT, p_new_hash TEXT)
RETURNS BOOLEAN
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_count INT;
BEGIN
    UPDATE users SET password_hash = p_new_hash WHERE username = p_username;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count > 0;
END;
$$ LANGUAGE plpgsql;

-- Возвращает Argon2id-хеш пароля текущего пользователя
CREATE OR REPLACE FUNCTION get_own_password_hash()
RETURNS TEXT
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT password_hash FROM users
    WHERE username = current_setting('app.current_username', true)
      AND is_active = TRUE;
$$ LANGUAGE sql;

-- Шифрование чувствительных полей (pgcrypto, AES-256)
GRANT USAGE ON SCHEMA public TO db_crypto_owner;
GRANT SELECT ON TABLE security_secrets TO db_crypto_owner;
GRANT EXECUTE ON FUNCTION pgp_sym_encrypt(text, text, text) TO db_crypto_owner;
GRANT EXECUTE ON FUNCTION pgp_sym_decrypt(bytea, text, text) TO db_crypto_owner;

-- Шифрование (Входное значение должно быть открытым текстом)
CREATE OR REPLACE FUNCTION encrypt_sensitive_value(p_plaintext text)
RETURNS text
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_key text;
BEGIN
    IF p_plaintext IS NULL THEN
        RETURN NULL;
    END IF;

    IF pg_catalog.left(p_plaintext, 4) = 'pgp:' THEN
        RAISE EXCEPTION 'Передавайте открытый текст: значение уже имеет префикс pgp:';
    END IF;

    SELECT s.value
      INTO STRICT v_key
      FROM security_secrets AS s
     WHERE s.name = 'data_encryption_key';

    RETURN 'pgp:' || pg_catalog.encode(
        pgp_sym_encrypt(p_plaintext, v_key, 'cipher-algo=aes256'),
        'base64'
    );
END;
$$ LANGUAGE plpgsql;

-- Дешифрование
CREATE OR REPLACE FUNCTION decrypt_sensitive_value(p_ciphertext text)
RETURNS text
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_key text;
BEGIN
    IF p_ciphertext IS NULL THEN
        RETURN NULL;
    END IF;

    IF pg_catalog.left(p_ciphertext, 4) <> 'pgp:' THEN
        RAISE EXCEPTION 'Неизвестный формат шифротекста';
    END IF;

    SELECT s.value
      INTO STRICT v_key
      FROM security_secrets AS s
     WHERE s.name = 'data_encryption_key';

    RETURN pgp_sym_decrypt(
        pg_catalog.decode(pg_catalog.substr(p_ciphertext, 5), 'base64'),
        v_key
    );
END;
$$ LANGUAGE plpgsql;

-- Функции-триггеры шифрования чувствительных полей
-- BEFORE-триггер студентов: шифруются паспорт и стипендия.
CREATE OR REPLACE FUNCTION encrypt_students_sensitive_fields()
RETURNS trigger
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.passport_encrypted := encrypt_sensitive_value(NEW.passport_encrypted);
        NEW.scholarship_encrypted := encrypt_sensitive_value(NEW.scholarship_encrypted);
    ELSE
        IF NEW.passport_encrypted IS DISTINCT FROM OLD.passport_encrypted THEN
            NEW.passport_encrypted := encrypt_sensitive_value(NEW.passport_encrypted);
        END IF;
        IF NEW.scholarship_encrypted IS DISTINCT FROM OLD.scholarship_encrypted THEN
            NEW.scholarship_encrypted := encrypt_sensitive_value(NEW.scholarship_encrypted);
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- BEFORE-триггер преподавателей: шифруются паспорт и зарплата.
CREATE OR REPLACE FUNCTION encrypt_teachers_sensitive_fields()
RETURNS trigger
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.passport_encrypted := encrypt_sensitive_value(NEW.passport_encrypted);
        NEW.salary_encrypted := encrypt_sensitive_value(NEW.salary_encrypted);
    ELSE
        IF NEW.passport_encrypted IS DISTINCT FROM OLD.passport_encrypted THEN
            NEW.passport_encrypted := encrypt_sensitive_value(NEW.passport_encrypted);
        END IF;
        IF NEW.salary_encrypted IS DISTINCT FROM OLD.salary_encrypted THEN
            NEW.salary_encrypted := encrypt_sensitive_value(NEW.salary_encrypted);
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- BEFORE-триггер сотрудников: шифруются паспорт и зарплата.
CREATE OR REPLACE FUNCTION encrypt_employees_sensitive_fields()
RETURNS trigger
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.passport_encrypted := encrypt_sensitive_value(NEW.passport_encrypted);
        NEW.salary_encrypted := encrypt_sensitive_value(NEW.salary_encrypted);
    ELSE
        IF NEW.passport_encrypted IS DISTINCT FROM OLD.passport_encrypted THEN
            NEW.passport_encrypted := encrypt_sensitive_value(NEW.passport_encrypted);
        END IF;
        IF NEW.salary_encrypted IS DISTINCT FROM OLD.salary_encrypted THEN
            NEW.salary_encrypted := encrypt_sensitive_value(NEW.salary_encrypted);
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Валидация password_hash: только Argon2id-хеш
CREATE OR REPLACE FUNCTION validate_password_hash()
RETURNS TRIGGER
AS $$
BEGIN
    -- password_hash должен быть Argon2id-хешем
    IF NEW.password_hash IS NULL
       OR NEW.password_hash !~ '^\$argon2id\$' THEN
        RAISE EXCEPTION
            'password_hash должен быть Argon2id-хешем (начинается с $argon2id$). ';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Вход: создаёт запись сессии, возвращает её id
CREATE OR REPLACE FUNCTION log_user_session_start(p_user_id INT, p_ip INET)
RETURNS BIGINT
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_id BIGINT;
BEGIN
    INSERT INTO user_sessions (user_id, ip_address, is_active)
    VALUES (p_user_id, p_ip, TRUE)
    RETURNING id INTO v_id;
    RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- Выход: закрывает сессию
CREATE OR REPLACE FUNCTION log_user_session_end(p_session_id BIGINT)
RETURNS BOOLEAN
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_count INT;
BEGIN
    UPDATE user_sessions
       SET ended_at = now(),
           is_active = FALSE
     WHERE id = p_session_id
       AND is_active = TRUE;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count > 0;
END;
$$ LANGUAGE plpgsql;

-- Проверка: если у студента назначена группа, её специальность должна совпадать со специальностью студента
CREATE OR REPLACE FUNCTION check_student_group_specialty()
RETURNS trigger
SET search_path = public
AS $$
DECLARE
    v_group_spec INT;
BEGIN
    IF NEW.group_id IS NOT NULL THEN
        SELECT g.specialty_id INTO v_group_spec
        FROM groups g
        WHERE g.id = NEW.group_id;

        IF v_group_spec IS NOT NULL AND NEW.specialty_id <> v_group_spec THEN
            RAISE EXCEPTION
                'Специальность студента (id=%) не совпадает со специальностью группы (id=%)',
                NEW.specialty_id, v_group_spec;
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Проверка: нельзя сменить специальность группы, если в ней есть студенты другой специальности
CREATE OR REPLACE FUNCTION check_group_specialty_change()
RETURNS trigger
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_count INT;
BEGIN
    IF NEW.specialty_id <> OLD.specialty_id THEN
        SELECT COUNT(*) INTO v_count
        FROM students
        WHERE group_id = NEW.id
          AND specialty_id <> NEW.specialty_id;
        IF v_count > 0 THEN
            RAISE EXCEPTION
                'Нельзя изменить специальность группы: в ней % студент(ов) с другой специальностью',
                v_count;
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Владельцем функций становится NOLOGIN-роль с доступом к ключу
ALTER FUNCTION encrypt_sensitive_value(text) OWNER TO db_crypto_owner;
ALTER FUNCTION decrypt_sensitive_value(text) OWNER TO db_crypto_owner;
ALTER FUNCTION encrypt_students_sensitive_fields() OWNER TO db_crypto_owner;
ALTER FUNCTION encrypt_teachers_sensitive_fields() OWNER TO db_crypto_owner;
ALTER FUNCTION encrypt_employees_sensitive_fields() OWNER TO db_crypto_owner;
ALTER FUNCTION get_audit_hmac_secret() OWNER TO db_crypto_owner;
ALTER FUNCTION compute_audit_hmac(text) OWNER TO db_crypto_owner;
ALTER FUNCTION audit_data_change() OWNER TO db_crypto_owner;
ALTER FUNCTION check_group_specialty_change() OWNER TO db_crypto_owner;

REVOKE CREATE ON SCHEMA public FROM db_crypto_owner;

-- Не выдаём публичный доступ к криптографическим функциям.
REVOKE ALL ON FUNCTION encrypt_sensitive_value(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION decrypt_sensitive_value(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION encrypt_students_sensitive_fields() FROM PUBLIC;
REVOKE ALL ON FUNCTION encrypt_teachers_sensitive_fields() FROM PUBLIC;
REVOKE ALL ON FUNCTION encrypt_employees_sensitive_fields() FROM PUBLIC;
REVOKE ALL ON FUNCTION get_audit_hmac_secret() FROM PUBLIC;
REVOKE ALL ON FUNCTION check_group_specialty_change() FROM PUBLIC;
REVOKE ALL ON FUNCTION log_user_session_start(INT, INET) FROM PUBLIC;
REVOKE ALL ON FUNCTION log_user_session_end(BIGINT)    FROM PUBLIC;

-- Аудит-триггеры
DROP TRIGGER IF EXISTS trg_teachers_audit ON teachers;
CREATE TRIGGER trg_teachers_audit
AFTER INSERT OR UPDATE OR DELETE ON teachers
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_students_audit ON students;
CREATE TRIGGER trg_students_audit
AFTER INSERT OR UPDATE OR DELETE ON students
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_users_audit ON users;
CREATE TRIGGER trg_users_audit
AFTER INSERT OR UPDATE OR DELETE ON users
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_roles_audit ON roles;
CREATE TRIGGER trg_roles_audit AFTER INSERT OR UPDATE OR DELETE ON roles
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_departments_audit ON departments;
CREATE TRIGGER trg_departments_audit AFTER INSERT OR UPDATE OR DELETE ON departments
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_positions_audit ON positions;
CREATE TRIGGER trg_positions_audit AFTER INSERT OR UPDATE OR DELETE ON positions
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_employees_audit ON employees;
CREATE TRIGGER trg_employees_audit AFTER INSERT OR UPDATE OR DELETE ON employees
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_education_forms_audit ON education_forms;
CREATE TRIGGER trg_education_forms_audit AFTER INSERT OR UPDATE OR DELETE ON education_forms
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_education_levels_audit ON education_levels;
CREATE TRIGGER trg_education_levels_audit AFTER INSERT OR UPDATE OR DELETE ON education_levels
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_specialties_audit ON specialties;
CREATE TRIGGER trg_specialties_audit AFTER INSERT OR UPDATE OR DELETE ON specialties
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_groups_audit ON groups;
CREATE TRIGGER trg_groups_audit AFTER INSERT OR UPDATE OR DELETE ON groups
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

-- Триггеры запрета обновления id (PK)
DROP TRIGGER IF EXISTS trg_teachers_prevent_id ON teachers;
CREATE TRIGGER trg_teachers_prevent_id BEFORE UPDATE ON teachers
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_students_prevent_id ON students;
CREATE TRIGGER trg_students_prevent_id BEFORE UPDATE ON students
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_users_prevent_id ON users;
CREATE TRIGGER trg_users_prevent_id BEFORE UPDATE ON users
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_roles_prevent_id ON roles;
CREATE TRIGGER trg_roles_prevent_id BEFORE UPDATE ON roles
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_departments_prevent_id ON departments;
CREATE TRIGGER trg_departments_prevent_id BEFORE UPDATE ON departments
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_positions_prevent_id ON positions;
CREATE TRIGGER trg_positions_prevent_id BEFORE UPDATE ON positions
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_employees_prevent_id ON employees;
CREATE TRIGGER trg_employees_prevent_id BEFORE UPDATE ON employees
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_education_forms_prevent_id ON education_forms;
CREATE TRIGGER trg_education_forms_prevent_id BEFORE UPDATE ON education_forms
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_education_levels_prevent_id ON education_levels;
CREATE TRIGGER trg_education_levels_prevent_id BEFORE UPDATE ON education_levels
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_specialties_prevent_id ON specialties;
CREATE TRIGGER trg_specialties_prevent_id BEFORE UPDATE ON specialties
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_groups_prevent_id ON groups;
CREATE TRIGGER trg_groups_prevent_id BEFORE UPDATE ON groups
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

-- Триггеры шифрования чувствительных полей
DROP TRIGGER IF EXISTS trg_students_encrypt_sensitive ON students;
CREATE TRIGGER trg_students_encrypt_sensitive
BEFORE INSERT OR UPDATE OF passport_encrypted, scholarship_encrypted
ON students
FOR EACH ROW
EXECUTE FUNCTION encrypt_students_sensitive_fields();

DROP TRIGGER IF EXISTS trg_teachers_encrypt_sensitive ON teachers;
CREATE TRIGGER trg_teachers_encrypt_sensitive
BEFORE INSERT OR UPDATE OF passport_encrypted, salary_encrypted
ON teachers
FOR EACH ROW
EXECUTE FUNCTION encrypt_teachers_sensitive_fields();

DROP TRIGGER IF EXISTS trg_employees_encrypt_sensitive ON employees;
CREATE TRIGGER trg_employees_encrypt_sensitive
BEFORE INSERT OR UPDATE OF passport_encrypted, salary_encrypted
ON employees
FOR EACH ROW
EXECUTE FUNCTION encrypt_employees_sensitive_fields();

-- Триггер валидации password_hash
DROP TRIGGER IF EXISTS trg_users_validate_password_hash ON users;
CREATE TRIGGER trg_users_validate_password_hash
BEFORE INSERT OR UPDATE OF password_hash ON users
FOR EACH ROW
EXECUTE FUNCTION validate_password_hash();

-- Триггеры проверки целостности данных
DROP TRIGGER IF EXISTS trg_students_check_group_specialty ON students;
CREATE TRIGGER trg_students_check_group_specialty
BEFORE INSERT OR UPDATE OF group_id, specialty_id ON students
FOR EACH ROW
EXECUTE FUNCTION check_student_group_specialty();

DROP TRIGGER IF EXISTS trg_groups_check_specialty_change ON groups;
CREATE TRIGGER trg_groups_check_specialty_change
BEFORE UPDATE OF specialty_id ON groups
FOR EACH ROW
EXECUTE FUNCTION check_group_specialty_change();