-- Запрет изменения id
CREATE OR REPLACE FUNCTION prevent_id_change()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.id <> OLD.id THEN
        RAISE EXCEPTION 'Нельзя изменять первичный ключ id в таблице %', TG_TABLE_NAME;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION get_audit_hmac_secret()
RETURNS TEXT
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT value FROM security_secrets WHERE name = 'audit_hmac_secret';
$$ LANGUAGE sql;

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

CREATE OR REPLACE FUNCTION audit_data_change()
RETURNS TRIGGER
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_prev_hash TEXT;
    v_record_id BIGINT;
    v_username TEXT;
    v_client_ip TEXT;
    v_data TEXT;
    v_hmac TEXT;
BEGIN
    SELECT integrity_hmac INTO v_prev_hash FROM audit_logs ORDER BY id DESC LIMIT 1;
    IF v_prev_hash IS NULL THEN
        v_prev_hash := 'GENESIS';
    END IF;

    SELECT nextval('audit_logs_id_seq') INTO v_record_id;
    v_username := session_user;
    v_client_ip := COALESCE(inet_client_addr()::text, '127.0.0.1');

    IF TG_OP = 'INSERT' THEN
        v_data := v_record_id::text || '|' || v_prev_hash || '|' || v_username || '|' ||
          v_client_ip || '|INSERT|' || '' || '|' || TG_TABLE_NAME || '|' ||
          NEW.id::text || '|' || '' || '|' || to_jsonb(NEW)::text;
        v_hmac := compute_audit_hmac(v_data);
        INSERT INTO audit_logs (id, username, client_ip, operation_type,
                               table_name, record_id, new_data, prev_hash, integrity_hmac)
        VALUES (v_record_id, v_username, v_client_ip, 'INSERT',
                TG_TABLE_NAME, NEW.id, to_jsonb(NEW), v_prev_hash, v_hmac);
        RETURN NEW;
    ELSIF TG_OP = 'UPDATE' THEN
        v_data := v_record_id::text || '|' || v_prev_hash || '|' || v_username || '|' ||
          v_client_ip || '|UPDATE|' || '' || '|' || TG_TABLE_NAME || '|' ||
          NEW.id::text || '|' || to_jsonb(OLD)::text || '|' || to_jsonb(NEW)::text;
        v_hmac := compute_audit_hmac(v_data);
        INSERT INTO audit_logs (id, username, client_ip, operation_type,
                               table_name, record_id, old_data, new_data, prev_hash, integrity_hmac)
        VALUES (v_record_id, v_username, v_client_ip, 'UPDATE',
                TG_TABLE_NAME, NEW.id, to_jsonb(OLD), to_jsonb(NEW), v_prev_hash, v_hmac);
        RETURN NEW;
    ELSIF TG_OP = 'DELETE' THEN
        v_data := v_record_id::text || '|' || v_prev_hash || '|' || v_username || '|' ||
          v_client_ip || '|DELETE|' || '' || '|' || TG_TABLE_NAME || '|' ||
          OLD.id::text || '|' || to_jsonb(OLD)::text || '|' || '' ;
        v_hmac := compute_audit_hmac(v_data);
        INSERT INTO audit_logs (id, username, client_ip, operation_type,
                               table_name, record_id, old_data, prev_hash, integrity_hmac)
        VALUES (v_record_id, v_username, v_client_ip, 'DELETE',
                TG_TABLE_NAME, OLD.id, to_jsonb(OLD), v_prev_hash, v_hmac);
        RETURN OLD;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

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

-- Сброс паролей другим для админа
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

CREATE OR REPLACE FUNCTION get_own_password_hash()
RETURNS TEXT
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT password_hash FROM users
    WHERE username = current_setting('app.current_username', true)
      AND is_active = TRUE;
$$ LANGUAGE sql;

-- Аудит-триггеры
DROP TRIGGER IF EXISTS trg_teachers_audit ON teachers;
CREATE TRIGGER trg_teachers_audit
AFTER INSERT OR UPDATE OR DELETE ON teachers
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_students_audit ON students;
CREATE TRIGGER trg_students_audit
AFTER INSERT OR UPDATE OR DELETE ON students
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_grades_audit ON grades;
CREATE TRIGGER trg_grades_audit
AFTER INSERT OR UPDATE OR DELETE ON grades
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_attendance_audit ON attendance;
CREATE TRIGGER trg_attendance_audit
AFTER INSERT OR UPDATE OR DELETE ON attendance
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

DROP TRIGGER IF EXISTS trg_subjects_audit ON subjects;
CREATE TRIGGER trg_subjects_audit AFTER INSERT OR UPDATE OR DELETE ON subjects
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_classrooms_audit ON classrooms;
CREATE TRIGGER trg_classrooms_audit AFTER INSERT OR UPDATE OR DELETE ON classrooms
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_lessons_audit ON lessons;
CREATE TRIGGER trg_lessons_audit AFTER INSERT OR UPDATE OR DELETE ON lessons
FOR EACH ROW EXECUTE FUNCTION audit_data_change();

DROP TRIGGER IF EXISTS trg_staff_audit ON staff;
CREATE TRIGGER trg_staff_audit AFTER INSERT OR UPDATE OR DELETE ON staff
FOR EACH ROW EXECUTE FUNCTION audit_data_change();


-- Триггеры запрета обновления id
DROP TRIGGER IF EXISTS trg_teachers_prevent_id ON teachers;
CREATE TRIGGER trg_teachers_prevent_id BEFORE UPDATE ON teachers
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_students_prevent_id ON students;
CREATE TRIGGER trg_students_prevent_id BEFORE UPDATE ON students
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_grades_prevent_id ON grades;
CREATE TRIGGER trg_grades_prevent_id BEFORE UPDATE ON grades
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_attendance_prevent_id ON attendance;
CREATE TRIGGER trg_attendance_prevent_id BEFORE UPDATE ON attendance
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

DROP TRIGGER IF EXISTS trg_subjects_prevent_id ON subjects;
CREATE TRIGGER trg_subjects_prevent_id BEFORE UPDATE ON subjects
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_classrooms_prevent_id ON classrooms;
CREATE TRIGGER trg_classrooms_prevent_id BEFORE UPDATE ON classrooms
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_lessons_prevent_id ON lessons;
CREATE TRIGGER trg_lessons_prevent_id BEFORE UPDATE ON lessons
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

DROP TRIGGER IF EXISTS trg_staff_prevent_id ON staff;
CREATE TRIGGER trg_staff_prevent_id BEFORE UPDATE ON staff
FOR EACH ROW EXECUTE FUNCTION prevent_id_change();

-- Шифрование чувствительных полей (pgcrypto)
-- Отдельная NOLOGIN-роль-владелец SECURITY DEFINER функций
GRANT USAGE ON SCHEMA public TO db_crypto_owner;
GRANT SELECT ON TABLE security_secrets TO db_crypto_owner;
GRANT EXECUTE ON FUNCTION pgp_sym_encrypt(text, text, text) TO db_crypto_owner;
GRANT EXECUTE ON FUNCTION pgp_sym_decrypt(bytea, text, text) TO db_crypto_owner;

-- Входное значение должно быть открытым текстом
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

DROP TRIGGER IF EXISTS trg_users_validate_password_hash ON users;
CREATE TRIGGER trg_users_validate_password_hash
BEFORE INSERT OR UPDATE OF password_hash ON users
FOR EACH ROW
EXECUTE FUNCTION validate_password_hash();

-- Владельцем функций становится NOLOGIN-роль с доступом к ключу.
ALTER FUNCTION encrypt_sensitive_value(text) OWNER TO db_crypto_owner;
ALTER FUNCTION decrypt_sensitive_value(text) OWNER TO db_crypto_owner;
ALTER FUNCTION encrypt_students_sensitive_fields() OWNER TO db_crypto_owner;
ALTER FUNCTION encrypt_teachers_sensitive_fields() OWNER TO db_crypto_owner;
ALTER FUNCTION get_audit_hmac_secret() OWNER TO db_crypto_owner;
ALTER FUNCTION compute_audit_hmac(text) OWNER TO db_crypto_owner;
REVOKE CREATE ON SCHEMA public FROM db_crypto_owner;

-- Не выдаём публичный доступ к криптографическим функциям.
REVOKE ALL ON FUNCTION encrypt_sensitive_value(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION decrypt_sensitive_value(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION encrypt_students_sensitive_fields() FROM PUBLIC;
REVOKE ALL ON FUNCTION encrypt_teachers_sensitive_fields() FROM PUBLIC;
REVOKE ALL ON FUNCTION get_audit_hmac_secret() FROM PUBLIC;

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