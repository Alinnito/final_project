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

CREATE OR REPLACE FUNCTION compute_audit_hmac(p_data TEXT)
RETURNS TEXT
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT encode(
        hmac(p_data::bytea, get_audit_hmac_secret()::bytea, 'sha256'),
        'hex'
    );
$$ LANGUAGE sql;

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
                  NEW.id::text || '|' || '' || '|' || to_jsonb(NEW)::text || '|' ||
                  '0' || '|false|' || '';
        v_hmac := compute_audit_hmac(v_data);
        INSERT INTO audit_logs (id, username, client_ip, operation_type,
                               table_name, record_id, new_data, prev_hash, integrity_hmac)
        VALUES (v_record_id, v_username, v_client_ip, 'INSERT',
                TG_TABLE_NAME, NEW.id, to_jsonb(NEW), v_prev_hash, v_hmac);
        RETURN NEW;
    ELSIF TG_OP = 'UPDATE' THEN
        v_data := v_record_id::text || '|' || v_prev_hash || '|' || v_username || '|' ||
                  v_client_ip || '|UPDATE|' || '' || '|' || TG_TABLE_NAME || '|' ||
                  NEW.id::text || '|' || to_jsonb(OLD)::text || '|' || to_jsonb(NEW)::text || '|' ||
                  '0' || '|false|' || '';
        v_hmac := compute_audit_hmac(v_data);
        INSERT INTO audit_logs (id, username, client_ip, operation_type,
                               table_name, record_id, old_data, new_data, prev_hash, integrity_hmac)
        VALUES (v_record_id, v_username, v_client_ip, 'UPDATE',
                TG_TABLE_NAME, NEW.id, to_jsonb(OLD), to_jsonb(NEW), v_prev_hash, v_hmac);
        RETURN NEW;
    ELSIF TG_OP = 'DELETE' THEN
        v_data := v_record_id::text || '|' || v_prev_hash || '|' || v_username || '|' ||
                  v_client_ip || '|DELETE|' || '' || '|' || TG_TABLE_NAME || '|' ||
                  OLD.id::text || '|' || to_jsonb(OLD)::text || '|' || '' || '|' ||
                  '0' || '|false|' || '';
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