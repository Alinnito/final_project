-- Функции маскирования персональных данных
CREATE OR REPLACE FUNCTION mask_phone(p_value text)
RETURNS text
IMMUTABLE
SET search_path = pg_catalog
AS $$
    SELECT CASE
        WHEN p_value IS NULL THEN NULL
        WHEN length(regexp_replace(p_value, '[^0-9+]', '', 'g')) >= 11
        THEN left(regexp_replace(p_value, '[^0-9+]', '', 'g'), 5)
             || '***-**-' || right(regexp_replace(p_value, '[^0-9+]', '', 'g'), 2)
        ELSE '***-***-**'
    END;
$$ LANGUAGE sql;

CREATE OR REPLACE FUNCTION mask_email(p_value text)
RETURNS text
IMMUTABLE
SET search_path = pg_catalog
AS $$
DECLARE
    v_user text;
    v_domain text;
BEGIN
    IF p_value IS NULL THEN
        RETURN NULL;
    END IF;
    IF position('@' IN p_value) = 0 THEN
        RETURN '***';
    END IF;

    v_user := split_part(p_value, '@', 1);
    v_domain := substring(p_value FROM position('@' IN p_value) + 1);

    IF length(v_user) = 0 THEN
        RETURN '***@' || v_domain;
    ELSIF length(v_user) <= 2 THEN
        RETURN left(v_user, 1) || '***@' || v_domain;
    END IF;

    RETURN left(v_user, 1) || '***' || right(v_user, 1) || '@' || v_domain;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION mask_passport(p_value text)
RETURNS text
IMMUTABLE
SET search_path = pg_catalog
AS $$
    SELECT CASE
        WHEN p_value IS NULL THEN NULL
        WHEN length(regexp_replace(p_value, '\s+', '', 'g')) >= 10
        THEN '**** ***' || right(regexp_replace(p_value, '\s+', '', 'g'), 3)
        ELSE '**** ******'
    END;
$$ LANGUAGE sql;

CREATE OR REPLACE FUNCTION mask_card(p_value text)
RETURNS text
IMMUTABLE
SET search_path = pg_catalog
AS $$
    SELECT CASE
        WHEN p_value IS NULL THEN NULL
        WHEN length(regexp_replace(p_value, '\D', '', 'g')) >= 16
        THEN '**** **** **** ' || right(regexp_replace(p_value, '\D', '', 'g'), 4)
        ELSE '**** **** **** ****'
    END;
$$ LANGUAGE sql;

CREATE OR REPLACE FUNCTION mask_salary(p_value text)
RETURNS text
IMMUTABLE
SET search_path = pg_catalog
AS $$
    SELECT CASE WHEN p_value IS NULL THEN NULL ELSE '***,** руб.' END;
$$ LANGUAGE sql;

CREATE OR REPLACE FUNCTION mask_inn_snils(p_value text)
RETURNS text
IMMUTABLE
SET search_path = pg_catalog
AS $$
    SELECT CASE
        WHEN p_value IS NULL THEN NULL
        WHEN length(p_value) > 4 THEN '***-***-' || right(p_value, 4)
        ELSE '***'
    END;
$$ LANGUAGE sql;

-- Расшифровать + замаскировать
CREATE OR REPLACE FUNCTION mask_passport_encrypted(p_ciphertext text)
RETURNS text
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF p_ciphertext IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN mask_passport(decrypt_sensitive_value(p_ciphertext));
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION mask_salary_encrypted(p_ciphertext text)
RETURNS text
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF p_ciphertext IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN mask_salary(decrypt_sensitive_value(p_ciphertext));
END;
$$ LANGUAGE plpgsql;

-- Смена владельца и отзыв публичного доступа
ALTER FUNCTION public.mask_phone(text) OWNER TO db_crypto_owner;
ALTER FUNCTION public.mask_email(text) OWNER TO db_crypto_owner;
ALTER FUNCTION public.mask_passport(text) OWNER TO db_crypto_owner;
ALTER FUNCTION public.mask_card(text) OWNER TO db_crypto_owner;
ALTER FUNCTION public.mask_salary(text) OWNER TO db_crypto_owner;
ALTER FUNCTION public.mask_inn_snils(text) OWNER TO db_crypto_owner;
ALTER FUNCTION mask_passport_encrypted(text) OWNER TO db_crypto_owner;
ALTER FUNCTION mask_salary_encrypted(text)   OWNER TO db_crypto_owner;

REVOKE ALL ON FUNCTION public.mask_phone(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.mask_email(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.mask_passport(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.mask_card(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.mask_salary(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.mask_inn_snils(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION mask_passport_encrypted(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION mask_salary_encrypted(text)   FROM PUBLIC;
