INSERT INTO security_secrets(name, value)
VALUES
    ('audit_hmac_secret', encode(gen_random_bytes(32), 'hex')),
    ('data_encryption_key', encode(gen_random_bytes(32), 'hex'))
ON CONFLICT (name) DO NOTHING;

INSERT INTO departments(id, name, code, confidentiality_level) VALUES
    (1, 'Ректорат', 'RECT', 3),
    (2, 'Кафедра кибербезопасности', 'KIB', 2),
    (3, 'Кафедра прикладной математики', 'KPM', 2),
    (4, 'Отдел информационной безопасности', 'INFOSEC', 3)
ON CONFLICT (id) DO NOTHING;

INSERT INTO positions(id, title, description) VALUES
    (1, 'Директор', 'Руководитель университета'),
    (2, 'Профессор', 'Преподавательская должность'),
    (3, 'Преподаватель', 'Преподавательская должность'),
    (4, 'Офицер информационной безопасности', 'Обеспечение информационной безопасности'),
    (5, 'Системный администратор', 'Техническое администрирование'),
    (6, 'Бухгалтер', 'Финансовый учёт')
ON CONFLICT (id) DO NOTHING;

INSERT INTO education_forms(id, title) VALUES
    (1, 'Очная'),
    (2, 'Очно-заочная'),
    (3, 'Заочная')
ON CONFLICT (id) DO NOTHING;

INSERT INTO education_levels(id, title) VALUES
    (1, 'Бакалавриат'),
    (2, 'Специалитет'),
    (3, 'Магистратура'),
    (4, 'Аспирантура')
ON CONFLICT (id) DO NOTHING;

INSERT INTO specialties(id, title, code, id_education_levels, department_id) VALUES
    (1, 'Программная инженерия', '09.03.04', 1, 2),
    (2, 'Информационная безопасность', '10.03.01', 1, 2),
    (3, 'Прикладная математика', '01.03.02', 1, 3),
    (4, 'Информационная безопасность (специалитет)', '10.05.01', 2, 4)
ON CONFLICT (id) DO NOTHING;

INSERT INTO teachers
(id, last_name, first_name, middle_name, passport_encrypted, phone, email,  birth_date, salary_encrypted,
 department_id, position_id, academic_degree, academic_title, specialization, employment_type, hire_date)
VALUES
(1, 'Иванов', 'Алексей', 'Сергеевич', '4510 123456', '+7 916 111-22-33', 'a.ivanov@university.ru', '1980-05-12', '145000',
 2, 2, 'Кандидат технических наук', 'Доцент', 'Кибербезопасность', 'Штатный', '2020-09-01'),
(2, 'Петрова', 'Елена', 'Михайловна', '4512 789012', '+7 926 444-55-66', 'e.petrova@university.ru', '1985-11-03', '95000',
 3, 3, NULL, NULL, 'Математика', 'Штатный', '2021-09-01')
ON CONFLICT (id) DO NOTHING;

INSERT INTO groups(id, name, specialty_id, admission_year, graduation_year, curator_teacher_id) VALUES
    (1, 'БИБ-21', 1, 2021, 2025, 1),
    (2, 'БИБ-22', 2, 2022, 2026, 1),
    (3, 'ПМ-21', 3, 2021, 2025, 2)
ON CONFLICT (id) DO NOTHING;

INSERT INTO roles(id, code, name, description) VALUES
    (1, 'db_auditor', 'Аудитор безопасности', 'Просмотр и анализ событий безопасности'),
    (2, 'db_security_admin', 'Администратор безопасности', 'Управление учётными записями и сессиями'),
    (3, 'db_reference_admin', 'Администратор справочников',
    'Ведение справочников (подразделения, должности, специальности, группы)'),
    (4, 'db_operator', 'Оператор базы данных', 'Вносит правки в данные')
ON CONFLICT (id) DO NOTHING;

INSERT INTO students
(id, last_name, first_name, middle_name, group_id, specialty_id, passport_encrypted, phone, email, birth_date,
 scholarship_encrypted, enrollment_date, id_education_form)
VALUES
(1, 'Смирнов', 'Максим', 'Игоревич', 1, 1, '4618 901234', '+7 999 123-45-67', 'm.smirnov@stud.ru', '2003-04-17', '12500', '2022-09-01', 1),
(2, 'Ковалева', 'Анна', 'Викторовна', 2, 2, '4619 567890', '+7 999 765-43-21', 'a.kovaleva@stud.ru', '2003-08-03', '18000', '2022-09-01', 1),
(3, 'Васильев', 'Артем', 'Олегович', 3, 3, '4620 112233', '+7 985 333-22-11', 'a.vasiliev@stud.ru', '2002-12-10', '15000', '2023-09-01', 1),
(4, 'Новиков', 'Олег', 'Петрович', NULL, 4, '4621 445566', '+7 985 444-55-66', 'o.novikov@stud.ru', '2003-06-15', '10000', '2023-09-01', 1)
ON CONFLICT (id) DO NOTHING;

INSERT INTO employees
(id, last_name, first_name, middle_name, passport_encrypted, phone, email, birth_date, salary_encrypted,
 position_id, department_id, hire_date)
VALUES
(1, 'Соколов', 'Игорь', 'Владимирович', '4700 111222', '+7 916 000-11-22', 'director@university.ru', '1976-01-11', '220000',
 1, 1, '2019-01-15'),
(2, 'Морозов', 'Дмитрий', 'Андреевич', '4701 333444', '+7 916 000-33-44', 'auditor@university.ru', '1998-12-19', '110000',
 4, 4, '2020-06-01'),
(3, 'Кузнецов', 'Павел', 'Олегович', '4702 555666', '+7 916 000-55-66', 'securityadmin@university.ru', '1984-09-23', '125000',
 4, 4, '2021-03-10'),
(4, 'Орлов', 'Сергей', 'Петрович', '4703 777888', '+7 916 000-77-88', 'dbadmin@university.ru', '1988-04-03', '135000',
 5, 4, '2022-04-01'),
 (5, 'Гусарин', 'Андрей', 'Юрьевич', '1234 567890', '+7 916 355-23-12', 'operator@university.ru', '1990-11-26', '100000',
 5, 4, '2022-04-01')
ON CONFLICT (id) DO NOTHING;

-- Сброс последовательностей
SELECT setval(pg_get_serial_sequence('departments','id'), COALESCE((SELECT MAX(id) FROM departments),1));
SELECT setval(pg_get_serial_sequence('positions','id'), COALESCE((SELECT MAX(id) FROM positions),1));
SELECT setval(pg_get_serial_sequence('teachers','id'), COALESCE((SELECT MAX(id) FROM teachers),1));
SELECT setval(pg_get_serial_sequence('students','id'), COALESCE((SELECT MAX(id) FROM students),1));
SELECT setval(pg_get_serial_sequence('employees','id'), COALESCE((SELECT MAX(id) FROM employees),1));
SELECT setval(pg_get_serial_sequence('roles','id'), COALESCE((SELECT MAX(id) FROM roles),1));
SELECT setval(pg_get_serial_sequence('users','id'), COALESCE((SELECT MAX(id) FROM users),1));
SELECT setval(pg_get_serial_sequence('education_forms','id'), COALESCE((SELECT MAX(id) FROM education_forms),1));
SELECT setval(pg_get_serial_sequence('education_levels','id'), COALESCE((SELECT MAX(id) FROM education_levels),1));
SELECT setval(pg_get_serial_sequence('specialties','id'), COALESCE((SELECT MAX(id) FROM specialties),1));
SELECT setval(pg_get_serial_sequence('groups','id'), COALESCE((SELECT MAX(id) FROM groups),1));