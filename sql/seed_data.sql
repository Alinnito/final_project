-- Тестовые данные

INSERT INTO security_secrets (name, value)
VALUES
    ('audit_hmac_secret', encode(gen_random_bytes(32), 'hex')),
    ('data_encryption_key', encode(gen_random_bytes(32), 'hex'))
ON CONFLICT (name) DO NOTHING;

INSERT INTO subjects (id, name, code, description) VALUES
    (1, 'Основы информационной безопасности', 'IB101', 'Базовый курс ИБ'),
    (2, 'Криптография', 'CR201', 'Симметричные и асимметричные шифры'),
    (3, 'Программирование', 'PR101', 'Основы программирования'),
    (4, 'Математический анализ', 'MA101', 'Дифференциальное и интегральное исчисление')
ON CONFLICT (id) DO NOTHING;

INSERT INTO departments (id, name, code, confidentiality_level) VALUES
    (1, 'Управление информационной безопасности', 'CISO', 3),
    (2, 'Кафедра кибербезопасности', 'KIB', 2),
    (3, 'Кафедра прикладной математики', 'KPM', 2)
ON CONFLICT (id) DO NOTHING;

INSERT INTO roles (id, code, name, description) VALUES
    (1, 'admin', 'Администратор', 'Полный доступ'),
    (2, 'security_officer', 'Офицер ИБ', 'Настройка ИБ и аудит'),
    (3, 'teacher', 'Преподаватель', 'Свои студенты, своё расписание'),
    (4, 'student', 'Студент', 'Только свои данные')
ON CONFLICT (id) DO NOTHING;

INSERT INTO positions (id, title, description) VALUES
    (1, 'Профессор', 'Высшая должность'),
    (2, 'Преподаватель', 'Базовая должность'),
    (3, 'Администратор БД', 'Администрирование СУБД'),
    (4, 'Офицер информационной безопасности', 'Обеспечение ИБ')
ON CONFLICT (id) DO NOTHING;

INSERT INTO classrooms (id, number, building, capacity) VALUES
    (1, '101', 'Корпус А', 30),
    (2, '202', 'Корпус Б', 25),
    (3, '303', 'Корпус В', 40)
ON CONFLICT (id) DO NOTHING;

INSERT INTO groups (id, name, department_id, year) VALUES
    (1, 'БИБ-21', 2, 2021),
    (2, 'БИБ-22', 2, 2022),
    (3, 'ПМ-21', 3, 2021)
ON CONFLICT (id) DO NOTHING;

INSERT INTO teachers
    (id, last_name, first_name, middle_name, passport_encrypted, phone, email,
     salary_encrypted, department_id, position_id, hire_date, dismissal_date)
VALUES
    (1, 'Иванов', 'Алексей', 'Сергеевич', '4510 123456', '+7 (916) 111-22-33', 'a.ivanov@university.ru', '145000', 2, 1, '2020-09-01', NULL),
    (2, 'Петрова', 'Елена', 'Михайловна', '4512 789012', '+7 (926) 444-55-66', 'e.petrova@university.ru', '95000', 2, 2, '2021-09-01', NULL),
    (3, 'Сидоров', 'Дмитрий', 'Павлович', '4515 345678', '+7 (903) 777-88-99', 'd.sidorov@university.ru', '120000', 3, 3, '2022-09-01', NULL)
ON CONFLICT (id) DO NOTHING;

INSERT INTO students
    (id, last_name, first_name, middle_name, group_id, passport_encrypted, phone,
     email, scholarship_encrypted, department_id)
VALUES
    (1, 'Смирнов', 'Максим', 'Игоревич', 1, '4618 901234', '+7 (999) 123-45-67', 'm.smirnov@stud.ru', '12500', 2),
    (2, 'Ковалева', 'Анна', 'Викторовна', 1, '4619 567890', '+7 (999) 765-43-21', 'a.kovaleva@stud.ru', '18000', 2),
    (3, 'Васильев', 'Артем', 'Олегович', 2, '4620 112233', '+7 (985) 333-22-11', 'a.vasiliev@stud.ru', '15000', 2),
    (4, 'Морозова', 'Ольга', 'Дмитриевна', 3, '4621 445566', '+7 (977) 555-66-77', 'o.morozova@stud.ru', '14000', 3)
ON CONFLICT (id) DO NOTHING;

INSERT INTO staff (id, last_name, first_name, middle_name, position_id, department_id, phone, email, hire_date)
VALUES
    (1, 'Соколов', 'Игорь', 'Владимирович', 3, 1, '+7 (916) 000-11-22', 'i.sokolov@university.ru', '2019-01-15'),
    (2, 'Морозов', 'Дмитрий', 'Андреевич', 4, 1, '+7 (916) 000-33-44', 'd.morozov@university.ru', '2020-06-01')
ON CONFLICT (id) DO NOTHING;

INSERT INTO lessons (subject_id, teacher_id, classroom_id, lesson_date, start_time, end_time, group_id)
VALUES
    (1, 1, 1, '2027-01-15', '09:00', '10:30', 1),
    (2, 2, 2, '2027-01-15', '10:45', '12:15', 1),
    (3, 3, 3, '2027-01-16', '09:00', '10:30', 2),
    (4, 1, 1, '2027-01-16', '10:45', '12:15', 3)
ON CONFLICT DO NOTHING;

INSERT INTO grades (student_id, subject_id, grade, grade_date, teacher_id, comment)
VALUES
    (1, 1, 5, '2026-01-20', 1, 'Отлично'),
    (1, 2, 4, '2026-01-22', 2, 'Хорошо'),
    (2, 1, 4, '2026-01-20', 1, 'Хорошо'),
    (3, 3, 3, '2026-01-23', 3, 'Удовлетворительно'),
    (4, 4, 5, '2026-01-24', 1, 'Отлично')
ON CONFLICT DO NOTHING;

INSERT INTO attendance (student_id, lesson_id, status, note)
VALUES
    (1, 1, 'Присутствовал', NULL),
    (2, 1, 'Присутствовал', NULL),
    (3, 1, 'Отсутствовал', 'Болезнь'),
    (1, 2, 'Присутствовал', NULL),
    (2, 2, 'Опоздал', 'Опоздала на 10 мин'),
    (4, 4, 'Присутствовал', NULL)
ON CONFLICT DO NOTHING;

-- Синхронизация последовательностей после вставки фиксированных идентификаторов.
SELECT setval('subjects_id_seq', COALESCE((SELECT MAX(id) FROM subjects), 1));
SELECT setval('departments_id_seq', COALESCE((SELECT MAX(id) FROM departments), 1));
SELECT setval('roles_id_seq', COALESCE((SELECT MAX(id) FROM roles), 1));
SELECT setval('positions_id_seq', COALESCE((SELECT MAX(id) FROM positions), 1));
SELECT setval('classrooms_id_seq', COALESCE((SELECT MAX(id) FROM classrooms), 1));
SELECT setval('groups_id_seq', COALESCE((SELECT MAX(id) FROM groups), 1));
SELECT setval('teachers_id_seq', COALESCE((SELECT MAX(id) FROM teachers), 1));
SELECT setval('students_id_seq', COALESCE((SELECT MAX(id) FROM students), 1));
SELECT setval('lessons_id_seq', COALESCE((SELECT MAX(id) FROM lessons), 1));
SELECT setval('audit_logs_id_seq', COALESCE((SELECT MAX(id) FROM audit_logs), 1));
SELECT setval('grades_id_seq', COALESCE((SELECT MAX(id) FROM grades), 1));
SELECT setval('attendance_id_seq', COALESCE((SELECT MAX(id) FROM attendance), 1));
SELECT setval('staff_id_seq', COALESCE((SELECT MAX(id) FROM staff), 1));
