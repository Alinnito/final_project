"""
Модуль защищенного аудита и управления инцидентами ИБ (Audit Logger)
Обеспечивает формирование неизменяемого журнала аудита (Tamper-Resistant Log)
с расчетом HMAC-SHA256 для каждой записи, фильтрацию и экспорт отчетов
"""
import time
import json
from pathlib import Path
from dataclasses import dataclass, asdict
from typing import List, Optional
from core.db_connector import DBConnector
from core.crypto_engine import CryptoEngine

CHECKPOINT_PATH = Path(__file__).resolve().parent.parent / "audit_checkpoint.json"

@dataclass
class AuditRecord:
    record_id: int
    timestamp: str
    username: str
    client_ip: str
    operation_type: str
    query_text: Optional[str]
    table_name: Optional[str]
    record_id_ref: Optional[int]
    old_data: Optional[str]
    new_data: Optional[str]
    risk_score: int
    is_blocked: bool
    incident_type: Optional[str]
    prev_hash: str
    integrity_hmac: str

class AuditLogger:
    def __init__(self, crypto_engine: Optional[CryptoEngine] = None, db_connector: Optional[DBConnector] = None,
                 load_history=True):
        self.db = db_connector
        self.crypto_engine = crypto_engine or CryptoEngine()
        self.records: List[AuditRecord] = []
        self._counter = 1
        self._events_since_checkpoint = 0
        if load_history:
            self._load_from_db()

    def _hmac_data(self, r: AuditRecord) -> str:
        return "|".join([
            str(r.record_id),
            r.prev_hash,
            r.username,
            r.client_ip,
            r.operation_type,
            r.query_text or "",
            r.table_name or "",
            str(r.record_id_ref) if r.record_id_ref is not None else "",
            r.old_data or "",
            r.new_data or "",
            str(r.risk_score),
            "true" if r.is_blocked else "false",
            r.incident_type or "",
        ])

    def _load_from_db(self):
        if not self.db or not self.db.conn:
            return
        try:
            cursor = self.db.conn.cursor()
            cursor.execute(
                "SELECT id, event_time, username, client_ip, operation_type, "
                "query_text, table_name, record_id, "
                "old_data::text, new_data::text, risk_score, "
                "is_blocked, incident_type, prev_hash, integrity_hmac "
                "FROM audit_logs ORDER BY id"
            )
            for row in cursor.fetchall():
                rec = AuditRecord(
                    record_id=row[0], timestamp=str(row[1]),
                    username=row[2], client_ip=row[3], operation_type=row[4],
                    query_text=row[5], table_name=row[6], record_id_ref=row[7],
                    old_data=row[8], new_data=row[9], risk_score=row[10],
                    is_blocked=bool(row[11]), incident_type=row[12],
                    prev_hash=row[13], integrity_hmac=row[14]
                )
                self.records.append(rec)
                if rec.record_id >= self._counter:
                    self._counter = rec.record_id + 1
        except Exception:
            return

    def log_event(self, username: str, client_ip: str, query: str,
                  risk_score: int, is_blocked: bool, incident_type: Optional[str] = None) -> AuditRecord:
        """Регистрирует событие доступа к БД"""
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        op = "SELECT"
        query = query or "" # защита от None
        q_upper = query.strip().upper()
        for candidate in ["SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "TRUNCATE"]:
            if q_upper.startswith(candidate):
                op = candidate
                break

        if not self.db or not self.db.conn:
            raise RuntimeError("Аудит недоступен: нет подключения к БД")

        cursor = self.db.conn.cursor()
        cursor.execute("SELECT integrity_hmac FROM audit_logs ORDER BY id DESC LIMIT 1")
        row = cursor.fetchone()
        prev_hash = row[0] if row else "GENESIS"

        cursor.execute("SELECT nextval('audit_logs_id_seq')")
        record_id = cursor.fetchone()[0]

        # Единая HMAC-строка
        data = "|".join([
            str(record_id), prev_hash, username, client_ip, op,
            query or "", "", "", "", "",
            str(risk_score), "true" if is_blocked else "false", incident_type or ""
        ])

        # HMAC — через SQL
        cursor.execute("SELECT compute_audit_hmac(%s)", (data,))
        hmac_sig = cursor.fetchone()[0]

        try:
            cursor.execute(
                "INSERT INTO audit_logs (id, event_time, username, client_ip, operation_type, "
                "query_text, risk_score, is_blocked, incident_type, prev_hash, integrity_hmac) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (record_id, ts, username, client_ip, op, query,
                 risk_score, is_blocked, incident_type, prev_hash, hmac_sig)
            )
            self.db.conn.commit()
        except Exception as e:
            self.db.conn.rollback()
            raise RuntimeError(f"Не удалось записать событие аудита: {e}") from e

        record = AuditRecord(
            record_id=record_id, timestamp=ts,
            username=username, client_ip=client_ip, operation_type=op,
            query_text=query, table_name=None, record_id_ref=None,
            old_data=None, new_data=None, risk_score=risk_score,
            is_blocked=is_blocked, incident_type=incident_type,
            prev_hash=prev_hash, integrity_hmac=hmac_sig
        )
        self.records.append(record)
        self._counter = record_id + 1

        # Сохранять Checkpoint каждые 10 событий
        self._events_since_checkpoint += 1
        if self._events_since_checkpoint >= 10:
            try:
                if self.export_checkpoint_safe():
                    self._events_since_checkpoint = 0
                else:
                    self._events_since_checkpoint = 10
            except Exception:
                pass

        return record

    def reload(self):
        """Перезагружает журнал аудита из БД (очищает records и _counter)"""
        self.records.clear()
        self._counter = 1
        self._load_from_db()

    def verify_all_records(self) -> List[int]:
        """Проверяет целостность всех записей в журнале аудита. Возвращает список поврежденных ID"""
        if not self.db or not self.db.conn:
            return []
        corrupted_ids = []
        prev_hash = "GENESIS"
        cursor = self.db.conn.cursor()

        for r in self.records:
            if r.prev_hash != prev_hash:
                corrupted_ids.append(r.record_id)
                prev_hash = r.integrity_hmac
                continue

            if r.integrity_hmac:
                data = self._hmac_data(r)
                cursor.execute("SELECT compute_audit_hmac(%s)", (data,))
                expected = cursor.fetchone()[0]
                if expected != r.integrity_hmac:
                    corrupted_ids.append(r.record_id)

            prev_hash = r.integrity_hmac

        # Проверка checkpoint (если есть)
        cp_corrupted = self._verify_checkpoint()
        if cp_corrupted:
            corrupted_ids.append(cp_corrupted)

        return corrupted_ids

    def export_checkpoint(self) -> str:
        """Сохраняет голову цепочки во внешний файл. Возвращает путь."""
        if not self.records:
            return ""
        last = self.records[-1]
        checkpoint = {
            "last_id": last.record_id,
            "last_hmac": last.integrity_hmac,
            "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        CHECKPOINT_PATH.write_text(
            json.dumps(checkpoint, ensure_ascii=False, indent=2),
            encoding="utf-8"
        )
        return str(CHECKPOINT_PATH)

    def export_checkpoint_safe(self) -> str:
        """Экспортирует checkpoint только если проверка целостности прошла"""
        if not self.records:
            return ""
        corrupted = self.verify_all_records()
        if corrupted:
            return ""
        return self.export_checkpoint()

    def _verify_checkpoint(self) -> Optional[int]:
        """Проверяет checkpoint. Возвращает ID повреждённой записи или None."""
        if not CHECKPOINT_PATH.exists():
            return None
        try:
            cp = json.loads(CHECKPOINT_PATH.read_text(encoding="utf-8"))
            rec_id = cp.get("last_id")
            rec_hmac = cp.get("last_hmac")
            if not rec_id:
                return None
            # Найти запись с этим id
            for r in self.records:
                if r.record_id == rec_id:
                    if r.integrity_hmac != rec_hmac:
                        return rec_id  # HMAC не совпадает — цепочка переписана
                    return None
            # Запись не найдена — хвост удалён
            return rec_id
        except Exception:
            return None

    def get_incidents(self) -> List[AuditRecord]:
        """Возвращает только те записи, которые были классифицированы как инциденты ИБ"""
        return [r for r in self.records if r.risk_score >= 50 or r.is_blocked]

    def export_json(self) -> str:
        """Экспорт журнала аудита в формат JSON"""
        return json.dumps([asdict(r) for r in self.records], ensure_ascii=False, indent=2)

    def import_from_json(self, json_data: str) -> int:
        """
        Восстанавливает audit_logs из JSON (полная замена таблицы)
        Возвращает количество вставленных записей
        """
        try:
            records_data = json.loads(json_data)
        except json.JSONDecodeError as e:
            raise RuntimeError(f"Некорректный JSON: {e}") from e

        if not isinstance(records_data, list) or not records_data:
            raise RuntimeError("Ожидается непустой JSON-массив записей")

        required = {"record_id", "timestamp", "username", "client_ip",
                    "operation_type", "risk_score", "is_blocked",
                    "prev_hash", "integrity_hmac"}
        for i, r in enumerate(records_data):
            missing = required - set(r.keys())
            if missing:
                raise RuntimeError(f"Запись #{i}: отсутствуют поля {missing}")

        if not self.db or not self.db.conn:
            raise RuntimeError("Нет подключения к БД")

        cursor = self.db.conn.cursor()
        try:
            # Полная замена таблицы
            cursor.execute("TRUNCATE TABLE audit_logs")

            # Вставляем по возрастанию id — чтобы prev_hash ссылался на уже вставленную запись
            records_sorted = sorted(records_data, key=lambda x: x["record_id"])
            for r in records_sorted:
                cursor.execute(
                    "INSERT INTO audit_logs "
                    "(id, event_time, username, client_ip, operation_type, "
                    "query_text, table_name, record_id, old_data, new_data, risk_score, "
                    "is_blocked, incident_type, prev_hash, integrity_hmac) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        r["record_id"],
                        r["timestamp"],
                        r["username"],
                        r["client_ip"],
                        r["operation_type"],
                        r.get("query_text"),
                        r.get("table_name"),
                        r.get("record_id_ref"),
                        r.get("old_data"),
                        r.get("new_data"),
                        r["risk_score"],
                        r["is_blocked"],
                        r.get("incident_type"),
                        r["prev_hash"],
                        r["integrity_hmac"],
                    )
                )

            # Синхронизировать sequence
            cursor.execute(
                "SELECT setval('audit_logs_id_seq', "
                "(SELECT COALESCE(MAX(id), 1) FROM audit_logs))"
            )
            self.db.conn.commit()
        except Exception as e:
            self.db.conn.rollback()
            raise RuntimeError(f"Ошибка импорта журнала: {e}") from e

        # Перезагрузить в память
        self.records.clear()
        self._counter = 1
        self._load_from_db()

        if self.records:
            try:
                self.export_checkpoint()
            except Exception:
                pass

        return len(records_sorted)
