import json
import sqlite3
from datetime import datetime

from strix.cloud.models import Artifact, ScanEvent, ScanRun, Vulnerability


DB_PATH = "strix_cloud.db"

def _adapt_datetime(dt: datetime) -> str:
    return dt.isoformat()

def _convert_datetime(s: bytes) -> datetime:
    return datetime.fromisoformat(s.decode())

sqlite3.register_adapter(datetime, _adapt_datetime)
sqlite3.register_converter("timestamp", _convert_datetime)

class Database:
    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path, detect_types=sqlite3.PARSE_DECLTYPES)

    def _init_db(self) -> None:
        with self._get_conn() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scan_runs (
                    id TEXT PRIMARY KEY,
                    data TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scan_events (
                    id TEXT PRIMARY KEY,
                    scan_run_id TEXT,
                    type TEXT,
                    data TEXT,
                    timestamp timestamp
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    id TEXT PRIMARY KEY,
                    scan_run_id TEXT,
                    title TEXT,
                    severity TEXT,
                    content TEXT,
                    timestamp timestamp,
                    file_path TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS artifacts (
                    id TEXT PRIMARY KEY,
                    scan_run_id TEXT,
                    type TEXT,
                    path TEXT,
                    url TEXT,
                    created_at timestamp
                )
            """)

    def get_scan_run(self, run_id: str) -> ScanRun | None:
        with self._get_conn() as conn:
            cur = conn.execute("SELECT data FROM scan_runs WHERE id = ?", (run_id,))
            row = cur.fetchone()
            if row:
                data = json.loads(row[0])
                # Convert string timestamps back to datetime objects if needed,
                # but Pydantic handles ISO strings well usually.
                return ScanRun(**data)
        return None

    def save_scan_run(self, scan_run: ScanRun) -> None:
        with self._get_conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO scan_runs (id, data) VALUES (?, ?)",
                (scan_run.id, scan_run.model_dump_json())
            )

    def add_scan_event(self, event: ScanEvent) -> None:
        with self._get_conn() as conn:
            conn.execute(
                "INSERT INTO scan_events (id, scan_run_id, type, data, timestamp) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    event.id,
                    event.scan_run_id,
                    event.type,
                    json.dumps(event.data),
                    event.timestamp
                )
            )

    def add_vulnerability(self, vuln: Vulnerability) -> None:
        with self._get_conn() as conn:
            conn.execute(
                "INSERT INTO vulnerabilities (id, scan_run_id, title, severity, content, "
                "timestamp, file_path) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    vuln.id,
                    vuln.scan_run_id,
                    vuln.title,
                    vuln.severity,
                    vuln.content,
                    vuln.timestamp,
                    vuln.file_path
                )
            )

    def add_artifact(self, artifact: Artifact) -> None:
        with self._get_conn() as conn:
            conn.execute(
                "INSERT INTO artifacts (id, scan_run_id, type, path, url, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    artifact.id,
                    artifact.scan_run_id,
                    artifact.type,
                    artifact.path,
                    artifact.url,
                    artifact.created_at
                )
            )

    def list_scan_runs(self) -> list[ScanRun]:
        with self._get_conn() as conn:
            cur = conn.execute("SELECT data FROM scan_runs")
            rows = cur.fetchall()
            return [ScanRun(**json.loads(row[0])) for row in rows]

    def get_queued_scan_runs(self) -> list[ScanRun]:
        # This is inefficient but works for a mock.
        # Better to query by status in SQL but data is JSON.
        # We can optimize later if needed.
        all_runs = self.list_scan_runs()
        return [run for run in all_runs if run.status == "queued"]

# Global instance
db = Database()
