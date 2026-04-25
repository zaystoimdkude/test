#!/usr/bin/env python3
import sqlite3
import logging
import time
import threading
from pathlib import Path
from typing import List, Optional, Tuple

logger = logging.getLogger("process_tracker")


class ProcessTracker:
    """
    Tracks process ancestry using a local SQLite database.
    Allows reconstruct hierarchy (e.g., cmd.exe <- powershell.exe <- winword.exe)

    Uses thread-local connections with WAL journal mode for safe concurrent access.
    """

    def __init__(self, db_path: str = "/opt/wazuh-ml/.process_tracker.sqlite", history_limit: int = 100000):
        self.db_path = Path(db_path)
        self.history_limit = history_limit
        self._local = threading.local()
        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        """Return a thread-local SQLite connection, creating one if needed."""
        if not hasattr(self._local, "conn") or self._local.conn is None:
            conn = sqlite3.connect(self.db_path, check_same_thread=False)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = conn
        return self._local.conn

    def _init_db(self):
        try:
            conn = self._get_conn()
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS processes (
                    guid TEXT PRIMARY KEY,
                    parent_guid TEXT,
                    image TEXT,
                    timestamp INTEGER
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_parent ON processes(parent_guid)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_ts ON processes(timestamp)")
            conn.commit()
        except Exception as e:
            logger.error(f"[ProcessTracker] SQL Init failed: {e}")

    def add_process(self, guid: str, parent_guid: str, image: str):
        """Register a new process relationship."""
        if not guid or guid == "{00000000-0000-0000-0000-000000000000}":
            return

        try:
            conn = self._get_conn()
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO processes (guid, parent_guid, image, timestamp)
                VALUES (?, ?, ?, ?)
            """, (guid, parent_guid, image, int(time.time())))
            conn.commit()

            # Periodically cleanup old history (probabilistic, ~1% of calls)
            if int(time.time()) % 100 == 0:
                self._cleanup(cursor)
                conn.commit()

        except Exception as e:
            logger.debug(f"[ProcessTracker] Add failed: {e}")

    def get_ancestry(self, guid: str, max_depth: int = 5) -> List[Tuple[str, str]]:
        """
        Walk up the process tree.
        Returns: [(guid, image), (parent_guid, parent_image), ...]
        """
        ancestry = []
        current_guid = guid

        try:
            conn = self._get_conn()
            cursor = conn.cursor()

            for _ in range(max_depth):
                cursor.execute("SELECT parent_guid, image FROM processes WHERE guid = ?", (current_guid,))
                row = cursor.fetchone()

                if not row:
                    break

                parent_guid, image = row
                ancestry.append((current_guid, image))

                if not parent_guid or parent_guid == "{00000000-0000-0000-0000-000000000000}":
                    break
                current_guid = parent_guid

        except Exception as e:
            logger.warning(f"[ProcessTracker] Ancestry retrieval failed: {e}")

        return ancestry

    def _cleanup(self, cursor):
        """Remove old records to prevent DB bloat."""
        cursor.execute(
            "DELETE FROM processes WHERE guid NOT IN "
            "(SELECT guid FROM processes ORDER BY timestamp DESC LIMIT ?)",
            (self.history_limit,)
        )

    def close(self):
        """Close thread-local connection if open."""
        conn = getattr(self._local, "conn", None)
        if conn:
            try:
                conn.close()
            except Exception:
                pass
            self._local.conn = None


if __name__ == "__main__":
    import os
    tracker = ProcessTracker(".test_tracker.sqlite")
    tracker.add_process("G1", "G0", "explorer.exe")
    tracker.add_process("G2", "G1", "powershell.exe")
    tracker.add_process("G3", "G2", "cmd.exe")

    print(f"Ancestry of cmd.exe: {tracker.get_ancestry('G3')}")
    tracker.close()
    if os.path.exists(".test_tracker.sqlite"):
        os.remove(".test_tracker.sqlite")
    print("Self-test complete.")
