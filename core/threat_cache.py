#!/usr/bin/env python3
import os
import sqlite3
import json
import time
import logging
import threading
from pathlib import Path
from typing import Optional, Any, Dict

logger = logging.getLogger("threat_cache")


class ThreatCache:
    """
    Unified SQLite-based cache for Threat Intelligence (IPs and Hashes).
    Replaces JSON-based caching with a robust, concurrent backend.

    Uses thread-local connections with WAL journal mode to safely handle
    concurrent access from the multi-threaded OTX watcher workers.
    """

    def __init__(self, db_path: str = "/opt/wazuh-ml/data/threat_cache.sqlite", default_ttl: int = 3600):
        self.db_path = Path(db_path)
        self.default_ttl = default_ttl
        self._local = threading.local()

        # Stats counters (thread-safe via atomic int operations on CPython)
        self._hits = 0
        self._misses = 0
        self._stats_lock = threading.Lock()

        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        """Return a thread-local SQLite connection, creating one if needed."""
        if not hasattr(self._local, "conn") or self._local.conn is None:
            conn = sqlite3.connect(self.db_path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            # WAL mode: readers never block writers; writers never block readers
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA cache_size=-8000")  # 8 MB page cache
            self._local.conn = conn
        return self._local.conn

    def _init_db(self):
        """Initialize SQLite tables and indexes."""
        try:
            conn = self._get_conn()
            cursor = conn.cursor()

            # IP Reputation Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS ip_cache (
                    ip TEXT PRIMARY KEY,
                    blacklisted INTEGER,
                    threat_score INTEGER,
                    data TEXT,
                    timestamp INTEGER,
                    expires_at INTEGER
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_ip_expiry ON ip_cache(expires_at)")

            # Hash Reputation Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS hash_cache (
                    hash TEXT PRIMARY KEY,
                    malicious INTEGER,
                    names TEXT,
                    data TEXT,
                    timestamp INTEGER,
                    expires_at INTEGER
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_hash_expiry ON hash_cache(expires_at)")

            conn.commit()
            logger.info(f"[ThreatCache] Initialized at {self.db_path} (WAL mode)")
        except Exception as e:
            logger.error(f"[ThreatCache] Initialization failed: {e}")

    def get_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        """Retrieve IP reputation from cache if not expired."""
        try:
            conn = self._get_conn()
            cursor = conn.cursor()

            now = int(time.time())
            cursor.execute(
                "SELECT data FROM ip_cache WHERE ip = ? AND expires_at > ?",
                (ip, now)
            )
            row = cursor.fetchone()

            if row:
                with self._stats_lock:
                    self._hits += 1
                return json.loads(row["data"])
        except Exception as e:
            logger.warning(f"[ThreatCache] Failed to get IP {ip}: {e}")

        with self._stats_lock:
            self._misses += 1
        return None

    def put_ip(self, ip: str, result: Dict[str, Any], ttl: Optional[int] = None):
        """Store IP reputation result."""
        try:
            ttl = ttl or self.default_ttl
            now = int(time.time())
            expires_at = now + ttl

            blacklisted = 1 if result.get("blacklisted") else 0
            threat_score = result.get("threat_score", 0)

            conn = self._get_conn()
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO ip_cache (ip, blacklisted, threat_score, data, timestamp, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (ip, blacklisted, threat_score, json.dumps(result), now, expires_at))
            conn.commit()
        except Exception as e:
            logger.error(f"[ThreatCache] Failed to put IP {ip}: {e}")

    def get_hash(self, file_hash: str) -> Optional[Dict[str, Any]]:
        """Retrieve Hash reputation from cache if not expired."""
        try:
            conn = self._get_conn()
            cursor = conn.cursor()

            now = int(time.time())
            cursor.execute(
                "SELECT data FROM hash_cache WHERE hash = ? AND expires_at > ?",
                (file_hash, now)
            )
            row = cursor.fetchone()

            if row:
                with self._stats_lock:
                    self._hits += 1
                return json.loads(row["data"])
        except Exception as e:
            logger.warning(f"[ThreatCache] Failed to get hash {file_hash}: {e}")

        with self._stats_lock:
            self._misses += 1
        return None

    def put_hash(self, file_hash: str, result: Dict[str, Any], ttl: Optional[int] = None):
        """Store Hash reputation result."""
        try:
            # File hashes get longer TTL by default (24 hours)
            ttl = ttl or 86400
            now = int(time.time())
            expires_at = now + ttl

            malicious = result.get("malicious", 0)
            names = ",".join(result.get("names", []))

            conn = self._get_conn()
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO hash_cache (hash, malicious, names, data, timestamp, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (file_hash, malicious, names, json.dumps(result), now, expires_at))
            conn.commit()
        except Exception as e:
            logger.error(f"[ThreatCache] Failed to put hash {file_hash}: {e}")

    def cleanup(self):
        """Evict expired entries from both tables."""
        try:
            now = int(time.time())
            conn = self._get_conn()
            cursor = conn.cursor()

            cursor.execute("DELETE FROM ip_cache WHERE expires_at < ?", (now,))
            ip_rows = cursor.rowcount

            cursor.execute("DELETE FROM hash_cache WHERE expires_at < ?", (now,))
            hash_rows = cursor.rowcount

            conn.commit()
            rows_deleted = ip_rows + hash_rows
            if rows_deleted > 0:
                logger.info(f"[ThreatCache] Cleaned up {rows_deleted} expired entries "
                            f"(ip={ip_rows}, hash={hash_rows})")
        except Exception as e:
            logger.error(f"[ThreatCache] Cleanup failed: {e}")

    def get_stats(self) -> Dict[str, Any]:
        """Return cache hit/miss statistics."""
        with self._stats_lock:
            hits = self._hits
            misses = self._misses
        total = hits + misses
        hit_rate = hits / total if total > 0 else 0.0
        return {
            "hits": hits,
            "misses": misses,
            "total": total,
            "hit_rate": round(hit_rate, 4),
        }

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
    # Self-test
    logging.basicConfig(level=logging.INFO)
    cache = ThreatCache(db_path=".test_cache.sqlite")

    test_ip = "1.2.3.4"
    test_data = {"ip": test_ip, "blacklisted": True, "threat_score": 5}

    cache.put_ip(test_ip, test_data, ttl=5)
    print(f"IP Cache Get (before expiry): {cache.get_ip(test_ip)}")

    time.sleep(6)
    print(f"IP Cache Get (after expiry): {cache.get_ip(test_ip)}")

    cache.cleanup()
    print(f"Cache stats: {cache.get_stats()}")
    cache.close()

    if os.path.exists(".test_cache.sqlite"):
        os.remove(".test_cache.sqlite")
    print("Self-test complete.")
