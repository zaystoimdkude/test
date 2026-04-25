"""
Tests for ThreatCache — thread-local SQLite backend.
"""
import os
import time
import threading
import pytest
from threat_cache import ThreatCache

DB_PATH = "/tmp/test_threat_cache.sqlite"


@pytest.fixture(autouse=True)
def clean_db():
    """Ensure a fresh DB for every test."""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    yield
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)


def make_cache():
    return ThreatCache(db_path=DB_PATH, default_ttl=60)


# ─── IP Cache ────────────────────────────────────────────────────────────────

def test_put_get_ip_roundtrip():
    cache = make_cache()
    data = {"ip": "1.2.3.4", "blacklisted": True, "threat_score": 5}
    cache.put_ip("1.2.3.4", data)
    result = cache.get_ip("1.2.3.4")
    assert result is not None
    assert result["ip"] == "1.2.3.4"
    assert result["blacklisted"] is True
    cache.close()


def test_get_ip_cache_miss_returns_none():
    cache = make_cache()
    assert cache.get_ip("9.9.9.9") is None
    cache.close()


def test_ip_ttl_expiry():
    cache = ThreatCache(db_path=DB_PATH, default_ttl=1)
    data = {"ip": "2.2.2.2", "blacklisted": False, "threat_score": 0}
    cache.put_ip("2.2.2.2", data, ttl=1)
    assert cache.get_ip("2.2.2.2") is not None
    time.sleep(2)
    assert cache.get_ip("2.2.2.2") is None
    cache.close()


# ─── Hash Cache ───────────────────────────────────────────────────────────────

def test_put_get_hash_roundtrip():
    cache = make_cache()
    data = {
        "hash": "abc123", "found": True, "malicious": 3,
        "suspicious": 1, "undetected": 50, "names": ["evil.exe"]
    }
    cache.put_hash("abc123", data)
    result = cache.get_hash("abc123")
    assert result is not None
    assert result["malicious"] == 3
    assert result["names"] == ["evil.exe"]
    cache.close()


def test_get_hash_cache_miss_returns_none():
    cache = make_cache()
    assert cache.get_hash("deadbeef") is None
    cache.close()


# ─── Cleanup ──────────────────────────────────────────────────────────────────

def test_cleanup_removes_expired():
    cache = ThreatCache(db_path=DB_PATH, default_ttl=1)
    cache.put_ip("3.3.3.3", {"ip": "3.3.3.3", "blacklisted": False, "threat_score": 0}, ttl=1)
    cache.put_hash("deadhash", {"hash": "deadhash", "malicious": 0, "names": []}, ttl=1)
    time.sleep(2)
    cache.cleanup()
    # After cleanup, expired entries should be gone
    assert cache.get_ip("3.3.3.3") is None
    assert cache.get_hash("deadhash") is None
    cache.close()


# ─── Stats ────────────────────────────────────────────────────────────────────

def test_get_stats_tracks_hits_and_misses():
    cache = make_cache()
    cache.put_ip("5.5.5.5", {"ip": "5.5.5.5", "blacklisted": False, "threat_score": 0})
    cache.get_ip("5.5.5.5")       # hit
    cache.get_ip("5.5.5.5")       # hit
    cache.get_ip("99.99.99.99")   # miss
    stats = cache.get_stats()
    assert stats["hits"] == 2
    assert stats["misses"] == 1
    assert stats["total"] == 3
    assert abs(stats["hit_rate"] - 0.6667) < 0.001
    cache.close()


# ─── Thread Safety ────────────────────────────────────────────────────────────

def test_concurrent_writes_do_not_corrupt():
    cache = make_cache()
    errors = []

    def writer(ip_suffix):
        try:
            ip = f"10.0.0.{ip_suffix}"
            cache.put_ip(ip, {"ip": ip, "blacklisted": False, "threat_score": 0})
        except Exception as e:
            errors.append(str(e))

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, f"Concurrent write errors: {errors}"
    cache.close()
