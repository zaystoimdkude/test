#!/usr/bin/env python3
"""
VirusTotal Hash Reputation Client
═══════════════════════════════════════════════════════════════
Check a file hash against the VirusTotal API (v3) to determine its reputation.

Usage:
  client = VTClient(api_key="your_key")
  result = client.check_hash("44d88612fea8a8f36de82e1278abb02f")
  if result["malicious"] > 0:
      print(f"⚠ Malicious: {result['malicious']} engines detected it.")
"""

import os
import json
import time
import logging
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional

try:
    import requests
except ImportError:
    raise ImportError("requests package required: pip install requests")

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).parent.parent / ".env")
except ImportError:
    pass

from .threat_cache import ThreatCache

logger = logging.getLogger("vt_reputation")

# ═══════════════════════════════════════════════════════════════════════════
# Constants
# ═══════════════════════════════════════════════════════════════════════════

VT_BASE_URL = "https://www.virustotal.com/api/v3"
# ThreatCache (SQLite) is now used directly via the threat_cache module.


# ═══════════════════════════════════════════════════════════════════════════
# VirusTotal API Client
# ═══════════════════════════════════════════════════════════════════════════

class VTClient:
    """VirusTotal v3 API Client."""

    def __init__(self, api_key: Optional[str] = None, cache_ttl: int = 86400, rate_limit_per_min: int = 4):
        self.api_key = api_key or os.environ.get("VT_API_KEY", "")
        if not self.api_key:
            logger.warning("VT_API_KEY is not configured. VirusTotal integrations will be disabled.")
            self.enabled = False
        else:
            self.enabled = True

        self.cache = ThreatCache(default_ttl=cache_ttl)
        self._rate_limit = rate_limit_per_min
        self._request_times: list = []

        self._session = requests.Session()
        self._session.headers.update({
            "x-apikey": self.api_key,
            "Accept": "application/json",
            "User-Agent": "WazuhML-VT-Detector/1.0",
        })

    def _rate_limit_wait(self):
        """Wait if we hit the limit (Standard public API allows 4 req/min)."""
        now = time.time()
        self._request_times = [t for t in self._request_times if now - t < 60]
        if len(self._request_times) >= self._rate_limit:
            wait = 60 - (now - self._request_times[0])
            if wait > 0:
                logger.debug(f"[VT] Rate limit: waiting {wait:.1f}s")
                time.sleep(wait)
        self._request_times.append(time.time())

    def check_hash(self, file_hash: str) -> dict:
        """
        Check a file hash against the VirusTotal API.
        
        Returns:
            {
                "hash": "...",
                "found": True/False,
                "malicious": 8,
                "suspicious": 1,
                "undetected": 60,
                "names": ["malware.exe"],
                "source": "cache/vt_api"
            }
        """
        default_res = {
            "hash": file_hash,
            "found": False,
            "malicious": 0,
            "suspicious": 0,
            "undetected": 0,
            "names": [],
            "source": "error"
        }

        if not self.enabled:
            default_res["source"] = "disabled"
            return default_res

        # Check cache
        cached = self.cache.get_hash(file_hash)
        if cached:
            cached["source"] = "cache"
            return cached

        # Query API
        self._rate_limit_wait()
        url = f"{VT_BASE_URL}/files/{file_hash}"

        try:
            resp = self._session.get(url, timeout=15)
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                attrs = data.get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                names = attrs.get("names", [])[:3]

                res = {
                    "hash": file_hash,
                    "found": True,
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "undetected": stats.get("undetected", 0),
                    "names": names,
                    "source": "vt_api"
                }
                self.cache.put_hash(file_hash, res)
                return res
            elif resp.status_code == 404:
                # File not found on VirusTotal
                res = default_res.copy()
                res["source"] = "vt_api"
                self.cache.put_hash(file_hash, res)
                return res
            elif resp.status_code == 401 or resp.status_code == 403:
                logger.error("[VT] Invalid API Key or Unauthorized.")
                return default_res
            elif resp.status_code == 429:
                logger.warning("[VT] Rate limit exceeded.")
                return default_res
            else:
                logger.warning(f"[VT] Unexpected HTTP {resp.status_code}")
                return default_res

        except Exception as e:
            logger.error(f"[VT] Request failed: {e}")
            return default_res

    def close(self):
        self.cache.cleanup()
        self._session.close()

if __name__ == "__main__":
    # Test script if executed directly
    client = VTClient()
    print("Testing VT integration with EICAR test hash...")
    eicar_md5 = "44d88612fea8a8f36de82e1278abb02f"
    res = client.check_hash(eicar_md5)
    print(json.dumps(res, indent=2))
    client.close()
