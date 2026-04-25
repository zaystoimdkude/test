#!/usr/bin/env python3
"""
OTX Blacklist Client — AlienVault OTX Threat Intelligence API
═══════════════════════════════════════════════════════════════
Check an IP address against the OTX API to determine if it is blacklisted.

Endpoints:
  - /api/v1/indicators/IPv4/{ip}/general   → pulse info
  - /api/v1/indicators/IPv4/{ip}/reputation → reputation data
  - /api/v1/indicators/IPv4/{ip}/malware   → malware samples
  - /api/v1/indicators/IPv4/{ip}/geo       → geo data

Usage:
  client = OTXClient(api_key="your_key")
  result = client.check_ip("185.220.101.1")
  if result["blacklisted"]:
      print(f"⚠ Blacklisted: {result}")
"""

import os
import json
import time
import ipaddress
import logging
import hashlib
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

logger = logging.getLogger("otx_blacklist")

# ═══════════════════════════════════════════════════════════════════════════
# Constants
# ═══════════════════════════════════════════════════════════════════════════

OTX_BASE_URL = "https://otx.alienvault.com"
OTX_API_V1 = f"{OTX_BASE_URL}/api/v1"

# ThreatCache (SQLite) is now used directly via the threat_cache module.

# Private/reserved IP ranges — no need to check
SKIP_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),       # CGNAT
    ipaddress.ip_network("198.18.0.0/15"),        # Benchmark
    ipaddress.ip_network("fc00::/7"),             # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),            # IPv6 link-local
    ipaddress.ip_network("::1/128"),              # IPv6 loopback
]


def is_private_ip(ip_str: str) -> bool:
    """Check if it is a Private/reserved IP."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in SKIP_NETWORKS)
    except ValueError:
        return True  # Invalid IP → skip


# ═══════════════════════════════════════════════════════════════════════════
# In-Memory + Disk Cache
# ═══════════════════════════════════════════════════════════════════════════

# ThreatCache is now used directly via the threat_cache module


# ═══════════════════════════════════════════════════════════════════════════
# OTX API Client
# ═══════════════════════════════════════════════════════════════════════════

class OTXClient:
    """
    AlienVault OTX DirectConnect API client.

    Usage:
        client = OTXClient(api_key="your_key")
        result = client.check_ip("8.8.8.8")
        print(result)
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        cache_ttl: int = 3600,
        rate_limit_per_min: int = 10,
        timeout: int = 15,
    ):
        self.api_key = api_key or os.environ.get("OTX_API_KEY", "")
        if not self.api_key:
            raise ValueError(
                "OTX API key required. Set OTX_API_KEY env var or pass api_key parameter."
            )

        self.timeout = timeout
        self.cache = ThreatCache(default_ttl=cache_ttl)

        # Rate limiting
        self._rate_limit = rate_limit_per_min
        self._request_times: list = []

        # Session for connection pooling
        self._session = requests.Session()
        self._session.headers.update({
            "X-OTX-API-KEY": self.api_key,
            "Accept": "application/json",
            "User-Agent": "WazuhML-OTX-Detector/1.0",
        })

        logger.info(f"[OTX] Client initialized (cache_ttl={cache_ttl}s, rate_limit={rate_limit_per_min}/min)")

    def _rate_limit_wait(self):
        """Check rate limit — do not send too many requests."""
        now = time.time()
        self._request_times = [t for t in self._request_times if now - t < 60]
        if len(self._request_times) >= self._rate_limit:
            wait = 60 - (now - self._request_times[0])
            if wait > 0:
                logger.debug(f"[OTX] Rate limit: waiting {wait:.1f}s")
                time.sleep(wait)
        self._request_times.append(time.time())

    def _api_get(self, endpoint: str) -> Optional[dict]:
        """OTX API GET request."""
        url = f"{OTX_API_V1}{endpoint}"
        self._rate_limit_wait()

        try:
            resp = self._session.get(url, timeout=self.timeout)
            if resp.status_code == 200:
                return resp.json()
            elif resp.status_code == 404:
                logger.debug(f"[OTX] 404: {endpoint}")
                return None
            elif resp.status_code == 403:
                logger.error("[OTX] 403 Forbidden — API key incorrect or expired")
                return None
            elif resp.status_code == 429:
                logger.warning("[OTX] 429 Rate Limited — waiting...")
                time.sleep(30)
                return self._api_get(endpoint)
            else:
                logger.warning(f"[OTX] HTTP {resp.status_code}: {endpoint}")
                return None
        except requests.exceptions.Timeout:
            logger.warning(f"[OTX] Timeout: {endpoint}")
            return None
        except requests.exceptions.ConnectionError:
            logger.error(f"[OTX] Connection error: {endpoint}")
            return None
        except Exception as e:
            logger.error(f"[OTX] Error: {e}")
            return None

    # ─────────────────────────────────────────────────────────────────────
    # IP Lookup Methods
    # ─────────────────────────────────────────────────────────────────────

    def get_ip_general(self, ip: str) -> Optional[dict]:
        """General IP information + pulse list."""
        return self._api_get(f"/indicators/IPv4/{ip}/general")

    def get_ip_reputation(self, ip: str) -> Optional[dict]:
        """IP reputation data (threat activity)."""
        return self._api_get(f"/indicators/IPv4/{ip}/reputation")

    def get_ip_malware(self, ip: str) -> Optional[dict]:
        """Malware samples related to the IP."""
        return self._api_get(f"/indicators/IPv4/{ip}/malware")

    def get_ip_geo(self, ip: str) -> Optional[dict]:
        """IP geographic information."""
        return self._api_get(f"/indicators/IPv4/{ip}/geo")

    def get_ip_passive_dns(self, ip: str) -> Optional[dict]:
        """Passive DNS records."""
        return self._api_get(f"/indicators/IPv4/{ip}/passive_dns")

    # ─────────────────────────────────────────────────────────────────────
    # Main Check Methods
    # ─────────────────────────────────────────────────────────────────────

    def check_ip(self, ip: str) -> dict:
        """
        Fully check an IP with OTX.

        Returns:
            {
                "ip": "1.2.3.4",
                "blacklisted": True/False,
                "pulse_count": 5,
                "pulse_names": ["APT28 C2", ...],
                "reputation": {...},
                "country": "RU",
                "threat_score": 0-5,
                "malware_count": 3,
                "checked_at": "2026-04-11T16:00:00Z",
                "source": "otx_api" / "cache" / "private_skip"
            }
        """
        # 1) Private IP → skip
        if is_private_ip(ip):
            return {
                "ip": ip,
                "blacklisted": False,
                "pulse_count": 0,
                "pulse_names": [],
                "reputation": {},
                "country": "private",
                "threat_score": 0,
                "malware_count": 0,
                "checked_at": datetime.now(timezone.utc).isoformat(),
                "source": "private_skip",
            }

        # 2) Check cache
        cached = self.cache.get_ip(ip)
        if cached:
            cached["source"] = "cache"
            return cached

        # 3) Check with OTX API
        result = self._query_otx(ip)
        self.cache.put_ip(ip, result)
        return result

    def _query_otx(self, ip: str) -> dict:
        """Make a real query to the OTX API."""
        result = {
            "ip": ip,
            "blacklisted": False,
            "pulse_count": 0,
            "pulse_names": [],
            "reputation": {},
            "country": "unknown",
            "threat_score": 0,
            "malware_count": 0,
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "source": "otx_api",
        }

        # General info — pulse count, validation
        general = self.get_ip_general(ip)
        if general:
            pulse_info = general.get("pulse_info", {})
            result["pulse_count"] = pulse_info.get("count", 0)

            pulses = pulse_info.get("pulses", [])
            result["pulse_names"] = [
                p.get("name", "Unknown") for p in pulses[:20]
            ]

            # Geo data from general
            result["country"] = general.get("country_code", "unknown")

            # Sections available
            sections = general.get("sections", [])
            result["_sections"] = sections

        # Reputation data
        reputation = self.get_ip_reputation(ip)
        if reputation:
            rep_data = reputation.get("reputation", None)
            if rep_data:
                result["reputation"] = {
                    "threat_score": rep_data.get("threat_score", 0),
                    "types": rep_data.get("types", []),
                    "domains": rep_data.get("domains", [])[:10],
                    "counts": rep_data.get("counts", {}),
                    "first_seen": rep_data.get("first_seen", ""),
                    "last_seen": rep_data.get("last_seen", ""),
                }
                result["threat_score"] = rep_data.get("threat_score", 0)

        # Malware count
        malware = self.get_ip_malware(ip)
        if malware:
            malware_data = malware.get("data", [])
            result["malware_count"] = len(malware_data) if isinstance(malware_data, list) else 0

        # ── Determine if Blacklisted ──
        # If pulse_count > 0 or threat_score > 0 or related to malware, then blacklisted
        result["blacklisted"] = (
            result["pulse_count"] > 0
            or result["threat_score"] > 0
            or result["malware_count"] > 0
        )

        return result

    def is_blacklisted(self, ip: str) -> bool:
        """Whether the IP is blacklisted — simple boolean check."""
        return self.check_ip(ip).get("blacklisted", False)

    def check_ips(self, ips: list) -> dict:
        """
        Batch check multiple IPs.

        Returns:
            {
                "1.2.3.4": { ... check result ... },
                "5.6.7.8": { ... check result ... },
            }
        """
        results = {}
        unique_ips = list(set(ips))
        logger.info(f"[OTX] Batch checking {len(unique_ips)} unique IPs...")

        for i, ip in enumerate(unique_ips, 1):
            try:
                results[ip] = self.check_ip(ip)
                if i % 10 == 0:
                    logger.info(f"[OTX] Progress: {i}/{len(unique_ips)}")
            except Exception as e:
                logger.error(f"[OTX] Error checking {ip}: {e}")
                results[ip] = {
                    "ip": ip,
                    "blacklisted": False,
                    "pulse_count": 0,
                    "error": str(e),
                    "source": "error",
                }

        self.cache.cleanup()
        return results

    def get_threat_summary(self, ip: str) -> str:
        """IP threat summary text."""
        r = self.check_ip(ip)
        if not r["blacklisted"]:
            return f"✅ {ip} — Clean (no threats found in OTX)"

        lines = [f"🚨 {ip} — BLACKLISTED"]
        lines.append(f"   Country     : {r['country']}")
        lines.append(f"   Pulses      : {r['pulse_count']}")
        lines.append(f"   Threat Score: {r['threat_score']}")
        lines.append(f"   Malware     : {r['malware_count']} samples")

        if r["pulse_names"]:
            lines.append(f"   Top Pulses  :")
            for name in r["pulse_names"][:5]:
                lines.append(f"     - {name}")

        rep = r.get("reputation", {})
        if rep.get("types"):
            lines.append(f"   Types       : {', '.join(rep['types'])}")

        return "\n".join(lines)

    def close(self):
        """Cleanup."""
        self.cache.cleanup()
        self._session.close()


# ═══════════════════════════════════════════════════════════════════════════
# CLI Standalone Mode
# ═══════════════════════════════════════════════════════════════════════════

def main():
    """Standalone CLI — check a single IP."""
    import argparse

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    parser = argparse.ArgumentParser(description="OTX IP Blacklist Checker")
    parser.add_argument("ip", nargs="?", help="IP address to check")
    parser.add_argument("--batch", nargs="*", help="Multiple IPs to check")
    parser.add_argument("--api-key", help="OTX API key (or set OTX_API_KEY env)")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    api_key = args.api_key or os.environ.get("OTX_API_KEY", "")
    if not api_key:
        print("❌ OTX_API_KEY is not configured!")
        print("   export OTX_API_KEY=your_api_key")
        print("   or --api-key=your_api_key")
        return

    client = OTXClient(api_key=api_key)

    try:
        if args.batch:
            results = client.check_ips(args.batch)
            if args.json:
                print(json.dumps(results, indent=2, ensure_ascii=False))
            else:
                for ip, r in results.items():
                    print(client.get_threat_summary(ip))
                    print()
        elif args.ip:
            result = client.check_ip(args.ip)
            if args.json:
                print(json.dumps(result, indent=2, ensure_ascii=False))
            else:
                print(client.get_threat_summary(args.ip))
        else:
            parser.print_help()
    finally:
        client.close()


if __name__ == "__main__":
    main()
