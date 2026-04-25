#!/usr/bin/env python3
"""
OTX Watcher Daemon — Real-time Blacklisted IP Detection
════════════════════════════════════════════════════════════
Wazuh alerts JSON log-г tail хийж, network event-үүдээс IP-г
AlienVault OTX API-аар шалгаж, blacklisted IP олвол alert үүсгэнэ.

Designed to run as a Systemd service.

Usage:
    python3 otx_watcher.py                          # Default config
    python3 otx_watcher.py --log /path/to/alerts.json
    python3 otx_watcher.py --test-ip 185.220.101.1  # Test mode
"""

import os
import sys
import json
import time
import signal
import logging
import argparse
import queue
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).parent.parent / ".env")
except ImportError:
    pass

from .otx_blacklist import OTXClient, is_private_ip
from .ip_threat_detector import IPThreatDetector, extract_ips_from_event

# ═══════════════════════════════════════════════════════════════════════════
# Configuration
# ═══════════════════════════════════════════════════════════════════════════

DEFAULT_ALERTS_LOG = os.environ.get(
    "WAZUH_ALERTS_LOG", "/var/ossec/logs/alerts/alerts.json"
)
DEFAULT_OUTPUT_DIR = os.environ.get(
    "ALERT_OUTPUT_DIR", "/var/log/wazuh-ml"
)
POLL_INTERVAL = 1.0  # seconds

# ═══════════════════════════════════════════════════════════════════════════
# Logging Setup
# ═══════════════════════════════════════════════════════════════════════════

def setup_logging(output_dir: str, debug: bool = False):
    """Logging configuration — console + file."""
    log_dir = Path(output_dir)
    log_dir.mkdir(parents=True, exist_ok=True)

    log_file = log_dir / "otx_watcher.log"

    handlers = [
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(log_file, encoding="utf-8"),
    ]

    logging.basicConfig(
        level=logging.DEBUG if debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=handlers,
    )

    return logging.getLogger("otx_watcher")


# ═══════════════════════════════════════════════════════════════════════════
# Alert Writer
# ═══════════════════════════════════════════════════════════════════════════

class AlertWriter:
    """Write blacklisted IP alerts to a file."""

    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.alert_file = self.output_dir / "otx_alerts.json"
        self.stats_file = self.output_dir / "otx_stats.json"
        self._alert_count = 0
        self._lock = threading.Lock()
        self.logger = logging.getLogger("alert_writer")

    def write_alert(self, alert: dict):
        """Write the alert to a JSON lines file."""
        with self._lock:
            alert["alert_id"] = self._alert_count + 1
            alert["alert_time"] = datetime.now(timezone.utc).isoformat()

            try:
                with open(self.alert_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(alert, ensure_ascii=False) + "\n")
                self._alert_count += 1
                self.logger.warning(
                    f"🚨 ALERT #{self._alert_count}: "
                    f"{alert.get('max_severity', 'UNKNOWN')} — "
                    f"IPs: {alert.get('blacklisted_ips', [])}"
                )
            except Exception as e:
                self.logger.error(f"Failed to write alert: {e}")

    def write_stats(self, stats: dict):
        """Write statistics."""
        with self._lock:
            try:
                stats["last_updated"] = datetime.now(timezone.utc).isoformat()
                stats["total_alerts"] = self._alert_count
                with open(self.stats_file, "w", encoding="utf-8") as f:
                    json.dump(stats, f, indent=2, ensure_ascii=False)
            except Exception as e:
                self.logger.error(f"Failed to write stats: {e}")

    @property
    def alert_count(self) -> int:
        with self._lock:
            return self._alert_count


# ═══════════════════════════════════════════════════════════════════════════
# Log Tailer — файл tail хийх
# ═══════════════════════════════════════════════════════════════════════════

class LogTailer:
    """
    JSON log файлыг tail -f шиг дагаж унших.
    Шинэ мөр нэмэгдэх бүрт yield хийнэ.
    """

    def __init__(self, filepath: str, from_end: bool = True):
        self.filepath = filepath
        self.from_end = from_end
        self._fh = None
        self._inode = None
        self.logger = logging.getLogger("log_tailer")

    def _open(self):
        """Open the file and seek to the end."""
        try:
            self._fh = open(self.filepath, "r", encoding="utf-8", errors="ignore")
            stat = os.stat(self.filepath)
            self._inode = stat.st_ino

            if self.from_end:
                self._fh.seek(0, 2)  # EOF
                self.logger.info(f"[Tailer] Opened {self.filepath} (seeking to end)")
            else:
                self.logger.info(f"[Tailer] Opened {self.filepath} (from beginning)")
        except FileNotFoundError:
            self.logger.warning(f"[Tailer] File not found: {self.filepath}")
            self._fh = None
        except Exception as e:
            self.logger.error(f"[Tailer] Open error: {e}")
            self._fh = None

    def _check_rotation(self):
        """Check for log rotation — reopen if inode has changed."""
        try:
            stat = os.stat(self.filepath)
            if stat.st_ino != self._inode:
                self.logger.info("[Tailer] Log rotation detected — reopening")
                self._fh.close()
                self._open()
        except FileNotFoundError:
            pass

    def lines(self):
        """
        Generator — шинэ мөр нэмэгдэх бүрт yield.
        Файл байхгүй бол үүсэхийг хүлээнэ.
        """
        while True:
            if self._fh is None:
                self._open()
                if self._fh is None:
                    time.sleep(POLL_INTERVAL * 5)
                    continue

            line = self._fh.readline()
            if line:
                line = line.strip()
                if line:
                    yield line
            else:
                # No new line — wait
                time.sleep(POLL_INTERVAL)
                self._check_rotation()

    def close(self):
        if self._fh:
            self._fh.close()


# ═══════════════════════════════════════════════════════════════════════════
# OTX Watcher — Main Daemon
# ═══════════════════════════════════════════════════════════════════════════

class OTXWatcher:
    """
    Wazuh log tail + OTX IP check = real-time blacklisted IP detection.
    """

    def __init__(
        self,
        alerts_log: str = DEFAULT_ALERTS_LOG,
        output_dir: str = DEFAULT_OUTPUT_DIR,
        model_path: str = "/opt/wazuh-ml/data/model.joblib",
        from_end: bool = True,
    ):
        self.alerts_log = alerts_log
        self.output_dir = output_dir
        self.running = False

        # Components
        self.detector = IPThreatDetector(model_path=model_path)
        self.tailer = LogTailer(alerts_log, from_end=from_end)
        self.writer = AlertWriter(output_dir)

        self.logger = logging.getLogger("otx_watcher")

        # Stats
        self._lines_processed = 0
        self._events_parsed = 0
        self._network_events = 0
        self._start_time = None
        self._stats_lock = threading.Lock()
        
        # Queue and Workers
        self._queue = queue.Queue(maxsize=20000)
        self._workers = []

        # Signal handlers
        signal.signal(signal.SIGTERM, self._signal_handler)
        signal.signal(signal.SIGINT, self._signal_handler)

    def _signal_handler(self, signum, frame):
        """Graceful shutdown."""
        self.logger.info(f"[Watcher] Signal {signum} received — stopping...")
        self.running = False

    def start(self):
        """Start the daemon."""
        self._start_time = datetime.now(timezone.utc)
        self.running = True

        self.logger.info("=" * 65)
        self.logger.info("  OTX Watcher — Blacklisted IP Detection Daemon")
        self.logger.info("=" * 65)
        self.logger.info(f"  Alerts log : {self.alerts_log}")
        self.logger.info(f"  Output dir : {self.output_dir}")
        self.logger.info(f"  OTX enabled: {self.detector.otx_enabled}")
        self.logger.info(f"  ML model   : {self.detector.model_path}")
        self.logger.info("=" * 65)

        # Start multi-threading workers
        for i in range(4):
            t = threading.Thread(target=self._worker_loop, name=f"wazuh-ml-worker-{i}")
            t.daemon = True
            t.start()
            self._workers.append(t)
            
        try:
            self._main_loop() # This produces to the queue
        except Exception as e:
            self.logger.error(f"[Watcher] Fatal error: {e}", exc_info=True)
        finally:
            self._shutdown()

    def _main_loop(self):
        """Main loop — log tail and push to queue."""
        for line in self.tailer.lines():
            if not self.running:
                break

            with self._stats_lock:
                self._lines_processed += 1
            
            # Push to queue (blocks if queue is full at 20000 limit)
            self._queue.put(line)

    def _worker_loop(self):
        while self.running:
            try:
                line = self._queue.get(timeout=1.0)
            except queue.Empty:
                continue
                
            try:
                self._process_line(line)
            except Exception as e:
                self.logger.debug(f"[Worker] Processing error: {e}")
            finally:
                self._queue.task_done()

    def _process_line(self, line: str):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            return

        with self._stats_lock:
            self._events_parsed += 1

        ips = extract_ips_from_event(event)
        
        # Need to check hashes too since we added VT integration
        from ip_threat_detector import extract_hashes_from_event
        hashes = extract_hashes_from_event(event)
        
        public_ips = [ip for ip in ips if not is_private_ip(ip)]

        if not public_ips and not hashes:
            return

        with self._stats_lock:
            self._network_events += 1

        # Full analysis
        result = self.detector.analyze_event(event)

        # If an attack is found, write an alert
        if result.get("is_attack"):
            blacklisted_ips = [
                t["ip"] for t in result.get("threats", [])
                if t.get("blacklisted")
            ]

            alert = {
                "type": "otx_blacklisted_ip",
                "max_severity": result["max_severity"],
                "combined_score": result["combined_score"],
                "ml_score": result["ml_score"],
                "blacklisted_ips": blacklisted_ips,
                "threats": result["threats"],
                "vt_malicious": result.get("vt_malicious", False),
                "vt_results": result.get("vt_results", []),
                "summary": result["summary"],
                "original_event": self._slim_event(event),
            }
            self.writer.write_alert(alert)

        # Periodic stats log (checked safely)
        events_parsed = 0
        with self._stats_lock:
            events_parsed = self._events_parsed
            
        if events_parsed > 0 and events_parsed % 2000 == 0:
            self._log_stats()

    def _slim_event(self, event: dict) -> dict:
        """Keep only the necessary parts of the event (avoid storing overly large objects)."""
        slim = {}
        for key in ["rule", "agent", "data", "timestamp", "id"]:
            if key in event:
                slim[key] = event[key]
        return slim

    def _log_stats(self):
        """Write statistics log."""
        self.logger.info(
            f"[Stats] lines={self._lines_processed:,} "
            f"events={self._events_parsed:,} "
            f"network={self._network_events:,} "
            f"alerts={self.writer.alert_count:,} "
            f"detector={self.detector.stats}"
        )
        self.writer.write_stats({
            "lines_processed": self._lines_processed,
            "events_parsed": self._events_parsed,
            "network_events": self._network_events,
            "detector_stats": self.detector.stats,
            "uptime_seconds": (
                datetime.now(timezone.utc) - self._start_time
            ).total_seconds() if self._start_time else 0,
        })

    def _shutdown(self):
        """Graceful shutdown."""
        self.logger.info("[Watcher] Shutting down...")
        self.running = False
        
        # Wait for queue processing (optional timeout to not hang forever)
        # self._queue.join() 
        
        self._log_stats()
        self.tailer.close()
        self.detector.close()
        self.logger.info("[Watcher] ✅ Stopped cleanly")


# ═══════════════════════════════════════════════════════════════════════════
# Test Mode
# ═══════════════════════════════════════════════════════════════════════════

def run_test(ip: str):
    """Test mode — check a single IP."""
    logger = logging.getLogger("test")
    logger.info(f"Testing IP: {ip}")

    detector = IPThreatDetector()

    if not detector.otx_enabled:
        logger.error("OTX API key is not configured! Check the .env file.")
        return

    # Direct OTX check
    result = detector.otx.check_ip(ip)
    print("\n" + "=" * 50)
    print(detector.otx.get_threat_summary(ip))
    print("=" * 50)

    # Test the detector with a fake event
    test_event = {
        "data": {
            "win": {
                "system": {"eventID": "3"},
                "eventdata": {
                    "Image": "C:\\Windows\\System32\\powershell.exe",
                    "DestinationIp": ip,
                    "DestinationPort": "443",
                    "User": "TESTUSER",
                }
            }
        }
    }

    analysis = detector.analyze_event(test_event)
    print("\n[Full Analysis]")
    print(json.dumps(analysis, indent=2, ensure_ascii=False))

    detector.close()


# ═══════════════════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="OTX Watcher — Real-time Blacklisted IP Detection"
    )
    parser.add_argument(
        "--log",
        default=DEFAULT_ALERTS_LOG,
        help=f"Wazuh alerts log path (default: {DEFAULT_ALERTS_LOG})"
    )
    parser.add_argument(
        "--output-dir",
        default=DEFAULT_OUTPUT_DIR,
        help=f"Alert output directory (default: {DEFAULT_OUTPUT_DIR})"
    )
    parser.add_argument(
        "--model",
        default="/opt/wazuh-ml/data/model.joblib",
        help="ML model path"
    )
    parser.add_argument(
        "--from-beginning",
        action="store_true",
        help="Read log from beginning instead of tail"
    )
    parser.add_argument(
        "--test-ip",
        help="Test mode: check a single IP and exit"
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug logging"
    )
    args = parser.parse_args()

    logger = setup_logging(args.output_dir, debug=args.debug)

    if args.test_ip:
        run_test(args.test_ip)
        return

    watcher = OTXWatcher(
        alerts_log=args.log,
        output_dir=args.output_dir,
        model_path=args.model,
        from_end=not args.from_beginning,
    )
    watcher.start()


if __name__ == "__main__":
    main()
