#!/usr/bin/env python3
"""
IP Threat Detector — ML Model + OTX Blacklist Integration
═══════════════════════════════════════════════════════════
Wazuh Sysmon ML model-н prediction-г OTX blacklist data-тай нэгтгэж
нийлмэл threat score гаргана.

Usage:
    from ip_threat_detector import IPThreatDetector

    detector = IPThreatDetector()
    result = detector.analyze_event(wazuh_json_event)
"""

import os
import re
import json
import logging
from datetime import datetime, timezone
from typing import Optional
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).parent.parent / ".env")
except ImportError:
    pass

from .otx_blacklist import OTXClient, is_private_ip
from .vt_reputation import VTClient
from .process_tracker import ProcessTracker
from .rule_engine import check_layer0_rules
from .scoring import calculate_risk_score, determine_severity_tier
from training.features import build_features, extract_sysmon_fields, BEHAVIORAL_SIGNALS, basename_win

# Note: extract_sysmon_fields is imported at top-level to avoid repeated runtime imports

logger = logging.getLogger("ip_threat_detector")

# ═══════════════════════════════════════════════════════════════════════════
# Whitelist Configuration
# ═══════════════════════════════════════════════════════════════════════════

TRUSTED_BINARIES = {
    "onedrive.exe", "teams.exe", "msedge.exe", "chrome.exe", "outlook.exe",
    "svchost.exe", "explorer.exe", "slack.exe", "zoom.exe", "webex.exe"
}

TRUSTED_PATHS = [
    "c:\\windows\\system32\\", "c:\\windows\\syswow64\\",
    "c:\\program files\\microsoft", "c:\\program files (x86)\\microsoft"
]

# ═══════════════════════════════════════════════════════════════════════════
# IP Extraction Helpers
# ═══════════════════════════════════════════════════════════════════════════

IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def extract_ips_from_event(event: dict) -> list:
    """
    Extract IP addresses from a Wazuh JSON event.

    Sysmon Event ID 3 → destination_ip, source_ip
    Sysmon Event ID 22 → DNS query response IPs
    Others → IPs found within data fields
    """
    ips = set()

    data = event.get("data", {}) if isinstance(event.get("data"), dict) else {}
    win = data.get("win", {}) if isinstance(data.get("win"), dict) else {}
    evt = win.get("eventdata", {}) if isinstance(win.get("eventdata"), dict) else {}
    sysf = win.get("system", {}) if isinstance(win.get("system"), dict) else {}

    event_id = str(
        sysf.get("eventID", "")
        or sysf.get("EventId", "")
        or evt.get("eventID", "")
        or event.get("EventID", "")
    )

    # Event ID 3 (Network Connection) — destination/source IP
    if event_id == "3":
        for field in ["destinationIp", "DestinationIp", "DestinationIP",
                       "sourceIp", "SourceIp", "SourceIP"]:
            ip = evt.get(field, "")
            if ip and isinstance(ip, str):
                ip = ip.strip()
                if IPV4_REGEX.match(ip):
                    ips.add(ip)

    # Event ID 22 (DNS Query) — query result IPs
    elif event_id == "22":
        for field in ["queryResults", "QueryResults", "queryResult"]:
            qr = evt.get(field, "")
            if qr and isinstance(qr, str):
                found = IPV4_REGEX.findall(qr)
                ips.update(found)

    # Flat Windows Security event (5156/5158)
    if "DestAddress" in event or "DestinationAddress" in event:
        for field in ["DestAddress", "DestinationAddress", "SourceAddress"]:
            ip = event.get(field, "")
            if ip and isinstance(ip, str) and IPV4_REGEX.match(ip.strip()):
                ips.add(ip.strip())

    # Fallback: search all string values for IPs
    if not ips:
        _search_dict_for_ips(event, ips, depth=0)

    return list(ips)


def _search_dict_for_ips(d: dict, ips: set, depth: int = 0):
    """Search for IPs in all string values of a dict (max 3 depth)."""
    if depth > 3:
        return
    if isinstance(d, dict):
        for v in d.values():
            if isinstance(v, str):
                found = IPV4_REGEX.findall(v)
                ips.update(found)
            elif isinstance(v, dict):
                _search_dict_for_ips(v, ips, depth + 1)
    elif isinstance(d, str):
        found = IPV4_REGEX.findall(d)
        ips.update(found)

def extract_hashes_from_event(event: dict) -> list:
    """Extract file hashes from Sysmon event."""
    hashes = set()
    data = event.get("data", {}) if isinstance(event.get("data"), dict) else {}
    win = data.get("win", {}) if isinstance(data.get("win"), dict) else {}
    evt = win.get("eventdata", {}) if isinstance(win.get("eventdata"), dict) else {}

    # Check for 'Hashes' or 'Hash'
    for field in ["Hashes", "Hash"]:
        h_str = evt.get(field, "")
        if h_str and isinstance(h_str, str):
            parts = h_str.split(",")
            for p in parts:
                kv = p.split("=")
                if len(kv) == 2:
                    hashes.add(kv[1].strip())
    return list(hashes)

def extract_mitre_info(event: dict) -> list:
    """Extract MITRE ATT&CK tactics from a Wazuh event."""
    mitre = []
    rule = event.get("rule", {})
    if isinstance(rule, dict):
        mitre_data = rule.get("mitre", {})
        if isinstance(mitre_data, dict):
            tactics = mitre_data.get("tactic", [])
            techniques = mitre_data.get("id", [])
            for t in tactics:
                mitre.append(t)
            for t in techniques:
                mitre.append(t)
        elif isinstance(mitre_data, list):
            mitre.extend(mitre_data)
            
    # Basic Sysmon mapping fallbacks
    data = event.get("data", {}) if isinstance(event.get("data"), dict) else {}
    win = data.get("win", {}) if isinstance(data.get("win"), dict) else {}
    sysf = win.get("system", {}) if isinstance(win.get("system"), dict) else {}
    
    event_id = str(sysf.get("eventID", "") or sysf.get("EventId", ""))
    if event_id == "1":
        mitre.append("Execution")
    elif event_id == "3":
        mitre.append("Command and Control")
    elif event_id == "11":
        mitre.append("File Creation")
        
    return list(set(mitre))


# ═══════════════════════════════════════════════════════════════════════════
# IPThreatDetector — ML + OTX нэгтгэсэн detector
# ═══════════════════════════════════════════════════════════════════════════

class IPThreatDetector:
    """
    Deeply analyze a Wazuh event using the ML model + OTX blacklist.

    ML model score + OTX data → composite threat classification.
    """

    def __init__(
        self,
        otx_api_key: Optional[str] = None,
        vt_api_key: Optional[str] = None,
        model_path: str = "/opt/wazuh-ml/data/model.joblib",
        otx_cache_ttl: int = 3600,
        severity_boost: bool = True,
        pulse_critical_threshold: int = 5,
    ):
        # OTX Client
        api_key = otx_api_key or os.environ.get("OTX_API_KEY", "")
        self.otx_enabled = bool(api_key)

        if self.otx_enabled:
            try:
                self.otx = OTXClient(
                    api_key=api_key,
                    cache_ttl=otx_cache_ttl,
                )
                logger.info("[Detector] OTX client initialized")
            except Exception as e:
                logger.warning(f"[Detector] OTX init failed: {e}")
                self.otx = None
                self.otx_enabled = False
        else:
            self.otx = None
            logger.warning("[Detector] OTX disabled — no API key")

        # VT Client
        apikey_vt = vt_api_key or os.environ.get("VT_API_KEY", "")
        if apikey_vt:
            self.vt = VTClient(api_key=apikey_vt)
        else:
            self.vt = None
            logger.warning("[Detector] VT disabled — no API key")

        # Process Tracker
        self.tracker = ProcessTracker()

        # ML Model (optional)
        self.model_path = model_path
        self._model_artifact = None
        self.severity_boost = severity_boost
        self.pulse_critical_threshold = pulse_critical_threshold
        
        # Load threshold from .env or fallback to model default
        env_threshold = os.environ.get("DETECTION_THRESHOLD")
        self.detection_threshold = float(env_threshold) if env_threshold else None

        # Stats
        self._stats = {
            "events_processed": 0,
            "ips_checked": 0,
            "blacklisted_found": 0,
            "alerts_raised": 0,
        }

    def _load_model(self):
        """ML model lazy load."""
        if self._model_artifact is None:
            try:
                import joblib
                if os.path.exists(self.model_path):
                    self._model_artifact = joblib.load(self.model_path)
                    logger.info(f"[Detector] ML model loaded: {self.model_path}")
                else:
                    logger.warning(f"[Detector] Model not found: {self.model_path}")
            except Exception as e:
                logger.warning(f"[Detector] Model load failed: {e}")
        return self._model_artifact

    def analyze_event(self, event: dict) -> dict:
        """
        Fully analyze a Wazuh event.

        Returns:
            {
                "event_analyzed": True,
                "ips_found": ["1.2.3.4"],
                "threats": [...],
                "max_severity": "CRITICAL",
                "is_attack": True,
                "ml_score": 0.73,
                "otx_blacklisted": True,
                "combined_score": 0.95,
                "summary": "...",
            }
        """
        self._stats["events_processed"] += 1

        result = {
            "event_analyzed": True,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "ips_found": [],
            "hashes_found": [],
            "mitre": [],
            "threats": [],
            "vt_results": [],
            "max_severity": "NONE",
            "is_attack": False,
            "ml_score": 0.0,
            "risk_score": 0,
            "otx_blacklisted": False,
            "vt_malicious": False,
            "combined_score": 0.0,
            "reasons": [],
            "process_info": {},
            "summary": "",
        }

        # 1.5) Layer 0: Rule Engine (Deterministic)
        fields = extract_sysmon_fields(event)
        
        # Track process if Event ID 1
        if fields.get("event_id") == "1":
            self.tracker.add_process(
                fields.get("process_guid"),
                fields.get("parent_guid"),
                fields.get("image")
            )
            
        rule_match = check_layer0_rules({}, fields) # We'll pass empty features for basic rules
        if rule_match:
            logger.info(f"[Detector] Layer 0 Rule Match: {rule_match['rule_name']}")
            result["is_attack"] = True
            result["max_severity"] = rule_match["severity"]
            result["risk_score"] = 10 if rule_match["severity"] == "CRITICAL" else 8
            result["combined_score"] = 1.0 if rule_match["severity"] == "CRITICAL" else 0.85
            result["reasons"].append(f"Layer 0 Rule: {rule_match['description']}")
            result["mitre"].append(rule_match["mitre_id"])
            result["event_layer"] = "rule_engine"
            # Continue to enrich with IPs/Hashes but skip ML if rule is high severity
        
        # 1) Find IPs and Hashes
        ips = extract_ips_from_event(event)
        file_hashes = extract_hashes_from_event(event)
        mitre_info = extract_mitre_info(event)
        
        public_ips = [ip for ip in ips if not is_private_ip(ip)]
        result["ips_found"] = public_ips
        result["hashes_found"] = file_hashes
        result["mitre"] = mitre_info

        
        # 2) ML model prediction (if available)
        # Pass tracker to build_features for ancestry enrichment
        event_w_tracker = event.copy()
        event_w_tracker["_tracker"] = self.tracker
        row = build_features(event_w_tracker)
        
        ml_score = self._get_ml_score_from_row(row)
        result["ml_score"] = ml_score
        
        # Re-check rules with full features
        rule_match_v2 = check_layer0_rules(row, fields)
        if rule_match_v2 and not rule_match:
             result["reasons"].append(f"Layer 0 Rule: {rule_match_v2['description']}")
             result["mitre"].append(rule_match_v2["mitre_id"])
             result["combined_score"] = max(result["combined_score"], 0.85)

        result["process_info"] = {
            "image": fields.get("image", "Unknown"),
            "parent": fields.get("parent_image", "Unknown"),
            "command": fields.get("command_line", "None"),
            "user": fields.get("user", "Unknown"),
            "ancestry": row.get("ancestry_depth", 0)
        }

        # Behavioral Triggers from features
        for signal in BEHAVIORAL_SIGNALS:
            if row.get(signal):
                # Map internal name to display name
                display_name = signal.replace("has_", "").replace("is_", "").replace("_", " ").title()
                result["reasons"].append(display_name)
        
        if row.get("ancestry_has_office"): result["reasons"].append("Office-to-Shell chain")
        if row.get("ancestry_has_shell") and row.get("ancestry_depth") > 2: result["reasons"].append("Deep shell ancestry")


        # 3) OTX blacklist check
        threats = []
        any_blacklisted = False

        for ip in public_ips:
            self._stats["ips_checked"] += 1
            threat = self._check_ip_threat(ip, ml_score)
            threats.append(threat)
            if threat["blacklisted"]:
                any_blacklisted = True
                self._stats["blacklisted_found"] += 1

        result["threats"] = threats
        result["otx_blacklisted"] = any_blacklisted
        if any_blacklisted: result["reasons"].append("OTX Blacklisted IP")

        # 3.5) VirusTotal Hash Check
        vt_results = []
        any_vt_malicious = False
        for h in file_hashes:
            if self.vt:
                vt_res = self.vt.check_hash(h)
                vt_results.append(vt_res)
                if vt_res.get("malicious", 0) > 0:
                    any_vt_malicious = True
        
        result["vt_results"] = vt_results
        result["vt_malicious"] = any_vt_malicious
        if any_vt_malicious: result["reasons"].append("VT Malicious Hash")

        # 4) Calculate combined score
        combined = self._calculate_combined_score(ml_score, threats, any_vt_malicious, event)

        # ── Ancestry Boost ──
        ancestry = self.tracker.get_ancestry(fields.get("process_guid"))
        for _, parent_img in ancestry[1:]:  # Skip current process
            parent_img = parent_img.lower()
            if parent_img in {"winword.exe", "excel.exe", "outlook.exe"}:
                logger.info(f"[Detector] High-risk ancestry detected: {parent_img}")
                combined = max(combined, 0.85)  # Escalate to HIGH if spawned by Office
                result["reasons"].append(f"Attack chain: {parent_img} ancestry")
                break

        # 4.5) De-risking for Trusted Microsoft Utilities
        is_weak_signal = False
        if row.get("is_signed_ms") or row.get("is_trusted_ms_utility"):
            # If it's a signed utility, check if it has strong malicious signals
            # Strong signals: encoded, hidden window, bypass, lateral movement, etc.
            strong_signals = [
                "has_encoded", "has_hidden_window", "has_bypass",
                "cmd_has_credential_access", "cmd_has_lateral_movement",
                "cmd_has_defense_evasion", "cmd_has_persistence_intent",
                "cmd_has_download_exec", "cmd_has_ransomware_indicator",
                "ancestry_has_office"
            ]
            has_strong_signal = any(row.get(s, 0) > 0 for s in strong_signals)
            
            if not has_strong_signal:
                # If only discovery or basic usage, de-risk
                if row.get("cmd_has_discovery"):
                    image_name = result.get("process_info", {}).get("image", "unknown")
                    logger.info(f"[Detector] De-risking benign discovery utility: {image_name}")
                    combined *= 0.4 # Soften the score significantly
                    is_weak_signal = True
                else:
                    combined *= 0.7 # General de-risking for trusted binaries
        
        result["combined_score"] = combined

        # 5) Determine severity — must happen BEFORE risk_score calculation
        # Load threshold from model if available
        art = self._model_artifact # Already loaded in _get_ml_score_from_row
        model_threshold = art.get("threshold", 0.5) if art else 0.5

        # Use configured threshold if available, otherwise fallback to model default
        alert_threshold = self.detection_threshold if self.detection_threshold is not None else model_threshold

        # Calculate Risk Score (1-10) using the redesigned engine
        result["risk_score"] = calculate_risk_score(combined, alert_threshold, is_weak_signal=is_weak_signal)

        result["is_attack"] = combined >= alert_threshold or any_vt_malicious
        result["max_severity"] = determine_severity_tier(result["risk_score"])

        if result["is_attack"]:
            self._stats["alerts_raised"] += 1

        # 6) Summary
        result["summary"] = self._build_summary(result)

        return result

    def _get_ml_score_from_row(self, row: dict) -> float:
        """Get the score from the ML model using a pre-built feature row."""
        art = self._load_model()
        if not art:
            return 0.0

        try:
            import pandas as pd
            pipe = art["pipeline"]
            cat_cols = art.get("cat_cols", [])
            num_cols = art.get("num_cols", [])

            df = pd.DataFrame([row])

            # Ensure all columns exist
            for col in cat_cols:
                if col not in df.columns: df[col] = "__missing__"
            for col in num_cols:
                if col not in df.columns: df[col] = 0

            # Set dtypes correctly for LGBM
            for c in cat_cols:
                df[c] = df[c].astype("string").fillna("__missing__")
            for c in num_cols:
                df[c] = pd.to_numeric(df[c], errors="coerce").astype(float)

            cols = cat_cols + num_cols
            prob = float(pipe.predict_proba(df[cols])[0][1])
            return prob

        except Exception as e:
            logger.debug(f"[Detector] ML score failed: {e}")
            return 0.0


    def _check_ip_threat(self, ip: str, ml_score: float) -> dict:
        """Check a single IP with OTX."""
        threat = {
            "ip": ip,
            "blacklisted": False,
            "otx_pulse_count": 0,
            "otx_pulse_names": [],
            "otx_country": "unknown",
            "otx_threat_score": 0,
            "otx_malware_count": 0,
            "severity": "NONE",
        }

        if not self.otx_enabled or not self.otx:
            return threat

        try:
            otx_result = self.otx.check_ip(ip)
            threat["blacklisted"] = otx_result.get("blacklisted", False)
            threat["otx_pulse_count"] = otx_result.get("pulse_count", 0)
            threat["otx_pulse_names"] = otx_result.get("pulse_names", [])
            threat["otx_country"] = otx_result.get("country", "unknown")
            threat["otx_threat_score"] = otx_result.get("threat_score", 0)
            threat["otx_malware_count"] = otx_result.get("malware_count", 0)

            # Severity
            if threat["blacklisted"]:
                if threat["otx_pulse_count"] >= self.pulse_critical_threshold:
                    threat["severity"] = "CRITICAL"
                elif threat["otx_threat_score"] >= 3:
                    threat["severity"] = "CRITICAL"
                elif threat["otx_malware_count"] > 0:
                    threat["severity"] = "HIGH"
                elif threat["otx_pulse_count"] > 0:
                    threat["severity"] = "HIGH"
                else:
                    threat["severity"] = "MEDIUM"

        except Exception as e:
            logger.warning(f"[Detector] OTX check failed for {ip}: {e}")

        return threat

    def _calculate_combined_score(self, ml_score: float, threats: list, any_vt_malicious: bool, event: dict) -> float:
        """ML score + OTX data + VT data → composite score."""
        if any_vt_malicious:
            return 1.0
        any_blacklisted = any(t.get("blacklisted", False) for t in threats)
        if any_blacklisted:
            if ml_score > 0.4: return max(ml_score, 0.95)
            return 0.85
        return ml_score

    def _determine_severity(self, combined: float, vt_malicious: bool, threshold: float = 0.5) -> str:
        """Determine severity using the standardized tiered engine."""
        risk_score = calculate_risk_score(combined, threshold)
        return determine_severity_tier(risk_score)

    def _build_summary(self, result: dict) -> str:
        """Human-readable summary."""
        if not result["is_attack"]:
            return f"Clean — {len(result['ips_found'])} IPs, {len(result['hashes_found'])} Hashes checked, no threats"

        parts = []
        parts.append(f"🚨 THREAT DETECTED [{result['max_severity']}]")
        
        pi = result.get("process_info", {})
        if pi:
            parts.append("──────────────────────────────────────────")
            parts.append(f"   Process:  {pi.get('image', 'Unknown')} (Parent: {pi.get('parent', 'Unknown')})")
            parts.append(f"   Command:  {pi.get('command', 'None')}")
            parts.append(f"   User:     {pi.get('user', 'Unknown')}")
            parts.append("──────────────────────────────────────────")
        
        parts.append(f"   Combined Score: {result['combined_score']:.2f} (ML: {result['ml_score']:.2f})")
        parts.append(f"   Risk Score:     {result.get('risk_score', 0)} / 10")
        
        if result.get("reasons"):
            parts.append(f"   Triggers: {', '.join(result['reasons'])}")
        
        if result['mitre']:
            parts.append(f"   MITRE Mapping: {', '.join(result['mitre'])}")
            
        parts.append(f"   VT Malicious: {result.get('vt_malicious', False)}")
        parts.append(f"   OTX Blacklisted: {result.get('otx_blacklisted', False)}")

        for vt in result.get("vt_results", []):
            if vt.get("malicious", 0) > 0:
                engine_count = vt.get("malicious")
                name = vt.get("names", ["Unknown"])[0] if vt.get("names") else "Unknown"
                parts.append(f"   ☠️ VT Match: {vt['hash']} ({engine_count} engines flagged as {name})")

        for t in result.get("threats", []):
            if t["blacklisted"]:
                parts.append(f"   ⚠ {t['ip']} ({t['otx_country']})")
                parts.append(f"     Pulses: {t['otx_pulse_count']}")
                if t["otx_pulse_names"]:
                    for name in t["otx_pulse_names"][:3]:
                        parts.append(f"       - {name}")

        return "\n".join(parts)

    @property
    def stats(self) -> dict:
        return self._stats.copy()

    def close(self):
        """Cleanup."""
        if self.otx:
            self.otx.close()
        if self.vt:
            self.vt.close()


# ═══════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════

def main():
    """CLI mode — read and analyze from an event JSON file."""
    import argparse

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    parser = argparse.ArgumentParser(description="IP Threat Detector (ML + OTX)")
    parser.add_argument("--event-file", help="JSON event file to analyze")
    parser.add_argument("--ip", help="Single IP to check via OTX")
    parser.add_argument("--model", default="/opt/wazuh-ml/data/model.joblib")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    detector = IPThreatDetector(model_path=args.model)

    try:
        if args.ip:
            # Direct IP check
            if detector.otx_enabled:
                result = detector.otx.check_ip(args.ip)
                if args.json:
                    print(json.dumps(result, indent=2, ensure_ascii=False))
                else:
                    print(detector.otx.get_threat_summary(args.ip))
            else:
                print("❌ OTX API key is not configured!")

        elif args.event_file:
            with open(args.event_file, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                        result = detector.analyze_event(event)
                        if args.json:
                            print(json.dumps(result, indent=2, ensure_ascii=False))
                        else:
                            if result["is_attack"]:
                                print(result["summary"])
                                print()
                    except json.JSONDecodeError:
                        continue

        else:
            parser.print_help()

        print(f"\n[Stats] {detector.stats}")
    finally:
        detector.close()


if __name__ == "__main__":
    main()
