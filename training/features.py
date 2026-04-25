#!/usr/bin/env python3
"""
Wazuh Sysmon ML — Feature Engineering Module
═══════════════════════════════════════════════════════════════════════════════
Single source of truth for all feature extraction logic.

Extracted from bootstrap_train.py and enhanced with:
  - image_risk_class / parent_risk_class (replaces raw process names)
  - Command-line intent features (credential, lateral, evasion, persistence)
  - User type normalization
  - Ancestry-aware features (when ProcessTracker available)
  - Clean separation of feature families

Usage:
    from training.features import build_features, FEATURE_SCHEMA
    row = build_features(sysmon_event)
"""

import re
import math
import ntpath
import logging
from typing import Dict, Optional, Set

logger = logging.getLogger("features")

# ═══════════════════════════════════════════════════════════════════════════
# 1. CONSTANTS & THREAT INTELLIGENCE
# ═══════════════════════════════════════════════════════════════════════════

# Static LOLBins fallback — dynamically enriched via update_lol_bins()
LOL_BINS: Set[str] = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
    "bitsadmin.exe", "wmic.exe", "schtasks.exe", "msiexec.exe",
    "odbcconf.exe", "installutil.exe", "regasm.exe", "regsvcs.exe",
    "xwizard.exe", "mavinject.exe", "msconfig.exe",
    "vssadmin.exe", "wbadmin.exe", "bcdedit.exe", "wevtutil.exe",
    "procdump.exe", "tasklist.exe", "reg.exe",
}

KNOWN_GOOD_PARENT_CHILD = {
    ("services.exe", "svchost.exe"),
    ("svchost.exe", "taskhostw.exe"),
    ("svchost.exe", "rundll32.exe"),
    ("svchost.exe", "msiexec.exe"),
    ("winlogon.exe", "userinit.exe"),
    ("winlogon.exe", "dwm.exe"),
    ("smss.exe", "csrss.exe"),
    ("smss.exe", "winlogon.exe"),
    ("wininit.exe", "lsass.exe"),
    ("wininit.exe", "services.exe"),
    ("explorer.exe", "cmd.exe"),
    ("explorer.exe", "powershell.exe"),
    ("msmpeng.exe", "mpcmdrun.exe"),
    ("msmpeng.exe", "wevtutil.exe"),
    ("mousocoreworker.exe", "wuauclt.exe"),
    ("microsoftedgeupdate.exe", "microsoftedgeupdate.exe"),
}

SUSPICIOUS_PARENT_CHILD = {
    ("winword.exe", "cmd.exe"),
    ("winword.exe", "powershell.exe"),
    ("excel.exe", "cmd.exe"),
    ("excel.exe", "powershell.exe"),
    ("outlook.exe", "cmd.exe"),
    ("outlook.exe", "powershell.exe"),
    ("winword.exe", "wscript.exe"),
    ("excel.exe", "wscript.exe"),
    ("iexplore.exe", "cmd.exe"),
    ("chrome.exe", "cmd.exe"),
    ("msedge.exe", "cmd.exe"),
    ("lsass.exe", "cmd.exe"),
    ("services.exe", "cmd.exe"),
}

PERSISTENCE_PATHS = [
    r"\\run\\", r"\\runonce\\", r"\\run services\\",
    r"\\policies\\explorer\\run\\",
    r"\\winlogon\\", r"\\image file execution options\\",
    r"\\appinit_dlls", r"\\shell\\open\\command",
    r"\\browser helper objects\\",
    r"\\active setup\\installed components\\",
    r"\\system\\currentcontrolset\\services\\",
    r"\\schedule\\taskcache\\",
    r"\\environment\\userinitmprlogonscript",
]

MALWARE_PORTS = {4444, 4445, 1337, 1338, 31337, 8888, 9999, 2222, 6666}
LEGIT_PORTS = {80, 443, 8080, 8443, 53, 22, 25, 587, 143, 993}

SUSPICIOUS_PATTERNS = [
    r"-enc\b", r"-encodedcommand\b", r"frombase64string",
    r"invoke-expression", r"\biex\b", r"downloadstring",
    r"downloadfile", r"net\.webclient",
    r"invoke-webrequest", r"start-bitstransfer",
    r"\\appdata\\", r"\\temp\\",
    r"\bregsvr32\b.*scrobj", r"\bmshta\b.*http",
    r"\bcmd /c\b", r"\b-nop\b", r"\b-w hidden\b", r"\b-windowstyle hidden\b",
    r"bypass", r"-noprofile", r"-ep\s+bypass\b",
    r"[A-Za-z0-9+/]{40,}={0,2}",
    r"\.ps1\b", r"\.vbs\b", r"\.bat\b", r"\.cmd\b", r"\.js\b", r"\.wsf\b",
    r"\.pif\b", r"\.scr\b",
    r"\\\\[a-zA-Z0-9_.-]+\\[a-zA-Z0-9_.-]+",
    r"delete shadows", r"resize shadowstorage",
    r"recoveryenabled no", r"ignoreallfailures", r"cleartcl",
    r"mimikatz", r"sekurlsa", r"logonpasswords", r"lsadump", r"samdump",
    r"invoke-command", r"enter-pssession", r"net use", r"\\\\c\$",
]

ALLOWED_EVENT_IDS = {"1", "3", "7", "11", "12", "13", "22"}

# Known benign system processes
KNOWN_SYSTEM_PROCESSES = {
    "svchost.exe", "lsass.exe", "services.exe", "csrss.exe", "smss.exe",
    "wininit.exe", "winlogon.exe", "dwm.exe", "taskhostw.exe", "sihost.exe",
    "runtimebroker.exe", "searchhost.exe", "ctfmon.exe", "dllhost.exe",
    "spoolsv.exe", "msdtc.exe", "vds.exe", "wmiprvse.exe",
    "audiodg.exe", "fontdrvhost.exe", "registry", "system",
    "searchindexer.exe", "searchfilterhost.exe", "searchprotocolhost.exe",
    "userinit.exe", "printfilterpipelinesvc.exe",
}

OFFICE_APPS = {"winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe", "onenote.exe"}
BROWSER_APPS = {"chrome.exe", "firefox.exe", "msedge.exe", "iexplore.exe", "brave.exe"}
SHELL_APPS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe"}

# Safe/Discovery Windows utilities (signed by MS, common for admins)
TRUSTED_MS_UTILITIES = {
    "whoami.exe", "hostname.exe", "ipconfig.exe", "net.exe", "net1.exe",
    "tasklist.exe", "systeminfo.exe", "sc.exe", "nslookup.exe", "nbtstat.exe",
    "arp.exe", "route.exe", "getmac.exe", "gpresult.exe", "qwinsta.exe",
}

LOLBAS_API_URL = "https://lolbas-project.github.io/api/lolbas.json"


# ═══════════════════════════════════════════════════════════════════════════
# 2. HELPER FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════════

def safe_lower(x) -> str:
    return str(x).lower() if x is not None else ""


def basename_win(x) -> str:
    x = str(x).strip().strip('"') if x else ""
    return ntpath.basename(x).lower() if x else ""


def pick(d, *names):
    for n in names:
        if isinstance(d, dict) and n in d and d[n] not in ("", None):
            return d[n]
    return ""


def cmd_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    total = len(s)
    return -sum((v / total) * math.log2(v / total) for v in freq.values())


def cmd_special_char_ratio(s: str) -> float:
    if not s:
        return 0.0
    special = sum(1 for c in s if c in r'^|&;<>(){}[]$%@!~`"\'\\/')
    return special / len(s)


def registry_depth(path: str) -> int:
    return path.count("\\") if path else 0


def registry_hive(path: str) -> str:
    p = safe_lower(path)
    for hive in ["hklm", "hkcu", "hku", "hkcr", "hkcc"]:
        if p.startswith(hive) or f"\\{hive}\\" in p or f"\\registry\\{hive[2:]}" in p:
            return hive
    return "other"


def is_persistence_registry(path: str) -> int:
    p = safe_lower(path)
    return int(any(re.search(pat, p) for pat in PERSISTENCE_PATHS))


def suspicious_pattern_count(cmd: str) -> int:
    c = safe_lower(cmd)
    return sum(1 for p in SUSPICIOUS_PATTERNS if re.search(p, c))


def update_lol_bins():
    """Dynamically enrich LOL_BINS from the LOLBAS API."""
    global LOL_BINS
    original_count = len(LOL_BINS)
    try:
        import requests
        resp = requests.get(LOLBAS_API_URL, timeout=10)
        resp.raise_for_status()
        fetched = {
            entry.get("Name", "").strip().lower()
            for entry in resp.json()
            if entry.get("Name", "").strip().lower().endswith(".exe")
        }
        if fetched:
            LOL_BINS = LOL_BINS | fetched
            logger.info(f"[LOLBAS] Loaded {len(LOL_BINS)} binaries "
                        f"(+{len(LOL_BINS) - original_count} from API)")
    except Exception as e:
        logger.warning(f"[LOLBAS] Fetch failed ({e}), using {original_count} hardcoded")


# ═══════════════════════════════════════════════════════════════════════════
# 3. NEW BEHAVIORAL FEATURES
# ═══════════════════════════════════════════════════════════════════════════

def image_risk_class(img: str) -> str:
    """Classify process image into behavioral risk tiers.

    Replaces raw image name (which the model memorizes) with a small
    set of semantic categories that generalize across environments.
    """
    if not img:
        return "unknown"
    if img in LOL_BINS:
        return "lolbin"
    if img in SHELL_APPS:
        return "shell"
    if img in OFFICE_APPS:
        return "office"
    if img in BROWSER_APPS:
        return "browser"
    if img in KNOWN_SYSTEM_PROCESSES:
        return "system"
    if img.endswith(".exe"):
        return "other_exe"
    return "unknown"


def user_type(user: str) -> str:
    """Normalize user identity into behavioral categories."""
    u = safe_lower(user)
    if "system" in u or "nt authority" in u:
        return "system"
    if "service" in u or "network service" in u or "local service" in u:
        return "service"
    if "admin" in u:
        return "admin"
    if u in ("", "__none__", "none"):
        return "unknown"
    return "standard"


def cmd_intent_features(cmd: str) -> Dict[str, int]:
    """Detect specific attack intents from command-line semantics.

    Each feature maps to a MITRE ATT&CK tactic, making the model
    learn *intent* rather than *syntax*.
    """
    c = safe_lower(cmd)
    return {
        # T1003 - Credential Access
        "cmd_has_credential_access": int(any(kw in c for kw in [
            "mimikatz", "sekurlsa", "logonpasswords", "lsadump", "samdump",
            "hashdump", "procdump", "ntds.dit", "sam database",
        ])),
        # T1570/T1021 - Lateral Movement
        "cmd_has_lateral_movement": int(any(kw in c for kw in [
            "psexec", "invoke-command", "enter-pssession", "wmic /node",
            "net use", "winrm", "\\\\c$", "\\\\admin$",
        ])),
        # T1562/T1027 - Defense Evasion
        "cmd_has_defense_evasion": int(any(kw in c for kw in [
            "bypass", "-w hidden", "-windowstyle hidden", "-noprofile",
            "-nop ", "disable-defender", "tamperprotection",
            "set-mppreference", "-disablerealtimemonitoring",
        ])),
        # T1053/T1543 - Persistence
        "cmd_has_persistence_intent": int(any(kw in c for kw in [
            "schtasks /create", "sc create", "reg add", "new-service",
            "\\run\\", "\\runonce\\", "startup",
        ])),
        # T1082/T1016 - Discovery
        "cmd_has_discovery": int(any(kw in c for kw in [
            "whoami", "ipconfig", "systeminfo", "net user", "net group",
            "nltest", "query user", "arp -a", "net localgroup",
            "dsquery", "net view",
        ])),
        # T1105 - Download + Execute
        "cmd_has_download_exec": int(
            any(kw in c for kw in [
                "downloadstring", "downloadfile", "invoke-webrequest",
                "start-bitstransfer", "certutil", "wget", "curl",
            ]) and any(kw in c for kw in [
                "exec", "start", "invoke", "iex", "|", "bypass",
            ])
        ),
        # T1490 - Inhibit System Recovery (Ransomware)
        "cmd_has_ransomware_indicator": int(any(kw in c for kw in [
            "delete shadows", "resize shadowstorage",
            "recoveryenabled no", "ignoreallfailures",
            "bcdedit", "wbadmin delete",
        ])),
    }


# ═══════════════════════════════════════════════════════════════════════════
# 4. SYSMON EVENT PARSER
# ═══════════════════════════════════════════════════════════════════════════

def normalize_input_event(obj: dict) -> dict:
    """If already Sysmon-like → return as is. If flat Windows Security → convert."""
    if isinstance(obj, dict):
        data = obj.get("data")
        if isinstance(data, dict) and isinstance(data.get("win"), dict):
            return obj

        eid = str(obj.get("EventID") or obj.get("event_id", ""))
        if eid == "4688":
            return {"data": {"win": {
                "system": {"eventID": "1"},
                "eventdata": {
                    "Image": obj.get("NewProcessName") or obj.get("ProcessName", ""),
                    "ParentImage": obj.get("ParentProcessName", ""),
                    "CommandLine": obj.get("CommandLine", ""),
                    "User": obj.get("SubjectUserName", ""),
                },
            }}}
        if eid in {"5156", "5158", "5157"}:
            return {"data": {"win": {
                "system": {"eventID": "3"},
                "eventdata": {
                    "Image": obj.get("Application") or obj.get("ProcessName", ""),
                    "DestinationIp": str(obj.get("DestAddress") or obj.get("DestinationAddress", "")),
                    "DestinationPort": str(obj.get("DestPort") or obj.get("DestinationPort", "")),
                    "SourceIp": str(obj.get("SourceAddress") or obj.get("SourceIp", "")),
                    "User": obj.get("SubjectUserName", ""),
                },
            }}}
        if eid == "4663":
            # Accessing object (file/registry)
            obj_type = safe_lower(obj.get("ObjectType", ""))
            if "file" in obj_type:
                return {"data": {"win": {
                    "system": {"eventID": "11"},
                    "eventdata": {
                        "TargetFilename": obj.get("ObjectName", ""),
                        "Image": obj.get("ProcessName", ""),
                    },
                }}}
        # OTRF frequently has EventID 7 (Image Load)
        if eid == "7":
             return obj # Already Sysmon-like usually
    return obj


def extract_sysmon_fields(obj: dict) -> dict:
    """Extract normalized fields from a Sysmon/Wazuh JSON event."""
    obj = normalize_input_event(obj)

    rule = obj.get("rule", {})
    agent = obj.get("agent", {})
    decoder = obj.get("decoder", {})
    data = obj.get("data", {}) if isinstance(obj.get("data"), dict) else {}
    win = data.get("win", {}) if isinstance(data.get("win"), dict) else {}
    sysf = win.get("system", {}) if isinstance(win.get("system"), dict) else {}
    evt = win.get("eventdata", {}) if isinstance(win.get("eventdata"), dict) else {}

    # If the above resulted in an empty event, check if the input is a flat record (e.g. from CSV)
    is_flat = not evt and not sysf
    
    provider = pick(sysf, "providerName")
    if not provider and isinstance(sysf.get("provider"), dict):
        provider = pick(sysf["provider"], "name", "Name")
    if not provider and is_flat:
        provider = pick(obj, "provider", "SourceName")

    event_id = str(
        pick(sysf, "eventID", "EventId", "EventID")
        or pick(evt, "eventID", "EventId", "EventID")
        or pick(obj, "event_id", "EventId", "EventID", "EventRecordID")
    )

    return {
        "agent_id": str(agent.get("id", "") or obj.get("Hostname", "") or obj.get("agent_id", "")),
        "agent_name": str(agent.get("name", "") or obj.get("host", "") or obj.get("agent_name", "")),
        "rule_id": str(rule.get("id", "") or obj.get("rule_id", "")),
        "rule_level": str(rule.get("level", "") or obj.get("rule_level", "")),
        "decoder_name": str(decoder.get("name", "") or obj.get("SourceModuleName", "") or obj.get("decoder_name", "")),
        "provider": str(provider or obj.get("SourceName", "")),
        "channel": str(pick(sysf, "channel", "Channel") or obj.get("channel", "") or obj.get("Channel", "")),
        "event_id": event_id,
        "image": basename_win(pick(evt, "image", "Image") or obj.get("image", "") or obj.get("Image", "")),
        "image_path": str(pick(evt, "image", "Image") or obj.get("image_path", "") or obj.get("image", "") or obj.get("Image", "")).lower(),
        "parent_image": basename_win(pick(evt, "parentImage", "ParentImage") or obj.get("parent_image", "") or obj.get("ParentImage", "")),
        "parent_path": str(pick(evt, "parentImage", "ParentImage") or obj.get("parent_path", "") or obj.get("parent_image", "") or obj.get("ParentImage", "")).lower(),
        "command_line": str(pick(evt, "commandLine", "CommandLine") or obj.get("command_line", "") or obj.get("CommandLine", "")),
        "user": str(pick(evt, "user", "User") or obj.get("user", "") or obj.get("AccountName", "")),
        "integrity": str(pick(evt, "integrityLevel", "IntegrityLevel") or obj.get("integrity", "") or obj.get("IntegrityLevel", "")),
        "destination_ip": str(pick(evt, "destinationIp", "DestinationIp") or obj.get("destination_ip", "") or obj.get("DestinationIp", "")),
        "destination_port": str(pick(evt, "destinationPort", "DestinationPort") or obj.get("destination_port", "") or obj.get("DestinationPort", "")),
        "target_object": str(pick(evt, "targetObject", "TargetObject", "TargetFilename") or obj.get("target_object", "") or obj.get("TargetObject", "") or obj.get("TargetFilename", "")),
        "query_name": str(pick(evt, "queryName", "QueryName") or obj.get("query_name", "") or obj.get("QueryName", "")),
        "hashes": str(pick(evt, "hashes", "Hashes") or obj.get("hashes", "") or obj.get("Hashes", "")),
        "process_guid": str(pick(evt, "processGuid", "ProcessGuid") or obj.get("process_guid", "") or obj.get("ProcessGuid", "")),
        "parent_guid": str(pick(evt, "parentProcessGuid", "ParentProcessGuid") or obj.get("parent_guid", "") or obj.get("ParentProcessGuid", "")),
    }



def is_sysmon_event(f: dict) -> bool:
    """Check if parsed fields represent a valid Sysmon event."""
    eid = str(f["event_id"])
    if eid not in ALLOWED_EVENT_IDS:
        return False
    if eid in {"1", "3"} and not f["image"]:
        return False
    if eid in {"12", "13"} and not f["target_object"]:
        return False
    if eid == "22" and not f["query_name"]:
        return False
    if eid == "11" and not f["image"]:
        return False
    if eid == "7" and not f["image"]:
        return False
    return True


# ═══════════════════════════════════════════════════════════════════════════
# 5. BUILD FEATURE ROW
# ═══════════════════════════════════════════════════════════════════════════

def build_features(obj: dict, include_label: bool = False) -> dict:
    """Extract all features from a Sysmon event JSON.

    This is the primary entry point for feature engineering.
    Returns a flat dict suitable for DataFrame construction.

    Args:
        obj: Raw Sysmon/Wazuh JSON event.
        include_label: If True, include weak_label in the output.

    Returns:
        Dict of feature name → value.
    """
    f = extract_sysmon_fields(obj)
    cmd = safe_lower(f["command_line"])
    img = safe_lower(f["image"])
    par = safe_lower(f["parent_image"])
    tgt = safe_lower(f["target_object"])
    eid = str(f["event_id"])

    try:
        port = int(f["destination_port"])
    except (ValueError, TypeError):
        port = -1

    pair = (par, img)
    parent_child_good = int(pair in KNOWN_GOOD_PARENT_CHILD)
    parent_child_bad = int(pair in SUSPICIOUS_PARENT_CHILD)

    tokens = cmd.split() if cmd else []
    n_tokens = len(tokens)
    entropy = cmd_entropy(cmd)
    sp_ratio = cmd_special_char_ratio(cmd)
    pat_count = suspicious_pattern_count(cmd)

    reg_dep = registry_depth(tgt) if eid in {"12", "13"} else -1
    reg_hv = registry_hive(tgt) if eid in {"12", "13"} else "none"
    reg_persist = is_persistence_registry(tgt)

    file_ext = ""
    if eid == "11" and "." in tgt:
        file_ext = tgt.rsplit(".", 1)[-1][:10]

    port_is_malware = int(port in MALWARE_PORTS)
    port_is_legit = int(port in LEGIT_PORTS)
    port_is_high = int(port > 49151)

    usr = safe_lower(f["user"])

    cmd_len = len(f["command_line"])
    cmd_len_bucket = (
        "empty" if cmd_len == 0 else
        "short" if cmd_len < 50 else
        "medium" if cmd_len < 200 else
        "long" if cmd_len < 500 else
        "verylong"
    )

    qname = safe_lower(f["query_name"])
    query_is_ip_like = int(bool(re.search(r"\d+\.\d+\.\d+\.\d+", qname)))
    query_label_count = qname.count(".")
    query_len = len(qname)

    trusted_paths = ["c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\program files\\"]
    img_path = f.get("image_path", "")
    par_path = f.get("parent_path", "")
    is_trusted_path = int(any(img_path.startswith(tp) for tp in trusted_paths))
    is_trusted_parent_path = int(any(par_path.startswith(tp) for tp in trusted_paths))
    
    # Heuristic for Signed Microsoft Binary (Path + Name)
    is_signed_ms = int(is_trusted_path and (img in KNOWN_SYSTEM_PROCESSES or img in TRUSTED_MS_UTILITIES))
    is_trusted_ms_utility = int(img in TRUSTED_MS_UTILITIES)

    has_unc_path = int(bool(re.search(r"\\\\[a-zA-Z0-9_.-]+\\[a-zA-Z0-9_.-]+", cmd)))
    has_script_extension = int(bool(re.search(r"\.(ps1|vbs|bat|cmd|js|wsf|pif|scr)\b", cmd)))

    # --- Intent features (NEW) ---
    intent = cmd_intent_features(f["command_line"])

    row = {
        # ── Categorical (transformed) ──
        "event_id": eid,
        "image_risk_class": image_risk_class(img),
        "parent_risk_class": image_risk_class(par) if par else "unknown",
        "user_type": user_type(usr),
        "reg_hive": reg_hv,
        "file_ext": file_ext if file_ext else "__none__",
        "cmd_len_bucket": cmd_len_bucket,

        # ── Numeric: Command-line behavioral ──
        "command_len": cmd_len,
        "cmd_entropy": round(entropy, 4),
        "cmd_special_ratio": round(sp_ratio, 4),
        "cmd_token_count": n_tokens,
        "cmd_pattern_count": pat_count,

        # ── Numeric: Registry ──
        "reg_depth": reg_dep,

        # ── Numeric: DNS ──
        "query_len": query_len,
        "query_label_count": query_label_count,

        # ── Binary: Core behavioral flags ──
        "has_encoded": int("-enc" in cmd or "-encodedcommand" in cmd),
        "has_http": int("http://" in cmd or "https://" in cmd),
        "has_temp_path": int("\\temp\\" in cmd or "\\appdata\\" in cmd),
        "has_pipe_redirect": int("|" in cmd or ">" in cmd or "<" in cmd),
        "has_bypass": int("bypass" in cmd or "-noprofile" in cmd),
        "has_hidden_window": int("-w hidden" in cmd or "-windowstyle hidden" in cmd),
        "is_lolbin": int(img in LOL_BINS),
        "is_trusted_path": is_trusted_path,
        "is_trusted_parent_path": is_trusted_parent_path,
        "is_signed_ms": is_signed_ms,
        "is_trusted_ms_utility": is_trusted_ms_utility,
        "has_unc_path": has_unc_path,
        "has_script_extension": has_script_extension,
        "parent_office_spawn": int(par in OFFICE_APPS),
        "parent_is_lolbin": int(par in LOL_BINS),
        "persistence_runkey": reg_persist,

        # ── Binary: Event type flags ──
        "is_network_event": int(eid == "3"),
        "is_process_create": int(eid == "1"),
        "is_file_create": int(eid == "11"),
        "is_registry_event": int(eid in {"12", "13"}),
        "is_dns_event": int(eid == "22"),

        # ── Binary: Context flags ──
        "parent_child_good": parent_child_good,
        "parent_child_bad": parent_child_bad,
        "port_is_malware": port_is_malware,
        "query_is_ip_like": query_is_ip_like,

        # ── Intent features (NEW) ──
        **intent,
    }

    # --- Ancestry features (NEW - Phase 2) ---
    tracker = obj.get("_tracker")
    p_guid = f.get("process_guid")
    anc_feat = get_ancestry_features(tracker, p_guid)
    row.update(anc_feat)

    if include_label:
        row["label"] = weak_label(f)

    return row

def get_ancestry_features(tracker, guid: str) -> dict:
    """Walk ancestry and extract risk signals if tracker is available."""
    if not tracker or not guid:
        return {
            "ancestry_depth": 0, "ancestry_has_office": 0,
            "ancestry_has_shell": 0, "ancestry_lolbin_count": 0,
        }
    try:
        chain = tracker.get_ancestry(guid)
        images = [basename_win(img) for _, img in chain]
        return {
            "ancestry_depth": len(chain),
            "ancestry_has_office": int(any(img in OFFICE_APPS for img in images)),
            "ancestry_has_shell": int(any(img in SHELL_APPS for img in images)),
            "ancestry_lolbin_count": sum(1 for img in images if img in LOL_BINS),
        }
    except Exception:
        return {
            "ancestry_depth": 0, "ancestry_has_office": 0,
            "ancestry_has_shell": 0, "ancestry_lolbin_count": 0,
        }


# ═══════════════════════════════════════════════════════════════════════════
# 6. WEAK LABELING (heuristic, used when no ground-truth labels available)
# ═══════════════════════════════════════════════════════════════════════════

def weak_label(f: dict) -> int:
    """Heuristic labeling with 3-tier confidence scoring.

    Tier A (deterministic): score = 10, return immediately
    Tier B (strong heuristic): score += 4-6
    Tier C (supporting evidence): score += 1-3
    Label=1 only if score >= 7
    """
    image = safe_lower(f["image"])
    parent = safe_lower(f["parent_image"])
    cmd = safe_lower(f["command_line"])
    target = safe_lower(f["target_object"])
    eid = str(f["event_id"])
    score = 0

    # Tier A: Deterministic
    if image in {"procdump.exe", "taskmgr.exe"} and "lsass" in cmd:
        return 1
    if any(kw in cmd for kw in ["mimikatz", "sekurlsa", "logonpasswords", "lsadump", "samdump"]):
        return 1
    if "vssadmin" in image and "delete" in cmd and "shadow" in cmd:
        return 1
    if "wevtutil" in image and any(x in cmd for x in ["cl ", "clear-log"]):
        return 1

    # Tier B: Strong heuristics
    try:
        if int(f.get("rule_level", 0)) >= 12:
            score += 5
    except (ValueError, TypeError):
        pass

    if ("powershell" in image or "pwsh" in image) and any(
        x in cmd for x in ["-enc", "-encodedcommand", "downloadstring", "iex", "invoke-expression"]
    ):
        score += 6

    if parent in OFFICE_APPS and image in LOL_BINS:
        score += 5

    if (parent, image) in SUSPICIOUS_PARENT_CHILD:
        score += 3

    if eid in {"12", "13"} and is_persistence_registry(target):
        if image not in {"explorer.exe", "msiexec.exe", "regedit.exe"}:
            score += 4

    # Tier C: Supporting evidence
    if image in LOL_BINS:
        score += 2

    pat_count = suspicious_pattern_count(cmd)
    score += min(pat_count * 1, 4)

    if image == "rundll32.exe" and ("http" in cmd or "javascript:" in cmd):
        score += 3
    if "cmd.exe" in image and "/c" in cmd and "http" in cmd:
        score += 3

    # Trusted path penalty
    trusted_paths = ["c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\program files\\"]
    img_path = f.get("image_path", "")
    if any(img_path.startswith(tp) for tp in trusted_paths) and image not in LOL_BINS:
        score = max(0, score - 4)

    return 1 if score >= 7 else 0


# ═══════════════════════════════════════════════════════════════════════════
# 7. FEATURE SCHEMA (for pipeline construction)
# ═══════════════════════════════════════════════════════════════════════════

# These define the feature families used by the model pipeline
CATEGORICAL_FEATURES = [
    "event_id", "image_risk_class", "parent_risk_class",
    "user_type", "reg_hive", "file_ext", "cmd_len_bucket",
]

NUMERIC_FEATURES = [
    "command_len", "cmd_entropy", "cmd_special_ratio", "cmd_token_count",
    "cmd_pattern_count", "reg_depth", "query_len", "query_label_count",
    "has_encoded", "has_http", "has_temp_path", "has_pipe_redirect",
    "has_bypass", "has_hidden_window", "is_lolbin",
    "is_trusted_path", "is_trusted_parent_path",
    "is_signed_ms", "is_trusted_ms_utility",
    "has_unc_path", "has_script_extension",
    "parent_office_spawn", "parent_is_lolbin", "persistence_runkey",
    "is_network_event", "is_process_create", "is_file_create",
    "is_registry_event", "is_dns_event",
    "parent_child_good", "parent_child_bad", "port_is_malware",
    "query_is_ip_like",
    # Intent features
    "cmd_has_credential_access", "cmd_has_lateral_movement",
    "cmd_has_defense_evasion", "cmd_has_persistence_intent",
    "cmd_has_discovery", "cmd_has_download_exec",
    "cmd_has_ransomware_indicator",
    # Ancestry features
    "ancestry_depth", "ancestry_has_office",
    "ancestry_has_shell", "ancestry_lolbin_count",
]

ALL_FEATURES = CATEGORICAL_FEATURES + NUMERIC_FEATURES

# Behavioral signals used for label quality assessment
BEHAVIORAL_SIGNALS = [
    "has_encoded", "has_http", "has_temp_path", "has_bypass",
    "has_hidden_window", "is_lolbin", "parent_office_spawn",
    "parent_child_bad", "port_is_malware", "cmd_pattern_count",
    "persistence_runkey",
    "cmd_has_credential_access", "cmd_has_lateral_movement",
    "cmd_has_defense_evasion", "cmd_has_persistence_intent",
    "cmd_has_discovery", "cmd_has_download_exec",
    "cmd_has_ransomware_indicator",
]
