"""
EVTX → Sysmon-like JSON converter.
Reads all .evtx files from EVTX-ATTACK-SAMPLES and converts to
the Wazuh/Sysmon JSON schema that bootstrap_train.py expects.
"""
import os
import json
import glob
from pathlib import Path

try:
    from Evtx.Evtx import Evtx
    from Evtx.Views import evtx_file_xml_view
    import xml.etree.ElementTree as ET
except ImportError:
    print("ERROR: pip install python-evtx")
    exit(1)

EVTX_DIR = "/opt/wazuh-ml/datasets/evtx/EVTX-ATTACK-SAMPLES"
OUT_FILE = "/opt/wazuh-ml/datasets/evtx/evtx_attack_converted.jsonl"

SYSMON_EVENT_IDS = {"1", "3", "11", "12", "13", "22"}

NS = {
    "ev": "http://schemas.microsoft.com/win/2004/08/events/event"
}

def parse_evtx_record(xml_str):
    try:
        root = ET.fromstring(xml_str)
        system = root.find("ev:System", NS)
        if system is None:
            return None

        event_id = system.findtext("ev:EventID", default="", namespaces=NS)
        if event_id not in SYSMON_EVENT_IDS:
            return None

        event_data = root.find("ev:EventData", NS)
        fields = {}
        if event_data is not None:
            for data in event_data.findall("ev:Data", NS):
                name = data.get("Name", "")
                value = data.text or ""
                fields[name] = value

        sysmon_obj = {
            "data": {
                "win": {
                    "system": {"eventID": event_id},
                    "eventdata": {
                        "Image": fields.get("Image", ""),
                        "ParentImage": fields.get("ParentImage", ""),
                        "CommandLine": fields.get("CommandLine", ""),
                        "User": fields.get("User", ""),
                        "IntegrityLevel": fields.get("IntegrityLevel", ""),
                        "DestinationIp": fields.get("DestinationIp", ""),
                        "DestinationPort": fields.get("DestinationPort", ""),
                        "TargetObject": fields.get("TargetObject", ""),
                        "TargetFilename": fields.get("TargetFilename", ""),
                        "QueryName": fields.get("QueryName", ""),
                        "Hashes": fields.get("Hashes", ""),
                    }
                }
            },
            "_source": "evtx-attack-samples",
            "_forced_label": 1   # All EVTX-ATTACK-SAMPLES are confirmed attacks
        }
        return sysmon_obj
    except Exception:
        return None

count = 0
evtx_files = glob.glob(f"{EVTX_DIR}/**/*.evtx", recursive=True)
print(f"Found {len(evtx_files)} EVTX files")

with open(OUT_FILE, "w") as out:
    for evtx_path in evtx_files:
        try:
            with Evtx(evtx_path) as log:
                for xml_str, _ in evtx_file_xml_view(log.get_file_header()):
                    record = parse_evtx_record(xml_str)
                    if record:
                        out.write(json.dumps(record) + "\n")
                        count += 1
        except Exception as e:
            print(f"  SKIP {evtx_path}: {e}")

print(f"Converted {count} Sysmon attack events → {OUT_FILE}")
