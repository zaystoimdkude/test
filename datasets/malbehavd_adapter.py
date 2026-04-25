"""
MalBehavD-V1 Adapter.
Converts the API sequence behavioral dataset into the bootstrap_train.py feature schema.
"""
import pandas as pd
import numpy as np
import os

CSV_PATH = "/opt/wazuh-ml/MalbehavD-V1/MalBehavD-V1-dataset.csv"
OUT_PATH = "/opt/wazuh-ml/datasets/adapted/malbehavd_adapted.csv"

# APIs that indicate suspicious behavior in MalBehavD context
SUSPICIOUS_APIS = {
    # Injection / Remote Execution
    "NtCreateThreadEx", "CreateRemoteThread", "NtWriteVirtualMemory", 
    "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtMapViewOfSection",
    "CreateProcessInternalW", "CreateThread", "RtlCreateUserThread",
    
    # Persistence
    "RegSetValueExW", "RegSetValueExA", "NtSetValueKey", "NtCreateKey",
    
    # Evasion / Anti-Analysis
    "NtTerminateProcess", "SetUnhandledExceptionFilter", "IsDebuggerPresent",
    
    # Discovery / Credential Dumping
    "NtReadVirtualMemory", "ReadProcessMemory", "EnumProcesses", "EnumProcessModules"
}

def adapt_malbehavd():
    print(f"Loading MalBehavD: {CSV_PATH}")
    # The CSV has no header: hash, label, api1, api2, ...
    df_raw = pd.read_csv(CSV_PATH, header=None, low_memory=False)
    
    rows = []
    for _, row in df_raw.iterrows():
        # Skip header if present
        if str(row[1]) == "labels":
            continue
            
        # row[0] is hash, row[1] is label, row[2:] are APIs
        try:
            label = int(row[1])
        except ValueError:
            continue
        apis = [str(a).strip() for a in row[2:] if pd.notna(a) and str(a).strip() != ""]
        
        # Calculate features
        token_count = len(apis)
        pattern_count = sum(1 for a in apis if a in SUSPICIOUS_APIS)
        
        # Encoding check
        has_encoded = 1 if any(kw in "".join(apis).lower() for kw in ["base64", "crypt", "decrypt"]) else 0
        
        # Create adapted row
        rows.append({
            "event_id": "1", # Process behavior proxy
            "image": "malbehavd_synthetic",
            "parent_image": "unknown",
            "user": "system",
            "integrity": "high",
            "destination_port_cat": "__none__",
            "reg_hive": "none",
            "file_ext": "__none__",
            "cmd_len_bucket": "medium" if token_count < 100 else "long",
            
            # Numeric
            "command_len": token_count * 10, # Synthetic length
            "cmd_entropy": 0.5, # Default
            "cmd_special_ratio": 0.1, 
            "cmd_token_count": token_count,
            "cmd_pattern_count": pattern_count,
            "reg_depth": -1,
            "port_num": -1,
            "query_len": 0,
            "query_label_count": 0,
            
            # Flags
            "has_encoded": has_encoded,
            "has_http": 1 if "WSA" in "".join(apis) or "Http" in "".join(apis) else 0,
            "has_temp_path": 0,
            "has_pipe_redirect": 0,
            "has_bypass": 0,
            "has_hidden_window": 0,
            "is_lolbin": 0,
            "is_trusted_path": 0,
            "is_trusted_parent_path": 0,
            "has_unc_path": 0,
            "has_script_extension": 0,
            "is_system_dir_exec": 0,
            "parent_office_spawn": 0,
            "parent_is_lolbin": 0,
            "persistence_runkey": 1 if any(a in apis for a in ["RegSetValueExW", "NtSetValueKey"]) else 0,
            "is_network_event": 0,
            "is_process_create": 1,
            "is_file_create": 0,
            "is_registry_event": 0,
            "is_dns_event": 0,
            "parent_child_good": 0,
            "parent_child_bad": 0,
            "port_is_malware": 0,
            "port_is_legit": 0,
            "port_is_high": 0,
            "integ_system": 1,
            "integ_high": 0,
            "integ_low": 0,
            "is_system_user": 1,
            "is_service_user": 0,
            "query_is_ip_like": 0,
            
            "label": label
        })
    
    df_out = pd.DataFrame(rows)
    df_out.to_csv(OUT_PATH, index=False)
    print(f"Saved {len(df_out)} rows to {OUT_PATH}")
    print(f"  Attack: {df_out['label'].sum()} | Normal: {len(df_out) - df_out['label'].sum()}")

if __name__ == "__main__":
    adapt_malbehavd()
