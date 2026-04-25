import sys
import os
import glob
import xml.etree.ElementTree as ET
import json

def lowercase_first_letter(s):
    if not s: return s
    return s[0].lower() + s[1:]

def parse_sysmon_xml(lines, output_file):
    ns = {'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'}
    count = 0
    with open(output_file, 'a', encoding='utf-8') as out:
        for line in lines:
            line = line.strip()
            if not line: continue
            
            try:
                root = ET.fromstring(line)
                sys_elem = root.find('ns:System', ns)
                ed_elem = root.find('ns:EventData', ns)
                
                if sys_elem is None or ed_elem is None:
                    continue
                    
                event_id_elem = sys_elem.find('ns:EventID', ns)
                if event_id_elem is None:
                    continue
                event_id = event_id_elem.text
                
                eventdata = {}
                for data in ed_elem.findall('ns:Data', ns):
                    name = data.get('Name')
                    val = data.text or ""
                    if name:
                        # e.g., 'CommandLine' -> 'commandLine'
                        eventdata[lowercase_first_letter(name)] = val
                
                wazuh_obj = {
                    "data": {
                        "win": {
                            "system": {
                                "eventID": str(event_id)
                            },
                            "eventdata": eventdata
                        }
                    }
                }
                out.write(json.dumps(wazuh_obj) + "\n")
                count += 1
                
            except ET.ParseError:
                pass
            except Exception as e:
                print(f"Error parsing line: {e}", file=sys.stderr)
                pass
    return count

def main():
    if len(sys.argv) < 3:
        print("Usage: python3 splunk_to_wazuh.py <input_dir> <output_json>")
        sys.exit(1)
        
    input_dir = sys.argv[1]
    output_file = sys.argv[2]
    
    if os.path.exists(output_file):
        os.remove(output_file)
        
    total_parsed = 0
    # recursively find all sysmon logs
    sysmon_files = glob.glob(f"{input_dir}/**/*sysmon*.log", recursive=True)
    sysmon_files += glob.glob(f"{input_dir}/**/sysmon*.log", recursive=True)
    
    print(f"Found {len(set(sysmon_files))} sysmon log files. Processing...")
    
    for filepath in set(sysmon_files):
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
            parsed = parse_sysmon_xml(lines, output_file)
            total_parsed += parsed
            
    print(f"✅ Successfully converted {total_parsed} event logs to Wazuh format -> {output_file}")

if __name__ == "__main__":
    main()
