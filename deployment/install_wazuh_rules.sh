#!/bin/bash
# Installs Wazuh Rules & Decoders for the ML pipeline integration

WAZUH_ETC="/var/ossec/etc"

if [ ! -d "$WAZUH_ETC" ]; then
  echo "Error: Wazuh manager not found at /var/ossec. Are you running this on the manager and as root?"
  exit 1
fi

echo "[*] Adding localfile configuration to ossec.conf for ML log ingestion..."
# Simple sed to inject right before the final </ossec_config> if it doesn't already exist
if ! grep -q "otx_alerts.json" "$WAZUH_ETC/ossec.conf"; then
  sed -i '/<\/ossec_config>/i \
  <localfile>\n    <log_format>json</log_format>\n    <location>/var/log/wazuh-ml/otx_alerts.json</location>\n  </localfile>\n' "$WAZUH_ETC/ossec.conf"
  echo "  [✓] ossec.conf updated with localfile."
else
  echo "  [-] ossec.conf already contains the ml log location."
fi

echo "[*] Adding Active Response configuration to ossec.conf..."
if ! grep -q "ar-ml-block" "$WAZUH_ETC/ossec.conf"; then
  sed -i '/<\/ossec_config>/i \
  <command>\n    <name>ar-ml-block</name>\n    <executable>ar-ml-block.ps1</executable>\n    <timeout_allowed>yes</timeout_allowed>\n  </command>\n\n  <active-response>\n    <command>ar-ml-block</command>\n    <location>local</location>\n    <rules_id>110001</rules_id>\n    <timeout>3600</timeout>\n  </active-response>\n' "$WAZUH_ETC/ossec.conf"
  echo "  [✓] ossec.conf updated with Active Response bindings."
else
  echo "  [-] ossec.conf already contains Active Response bindings."
fi

echo "[*] Creating custom rules for ML alerts..."
cat << 'XML_EOF' > "$WAZUH_ETC/rules/local_ml_rules.xml"
<group name="wazuh, ml_threat_intel,">
  <rule id="110001" level="12">
    <decoded_as>json</decoded_as>
    <field name="type">otx_blacklisted_ip</field>
    <field name="max_severity">CRITICAL</field>
    <description>Wazuh-ML: CRITICAL Threat Detected! Malicious IP match and abnormal behavior observed.</description>
    <mitre>
      <id>T1071.001</id>
    </mitre>
  </rule>

  <rule id="110002" level="7">
    <decoded_as>json</decoded_as>
    <field name="type">otx_blacklisted_ip</field>
    <field name="max_severity">HIGH</field>
    <description>Wazuh-ML: HIGH Threat Detected! Suspicious behavior correlated with Blacklisted IP.</description>
  </rule>

  <rule id="110003" level="5">
    <decoded_as>json</decoded_as>
    <field name="type">otx_blacklisted_ip</field>
    <field name="max_severity">MEDIUM</field>
    <description>Wazuh-ML: MEDIUM Suspicion. Potential behavioral anomaly detected.</description>
  </rule>

  <rule id="110004" level="3">
    <decoded_as>json</decoded_as>
    <field name="type">otx_blacklisted_ip</field>
    <field name="max_severity">LOW</field>
    <description>Wazuh-ML: LOW Suspicion. Minor behavioral variation observed.</description>
  </rule>
</group>
XML_EOF
echo "  [✓] Created local_ml_rules.xml"
echo "[*] Configuration applied! Please run 'sudo systemctl restart wazuh-manager' manually."
