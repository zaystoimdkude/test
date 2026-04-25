<#
.SYNOPSIS
Wazuh Active Response Script for ML Detections (V3)
This script is triggered by Wazuh Manager when a CRITICAL threat is detected.

.DESCRIPTION
Handles:
1. Process Termination (Taskkill)
2. IP Blocking (Firewall)
3. Host Isolation (Complete block except Wazuh Manager)
4. File Quarantine (Move malicious binary to restricted folder)

.NOTES
File: ar-ml-block.ps1
Location on Agent: C:\Program Files (x86)\ossec-agent\active-response\bin\ar-ml-block.ps1
#>

$ErrorActionPreference = "SilentlyContinue"

# Setup environment
$logPath = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"
$quarantineDir = "C:\Program Files (x86)\ossec-agent\active-response\quarantine"
$WazuhManagerIP = "127.0.0.1" # Should ideally be dynamic or from config

Function Write-WazuhLog {
    Param([string]$Message)
    $ts = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    $logMsg = "$ts active-response/bin/ar-ml-block.ps1: $Message"
    Add-Content -Path $logPath -Value $logMsg
}

Write-WazuhLog "Starting Wazuh-ML Active Response action."

# Read JSON from STDIN
$inputJson = [Console]::In.ReadLine()
if ([string]::IsNullOrWhiteSpace($inputJson)) {
    Write-WazuhLog "Error: No input received."
    exit 1
}

# Parse JSON
try {
    $alert = $inputJson | ConvertFrom-Json
} catch {
    Write-WazuhLog "Error parsing JSON input."
    exit 1
}

$alertData = $null
if ($null -ne $alert.parameters -and $null -ne $alert.parameters.alert) {
    $alertData = $alert.parameters.alert
} else {
    $alertData = $alert
}

$action = $alert.command
if (-not $action) { $action = "add" }

# ── Extraction ─────────────────────────────────────────────────────────────

$blacklistedIps = @()
if ($null -ne $alertData.data.blacklisted_ips) {
    $blacklistedIps = $alertData.data.blacklisted_ips
}

$processId = $null
$imagePath = $null
$evt = $alertData.data.original_event.data.win
if ($null -ne $evt.system.executionProcessID) {
    $processId = $evt.system.executionProcessID
} elseif ($null -ne $evt.eventdata.ProcessId) {
    $processId = $evt.eventdata.ProcessId
}

if ($null -ne $evt.eventdata.Image) {
    $imagePath = $evt.eventdata.Image
}

# Determine flags
$shouldIsolate = ($alertData.data.max_severity -eq "CRITICAL")
$shouldQuarantine = ($alertData.data.vt_malicious -eq $true -and $null -ne $imagePath)

# ── Execution ──────────────────────────────────────────────────────────────

if ($action -eq "add") {
    # 1. Block Malicious IPs
    foreach ($ip in $blacklistedIps) {
        $ruleName = "Wazuh-ML-Block-$ip"
        Write-WazuhLog "Blocking IP $ip via Windows Firewall."
        if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Action Block -RemoteAddress $ip | Out-Null
            New-NetFirewallRule -DisplayName $ruleName -Direction Outbound -Action Block -RemoteAddress $ip | Out-Null
        }
    }

    # 2. Kill malicious process
    if ($null -ne $processId -and $processId -ne 0) {
        Write-WazuhLog "Terminating malicious process PID: $processId"
        Stop-Process -Id $processId -Force -ErrorAction SilentlyContinue
    }

    # 3. File Quarantine (If VT Malicious)
    if ($shouldQuarantine) {
        Write-WazuhLog "Quarantine Triggered for: $imagePath"
        
        # Ensure quarantine directory exists
        if (-not (Test-Path $quarantineDir)) {
            New-Item -ItemType Directory -Path $quarantineDir -Force | Out-Null
        }

        # Prevent quarantining system files
        if ($imagePath -like "*\Windows\System32\*" -or $imagePath -like "*\Windows\SysWOW64\*") {
            Write-WazuhLog "Skipping quarantine for system file to prevent instability: $imagePath"
        } else {
            if (Test-Path $imagePath) {
                $fileName = [System.IO.Path]::GetFileName($imagePath)
                $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
                $destPath = Join-Path $quarantineDir "$fileName.$timestamp.quarantine"
                
                try {
                    Move-Item -Path $imagePath -Destination $destPath -Force -ErrorAction Stop
                    Write-WazuhLog "Successfully quarantined file to: $destPath"
                    
                    # Restrict ACLs: Only SYSTEM and Administrators
                    $acl = Get-Acl $destPath
                    $acl.SetAccessRuleProtection($true, $false) # Remove inheritance
                    Set-Acl -Path $destPath -AclObject $acl
                } catch {
                    Write-WazuhLog "Error during quarantine for $imagePath : $($_.Exception.Message)"
                }
            }
        }
    }

    # 4. Host Isolation (If CRITICAL)
    if ($shouldIsolate) {
        Write-WazuhLog "Agent Isolation Triggered [CRITICAL]."
        
        # Rule to allow Wazuh Manager Communication
        if (-not (Get-NetFirewallRule -DisplayName "Wazuh-Manager-Allow" -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName "Wazuh-Manager-Allow" -Direction Inbound -Action Allow -RemoteAddress $WazuhManagerIP -Protocol TCP -LocalPort 1514,1515 | Out-Null
            New-NetFirewallRule -DisplayName "Wazuh-Manager-Allow" -Direction Outbound -Action Allow -RemoteAddress $WazuhManagerIP -Protocol TCP -RemotePort 1514,1515 | Out-Null
        }

        # Rule to block EVERYTHING else
        if (-not (Get-NetFirewallRule -DisplayName "Wazuh-ML-Isolation-Block" -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -DisplayName "Wazuh-ML-Isolation-Block" -Direction Inbound -Action Block -Profile Any | Out-Null
            New-NetFirewallRule -DisplayName "Wazuh-ML-Isolation-Block" -Direction Outbound -Action Block -Profile Any | Out-Null
        }
    }
} elseif ($action -eq "delete") {
    # Revert Isolation/Blocks
    Write-WazuhLog "Reverting ML mitigation actions (IP Blocks and Isolation)."
    Get-NetFirewallRule -DisplayName "Wazuh-ML-Block-*" | Remove-NetFirewallRule
    Remove-NetFirewallRule -DisplayName "Wazuh-ML-Isolation-Block"
    Remove-NetFirewallRule -DisplayName "Wazuh-Manager-Allow"
}

Write-WazuhLog "Wazuh-ML Active Response action completed."
exit 0
