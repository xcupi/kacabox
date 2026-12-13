# KacaBox Windows 10/11 Enterprise Evaluation Anti-Evasion & Telemetry Hardening Script
$ErrorActionPreference = "Continue"

Write-Host "[KacaBox] Disabling Defender, SmartScreen, Firewall, Telemetry & Windows Update..."
Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true -DisableIOAVProtection $true -ErrorAction SilentlyContinue
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False
Stop-Service wuauserv -Force -ErrorAction SilentlyContinue
Set-Service wuauserv -StartupType Disabled -ErrorAction SilentlyContinue

# Disable UAC prompt popups when auto-confirm UAC profile is selected
New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "ConsentPromptBehaviorAdmin" -Value 0 -PropertyType DWORD -Force | Out-Null

# Disable SmartScreen
New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "EnableSmartScreen" -Value 0 -PropertyType DWORD -Force | Out-Null

# Populate realistic decoy user desktop & documents (ANY.RUN / Hybrid Analysis anti-evasion realism)
$desktop = "C:\Users\Analyst\Desktop"
$docs = "C:\Users\Analyst\Documents"
New-Item -ItemType Directory -Force -Path "$desktop\Finance_Q4", "$docs\Invoices", "$docs\VPN_Config" | Out-Null
"Confidential Q4 2026 Operating Budget Summary" | Out-File "$desktop\Finance_Q4\Budget_2026.txt"
"Vendor Wire Transfer Instructions - Pending CFO Review" | Out-File "$docs\Invoices\INV-2026-8812.txt"
"Internal HR Benefits and Payroll Schedule" | Out-File "$docs\HR_Payroll_2026.txt"
"Corporate Portal: https://intranet.corp.local" | Out-File "$desktop\QuickLinks.txt"

# Import KacaBox mitmproxy Root CA into Trusted Root Store if provided on setup media
if (Test-Path "D:\kacabox-mitm-ca.crt") {
    Write-Host "[KacaBox] Installing mitmproxy Root CA into Trusted Root Certification Authorities..."
    Import-Certificate -FilePath "D:\kacabox-mitm-ca.crt" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
}

# Stage KacaBox lightweight guest agent directory
New-Item -ItemType Directory -Force -Path "C:\KacaBox" | Out-Null
if (Test-Path "D:\kacabox_guest_agent.py") {
    Copy-Item "D:\kacabox_guest_agent.py" "C:\KacaBox\kacabox_guest_agent.py" -Force
}

Write-Host "[KacaBox] Windows Guest hardening complete. Ready for CAPEv2 agent & live snapshot."
