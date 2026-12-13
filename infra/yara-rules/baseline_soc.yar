/*
 * KacaBox Baseline SOC YARA Ruleset (Fase 1 Starter Pack)
 * Expand by dropping additional .yar/.yara files into infra/yara-rules/
 */

rule EICAR_Test_File {
    meta:
        description = "Standard EICAR Anti-Malware Test File"
        severity = "malicious"
        category = "Pattern Matching"
        mitre_tactic = "Execution"
        mitre_technique = "T1204"
        family = "EICAR.Test"
        score = 85
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Suspicious_PowerShell_Encoded_Command {
    meta:
        description = "Detects obfuscated or encoded PowerShell execution patterns"
        severity = "suspicious"
        category = "Execution"
        mitre_tactic = "Execution"
        mitre_technique = "T1059.001"
        score = 35
    strings:
        $ps1 = "powershell" nocase
        $enc1 = "-EncodedCommand" nocase
        $enc2 = "-enc " nocase
        $enc3 = "FromBase64String" nocase
        $hid = "-WindowStyle Hidden" nocase
        $byp = "ExecutionPolicy Bypass" nocase
    condition:
        $ps1 and (any of ($enc*) or ($hid and $byp))
}

rule Windows_Process_Injection_APIs {
    meta:
        description = "Contains classic Windows process injection API import strings"
        severity = "malicious"
        category = "Defense Evasion"
        mitre_tactic = "Defense Evasion"
        mitre_technique = "T1055"
        score = 45
    strings:
        $a1 = "VirtualAllocEx" ascii wide
        $a2 = "WriteProcessMemory" ascii wide
        $a3 = "CreateRemoteThread" ascii wide
        $a4 = "NtUnmapViewOfSection" ascii wide
        $a5 = "QueueUserAPC" ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of ($a*)
}

rule Suspicious_Persistence_Registry_Run {
    meta:
        description = "References Windows Registry Run persistence keys"
        severity = "suspicious"
        category = "Installation/Persistence"
        mitre_tactic = "Persistence"
        mitre_technique = "T1547.001"
        score = 25
    strings:
        $r1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase ascii wide
        $r2 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" nocase ascii wide
    condition:
        any of ($r*)
}

rule UPX_Packed_Binary {
    meta:
        description = "Binary appears to be packed with UPX"
        severity = "informative"
        category = "Anti-Reverse Engineering"
        mitre_tactic = "Defense Evasion"
        mitre_technique = "T1027.002"
        score = 15
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx_sig = "UPX!" ascii
    condition:
        ($upx0 and $upx1) or $upx_sig
}

rule Office_Macro_AutoExec_Suspicious {
    meta:
        description = "Office document or script containing auto-execution macro triggers with shell execution"
        severity = "malicious"
        category = "Execution"
        mitre_tactic = "Execution"
        mitre_technique = "T1204.002"
        score = 50
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Document_Open" nocase
        $auto3 = "Workbook_Open" nocase
        $exec1 = "WScript.Shell" nocase
        $exec2 = "CreateObject" nocase
        $exec3 = "cmd.exe" nocase
        $exec4 = "powershell" nocase
    condition:
        any of ($auto*) and any of ($exec*)
}
