# 04-weaken-dc-services.ps1
# Weakens DC-side services/protocols for coercion, relay, and legacy-protocol attacks.

# VULN: Print Spooler running on the DC (PrintNightmare / PetitPotam-style coercion surface)
Set-Service -Name Spooler -StartupType Automatic
Start-Service -Name Spooler -ErrorAction SilentlyContinue
Write-Host "[VULN] Print Spooler enabled on DC01"

# VULN: SMB signing not required (relay attacks)
Set-SmbServerConfiguration -RequireSecuritySignature $false -Force
Write-Host "[VULN] SMB signing not required on DC01"

# VULN: SMBv1 enabled (EternalBlue-class exploits, legacy null sessions)
Install-WindowsFeature FS-SMB1 -ErrorAction SilentlyContinue
Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force -ErrorAction SilentlyContinue
Write-Host "[VULN] SMBv1 enabled on DC01"

# VULN: WDigest credential caching enabled (cleartext creds in LSASS)
New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 1 -Type DWord
Write-Host "[VULN] WDigest cleartext credential caching enabled"

# VULN: LLMNR left enabled (default) -> Responder-style poisoning
# (No change needed; explicitly noted here for the cheatsheet.)

# VULN: NTLM allowed at max compatibility (weak auth downgrade path)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LmCompatibilityLevel" -Value 1 -Type DWord -ErrorAction SilentlyContinue
Write-Host "[VULN] LM/NTLM compatibility level lowered"

Write-Host "DC service-hardening deliberately weakened for lab purposes." -ForegroundColor Yellow
