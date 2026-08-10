# 06-weaken-workstation.ps1
# Injects local-host misconfigs that chain with the AD-side vulnerabilities.

# VULN: Local Administrator password identical across both workstations (no LAPS)
# -> classic lateral movement via pass-the-hash/pass-the-password
net user Administrator "LocalAdmin2024!"
Write-Host "[VULN] Shared local Administrator password set (no LAPS deployed)"

# VULN: WinRM/PSRemoting enabled with default config (lateral movement, WMI/WinRM exec)
Enable-PSRemoting -Force -SkipNetworkProfileCheck
Set-Item WSMan:\localhost\Service\AllowUnencrypted -Value $true -ErrorAction SilentlyContinue
Write-Host "[VULN] WinRM enabled, unencrypted traffic allowed"

# VULN: Windows Defender disabled entirely
Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction SilentlyContinue
Set-MpPreference -DisableIOAVProtection $true -ErrorAction SilentlyContinue
Write-Host "[VULN] Windows Defender real-time protection disabled"

# VULN: Firewall already disabled in script 01; RDP explicitly opened here too
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -Value 0
Enable-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue
Write-Host "[VULN] RDP enabled and unrestricted"

# VULN: WDigest cleartext creds cached (mirrors DC setting -> Mimikatz-friendly)
New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 1 -Type DWord
Write-Host "[VULN] WDigest cleartext credential caching enabled on workstation"

# VULN: A domain user's credentials cached via a scheduled task running as that user,
# simulating a common "service account logged in interactively" finding.
# (Left as documentation-only step here — create manually per your scenario needs,
#  since it requires a domain user context that only exists post-join.)

Write-Host "Workstation hardening deliberately weakened for lab purposes." -ForegroundColor Yellow
