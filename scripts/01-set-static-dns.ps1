# 01-set-static-dns.ps1
# Args: <thisHostIP> <dnsServerIP>
param(
    [Parameter(Mandatory=$true)][string]$HostIP,
    [Parameter(Mandatory=$true)][string]$DnsIP
)

$adapter = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
if ($adapter) {
    Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses $DnsIP
    Write-Host "DNS on $($adapter.Name) set to $DnsIP"
}

# Disable Windows Firewall entirely across all profiles — lab visibility > realism
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False
