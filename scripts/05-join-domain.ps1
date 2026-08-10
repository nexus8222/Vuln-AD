# 05-join-domain.ps1
# Args: <domainFqdn> <domainAdminPassword>
param(
    [Parameter(Mandatory=$true)][string]$DomainName,
    [Parameter(Mandatory=$true)][string]$AdminPassword
)

$secPw = ConvertTo-SecureString $AdminPassword -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential("Administrator@$DomainName", $secPw)

# Wait for DC/DNS to be reachable before attempting join
$dcIp = "192.168.56.10"
$maxTries = 30
for ($i=0; $i -lt $maxTries; $i++) {
    if (Test-Connection -ComputerName $dcIp -Count 1 -Quiet) { break }
    Start-Sleep -Seconds 10
}

Add-Computer -DomainName $DomainName -Credential $cred -Force -ErrorAction SilentlyContinue
