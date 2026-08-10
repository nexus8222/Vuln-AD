# 02-promote-dc.ps1
# Args: <domainFqdn> <netbiosName> <administratorPassword> <safeModePassword>
param(
    [Parameter(Mandatory=$true)][string]$DomainName,
    [Parameter(Mandatory=$true)][string]$NetbiosName,
    [Parameter(Mandatory=$true)][string]$AdminPassword,
    [Parameter(Mandatory=$true)][string]$SafeModePassword
)

Install-WindowsFeature -Name AD-Domain-Services,DNS,RSAT-ADDS,RSAT-AD-PowerShell -IncludeManagementTools

$SecureSafeModePw = ConvertTo-SecureString $SafeModePassword -AsPlainText -Force

Install-ADDSForest `
    -DomainName $DomainName `
    -DomainNetbiosName $NetbiosName `
    -SafeModeAdministratorPassword $SecureSafeModePw `
    -InstallDns:$true `
    -Force:$true `
    -NoRebootOnCompletion:$true

# Set the domain Administrator password to our known lab password (vagrant provisioner
# already ran as local Administrator; this keeps a consistent credential post-promotion)
net user Administrator $AdminPassword
