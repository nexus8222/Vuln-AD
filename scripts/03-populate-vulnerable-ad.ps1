# 03-populate-vulnerable-ad.ps1
# Populates the freshly promoted domain with ~550-600 accounts and a wide spread
# of classic AD misconfigurations for pentest/detection-engineering practice.
#
# Args: <domainFqdn> <knownAdminPassword>

param(
    [Parameter(Mandatory=$true)][string]$DomainName,
    [Parameter(Mandatory=$true)][string]$AdminPassword
)

Import-Module ActiveDirectory
$ErrorActionPreference = "Continue"

$DN = (Get-ADDomain).DistinguishedName
Write-Host "==== Populating $DomainName ($DN) ====" -ForegroundColor Cyan

# -----------------------------------------------------------------------
# 0. OU STRUCTURE
# -----------------------------------------------------------------------
$ouNames = @("Employees","IT","ServiceAccounts","Contractors","Finance","HR","Disabled_Users","LAB_Computers")
foreach ($ou in $ouNames) {
    if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$ou'" -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name $ou -Path $DN -ProtectedFromAccidentalDeletion $false
    }
}
$OU_Employees = "OU=Employees,$DN"
$OU_IT        = "OU=IT,$DN"
$OU_SVC       = "OU=ServiceAccounts,$DN"
$OU_Contract  = "OU=Contractors,$DN"
$OU_Finance   = "OU=Finance,$DN"
$OU_HR        = "OU=HR,$DN"
$OU_Disabled  = "OU=Disabled_Users,$DN"
$OU_Computers = "OU=LAB_Computers,$DN"

# -----------------------------------------------------------------------
# 1. WEAK DOMAIN PASSWORD POLICY  (VULN: weak policy, no lockout -> spraying)
# -----------------------------------------------------------------------
Set-ADDefaultDomainPasswordPolicy -Identity $DomainName `
    -MinPasswordLength 4 `
    -ComplexityEnabled $false `
    -PasswordHistoryCount 0 `
    -LockoutThreshold 0 `
    -ReversibleEncryptionEnabled $false
Write-Host "[VULN] Weak default domain password policy applied (min length 4, no complexity, no lockout)"

# -----------------------------------------------------------------------
# 2. GROUPS
# -----------------------------------------------------------------------
$groupDefs = @(
    @{Name="IT-Support";      Path=$OU_IT},
    @{Name="Help-Desk";       Path=$OU_IT},
    @{Name="Finance-Team";    Path=$OU_Finance},
    @{Name="HR-Team";         Path=$OU_HR},
    @{Name="VPN-Users";       Path=$OU_Employees},
    @{Name="All-Contractors"; Path=$OU_Contract}
)
foreach ($g in $groupDefs) {
    if (-not (Get-ADGroup -Filter "Name -eq '$($g.Name)'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name $g.Name -GroupScope Global -GroupCategory Security -Path $g.Path
    }
}

# -----------------------------------------------------------------------
# 3. NAME POOL for bulk users
# -----------------------------------------------------------------------
$firstNames = @("Aarav","Vivaan","Aditya","Vihaan","Arjun","Sai","Reyansh","Ayaan","Krishna","Ishaan",
"Priya","Ananya","Diya","Saanvi","Aadhya","Kavya","Myra","Anika","Riya","Ira",
"James","John","Robert","Michael","William","David","Richard","Joseph","Thomas","Charles",
"Mary","Patricia","Jennifer","Linda","Elizabeth","Barbara","Susan","Jessica","Sarah","Karen",
"Mohammed","Ahmed","Omar","Ali","Hassan","Yusuf","Ibrahim","Khalid","Tariq","Zaid",
"Wei","Jun","Ming","Hao","Lei","Fang","Ying","Xin","Jing","Yan",
"Carlos","Juan","Miguel","Luis","Jose","Diego","Sofia","Valentina","Camila","Isabella")

$lastNames = @("Sharma","Verma","Gupta","Singh","Kumar","Patel","Reddy","Nair","Iyer","Rao",
"Smith","Johnson","Williams","Brown","Jones","Garcia","Miller","Davis","Rodriguez","Martinez",
"Khan","Sheikh","Malik","Chaudhry","Hussain","Ansari",
"Chen","Wang","Li","Zhang","Liu","Yang",
"Fernandez","Lopez","Gonzalez","Perez","Sanchez","Ramirez")

function New-SafePassword {
    # Deliberately weak/predictable password generator for lab realism
    $weakBases = @("Welcome1","Summer2024","Password1","Autumn2024","Winter2024","Spring2024",
                   "Company123","Qwerty123","Changeme1","LetMeIn1","India123","Passw0rd")
    return ($weakBases | Get-Random) + (Get-Random -Minimum 1 -Maximum 99)
}

# -----------------------------------------------------------------------
# 4. BULK EMPLOYEE USERS (~550) — mixed departments, mixed hygiene
# -----------------------------------------------------------------------
$targetUserCount = 550
$created = 0
$usedSam = @{}
$deptOUs = @($OU_Employees,$OU_Finance,$OU_HR,$OU_Contract)

Write-Host "Creating $targetUserCount employee accounts..." -ForegroundColor Yellow

for ($i = 0; $i -lt $targetUserCount; $i++) {
    $fn = $firstNames | Get-Random
    $ln = $lastNames | Get-Random
    $samBase = ("{0}.{1}" -f $fn.ToLower(), $ln.ToLower())
    $sam = $samBase
    $suffix = 1
    while ($usedSam.ContainsKey($sam) -or (Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue)) {
        $sam = "$samBase$suffix"
        $suffix++
    }
    $usedSam[$sam] = $true

    $pw = New-SafePassword
    $ouPath = $deptOUs | Get-Random
    $disabledRoll = Get-Random -Minimum 1 -Maximum 100

    try {
        New-ADUser -Name "$fn $ln" `
            -SamAccountName $sam `
            -UserPrincipalName "$sam@$DomainName" `
            -GivenName $fn -Surname $ln `
            -Path $ouPath `
            -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) `
            -Enabled $true `
            -PasswordNeverExpires $true `
            -ChangePasswordAtLogon $false

        # ~5% land in Disabled_Users OU but keep group memberships (stale-account realism)
        if ($disabledRoll -le 5) {
            Set-ADUser -Identity $sam -Enabled $false
        }

        # Randomly assign to one department group
        $randGroup = $groupDefs | Get-Random
        Add-ADGroupMember -Identity $randGroup.Name -Members $sam -ErrorAction SilentlyContinue

        $created++
    } catch { }
}
Write-Host "Created $created employee accounts." -ForegroundColor Green

# -----------------------------------------------------------------------
# 5. KERBEROASTABLE SERVICE ACCOUNTS (VULN: SPN + weak/crackable password)
# -----------------------------------------------------------------------
$kerberoastSvc = @(
    @{Sam="svc-sql";     Spn="MSSQLSvc/db01.$DomainName:1433"},
    @{Sam="svc-web";     Spn="HTTP/web01.$DomainName"},
    @{Sam="svc-backup";  Spn="HOST/backup01.$DomainName"},
    @{Sam="svc-print";   Spn="HOST/print01.$DomainName"},
    @{Sam="svc-scan";    Spn="HTTP/scan01.$DomainName"},
    @{Sam="svc-report";  Spn="MSSQLSvc/report01.$DomainName:1433"},
    @{Sam="svc-ftp";     Spn="ftp/ftp01.$DomainName"},
    @{Sam="svc-exchange";Spn="exchangeMDB/mail01.$DomainName"},
    @{Sam="svc-vcenter"; Spn="HTTP/vcenter01.$DomainName"},
    @{Sam="svc-jenkins";Spn="HTTP/jenkins01.$DomainName"},
    @{Sam="svc-gitlab";  Spn="HTTP/gitlab01.$DomainName"},
    @{Sam="svc-sccm";    Spn="HOST/sccm01.$DomainName"},
    @{Sam="svc-veeam";   Spn="HOST/veeam01.$DomainName"},
    @{Sam="svc-splunk";  Spn="HTTP/splunk01.$DomainName"},
    @{Sam="svc-dba";     Spn="MSSQLSvc/sqlcluster.$DomainName:1433"}
)
foreach ($s in $kerberoastSvc) {
    $pw = "Summer2024!" # intentionally crackable, reused across several svc accounts
    New-ADUser -Name $s.Sam -SamAccountName $s.Sam -UserPrincipalName "$($s.Sam)@$DomainName" `
        -Path $OU_SVC -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) `
        -Enabled $true -PasswordNeverExpires $true -ErrorAction SilentlyContinue
    Set-ADUser -Identity $s.Sam -ServicePrincipalNames @{Add=$s.Spn} -ErrorAction SilentlyContinue
    # A handful get dropped into privileged-adjacent groups for realistic impact
    if ($s.Sam -in @("svc-sql","svc-backup","svc-sccm")) {
        Add-ADGroupMember -Identity "IT-Support" -Members $s.Sam -ErrorAction SilentlyContinue
    }
}
Write-Host "[VULN] $($kerberoastSvc.Count) Kerberoastable service accounts created (weak SPN passwords)"

# -----------------------------------------------------------------------
# 6. AS-REP ROASTABLE ACCOUNTS (VULN: DoesNotRequirePreAuth)
# -----------------------------------------------------------------------
for ($i = 1; $i -le 15; $i++) {
    $sam = "asrep$i"
    $pw = New-SafePassword
    New-ADUser -Name "AsRep Test $i" -SamAccountName $sam -UserPrincipalName "$sam@$DomainName" `
        -Path $OU_Employees -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) `
        -Enabled $true -PasswordNeverExpires $true -ErrorAction SilentlyContinue
    Set-ADAccountControl -Identity $sam -DoesNotRequirePreAuth $true -ErrorAction SilentlyContinue
}
Write-Host "[VULN] 15 AS-REP roastable accounts created (Kerberos pre-auth disabled)"

# -----------------------------------------------------------------------
# 7. PASSWORDS STORED IN DESCRIPTION FIELD (VULN: info disclosure via LDAP read)
# -----------------------------------------------------------------------
for ($i = 1; $i -le 10; $i++) {
    $sam = "tempuser$i"
    $realPw = New-SafePassword
    New-ADUser -Name "Temp User $i" -SamAccountName $sam -UserPrincipalName "$sam@$DomainName" `
        -Path $OU_Employees -AccountPassword (ConvertTo-SecureString $realPw -AsPlainText -Force) `
        -Enabled $true -Description "Temp pwd: $realPw - change at first login" `
        -ErrorAction SilentlyContinue
}
Write-Host "[VULN] 10 accounts with cleartext passwords in the Description attribute"

# -----------------------------------------------------------------------
# 8. STALE PRIVILEGED ACCOUNTS (VULN: adminCount=1 leftover ACLs / AdminSDHolder)
# -----------------------------------------------------------------------
for ($i = 1; $i -le 5; $i++) {
    $sam = "formeradmin$i"
    $pw = New-SafePassword
    New-ADUser -Name "Former Admin $i" -SamAccountName $sam -UserPrincipalName "$sam@$DomainName" `
        -Path $OU_IT -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) `
        -Enabled $true -PasswordNeverExpires $true -ErrorAction SilentlyContinue
    # Briefly add + remove from Domain Admins so AdminSDHolder stamps adminCount=1
    # and leaves inherited-deny-disabled ACLs behind (classic stale-admin artifact)
    Add-ADGroupMember -Identity "Domain Admins" -Members $sam -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    Remove-ADGroupMember -Identity "Domain Admins" -Members $sam -Confirm:$false -ErrorAction SilentlyContinue
}
Write-Host "[VULN] 5 stale ex-privileged accounts with lingering adminCount=1 / broken ACL inheritance"

# -----------------------------------------------------------------------
# 9. PRIVILEGED GROUP NESTING ABUSE (VULN: indirect path to DA via builtin ops groups)
# -----------------------------------------------------------------------
$pw = "BackupOp2024!"
New-ADUser -Name "Backup Operator Svc" -SamAccountName "backupsvc" -UserPrincipalName "backupsvc@$DomainName" `
    -Path $OU_IT -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) `
    -Enabled $true -PasswordNeverExpires $true -ErrorAction SilentlyContinue
Add-ADGroupMember -Identity "Backup Operators" -Members "backupsvc" -ErrorAction SilentlyContinue

$pw2 = "ServerOp2024!"
New-ADUser -Name "Server Operator Svc" -SamAccountName "serveropsvc" -UserPrincipalName "serveropsvc@$DomainName" `
    -Path $OU_IT -AccountPassword (ConvertTo-SecureString $pw2 -AsPlainText -Force) `
    -Enabled $true -PasswordNeverExpires $true -ErrorAction SilentlyContinue
Add-ADGroupMember -Identity "Server Operators" -Members "serveropsvc" -ErrorAction SilentlyContinue
Write-Host "[VULN] Members added to Backup Operators / Server Operators (DA-adjacent builtin groups)"

# -----------------------------------------------------------------------
# 10. HELPDESK USER WITH GenericAll OVER DOMAIN ADMINS GROUP (VULN: ACL abuse -> DA)
# -----------------------------------------------------------------------
$pw3 = "HelpDesk2024!"
New-ADUser -Name "Help Desk L1" -SamAccountName "helpdeskl1" -UserPrincipalName "helpdeskl1@$DomainName" `
    -Path $OU_IT -AccountPassword (ConvertTo-SecureString $pw3 -AsPlainText -Force) `
    -Enabled $true -PasswordNeverExpires $true -ErrorAction SilentlyContinue

try {
    $daGroup = Get-ADGroup "Domain Admins"
    $helpdeskUser = Get-ADUser "helpdeskl1"
    $acl = Get-Acl "AD:\$($daGroup.DistinguishedName)"
    $sid = New-Object System.Security.Principal.SecurityIdentifier ($helpdeskUser.SID)
    $identity = [System.Security.Principal.IdentityReference] $sid
    $adRight = [System.DirectoryServices.ActiveDirectoryRights]::GenericAll
    $type = [System.Security.AccessControl.AccessControlType]::Allow
    $inheritanceType = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None
    $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($identity,$adRight,$type,$inheritanceType)
    $acl.AddAccessRule($ace)
    Set-Acl -Path "AD:\$($daGroup.DistinguishedName)" -AclObject $acl
    Write-Host "[VULN] helpdeskl1 granted GenericAll over the Domain Admins group"
} catch {
    Write-Host "Could not set GenericAll ACL on Domain Admins: $_"
}

# -----------------------------------------------------------------------
# 11. DCSYNC RIGHTS FOR A LOW-PRIV USER (VULN: Replicating Directory Changes)
# -----------------------------------------------------------------------
$pw4 = "SyncUser2024!"
New-ADUser -Name "Replication Svc" -SamAccountName "replsvc" -UserPrincipalName "replsvc@$DomainName" `
    -Path $OU_SVC -AccountPassword (ConvertTo-SecureString $pw4 -AsPlainText -Force) `
    -Enabled $true -PasswordNeverExpires $true -ErrorAction SilentlyContinue

try {
    $replUser = Get-ADUser "replsvc"
    $domainObj = Get-ADDomain
    $acl = Get-Acl "AD:\$($domainObj.DistinguishedName)"
    $sid = New-Object System.Security.Principal.SecurityIdentifier ($replUser.SID)
    $identity = [System.Security.Principal.IdentityReference] $sid
    $type = [System.Security.AccessControl.AccessControlType]::Allow
    $DCSyncGuids = @("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2","1131f6ad-9c07-11d1-f79f-00c04fc2dcd2","89e95b76-444d-4c62-991a-0facbeda640c")
    foreach ($guidStr in $DCSyncGuids) {
        $guid = New-Object Guid $guidStr
        $extendedRight = [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight
        $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($identity,$extendedRight,$type,$guid)
        $acl.AddAccessRule($ace)
    }
    Set-Acl -Path "AD:\$($domainObj.DistinguishedName)" -AclObject $acl
    Write-Host "[VULN] replsvc granted DCSync rights (Replicating Directory Changes[/All])"
} catch {
    Write-Host "Could not set DCSync ACE: $_"
}

# -----------------------------------------------------------------------
# 12. UNCONSTRAINED DELEGATION on a fake app-server computer object
# -----------------------------------------------------------------------
try {
    New-ADComputer -Name "APP01" -Path $OU_Computers -Enabled $true -ErrorAction SilentlyContinue
    Set-ADAccountControl -Identity "APP01$" -TrustedForDelegation $true -ErrorAction SilentlyContinue
    Write-Host "[VULN] APP01 computer object configured for Unconstrained Delegation"
} catch { }

# -----------------------------------------------------------------------
# 13. CONSTRAINED DELEGATION (protocol transition) on a service account
# -----------------------------------------------------------------------
try {
    New-ADComputer -Name "WEB01" -Path $OU_Computers -Enabled $true -ErrorAction SilentlyContinue
    Set-ADUser -Identity "svc-web" -Add @{'msDS-AllowedToDelegateTo'=@("cifs/dc01.$DomainName","ldap/dc01.$DomainName")} -ErrorAction SilentlyContinue
    Set-ADAccountControl -Identity "svc-web" -TrustedToAuthForDelegation $true -ErrorAction SilentlyContinue
    Write-Host "[VULN] svc-web configured for Constrained Delegation w/ protocol transition to DC01"
} catch { }

# -----------------------------------------------------------------------
# 14. RESOURCE-BASED CONSTRAINED DELEGATION (RBCD) misconfig
# -----------------------------------------------------------------------
try {
    New-ADComputer -Name "FILE01" -Path $OU_Computers -Enabled $true -ErrorAction SilentlyContinue
    $lowPrivComputer = Get-ADComputer "APP01"
    Set-ADComputer -Identity "FILE01" -PrincipalsAllowedToDelegateToAccount $lowPrivComputer
    Write-Host "[VULN] APP01$ allowed to delegate to FILE01$ (RBCD abuse path)"
} catch { }

# -----------------------------------------------------------------------
# 15. GenericAll FOR "Domain Users" OVER AN OU (VULN: broad, low-priv object control)
# -----------------------------------------------------------------------
try {
    $domainUsersGroup = Get-ADGroup "Domain Users"
    $ouTarget = Get-ADOrganizationalUnit -Identity $OU_Contract
    $acl = Get-Acl "AD:\$($ouTarget.DistinguishedName)"
    $sid = New-Object System.Security.Principal.SecurityIdentifier ($domainUsersGroup.SID)
    $identity = [System.Security.Principal.IdentityReference] $sid
    $adRight = [System.DirectoryServices.ActiveDirectoryRights]::GenericAll
    $type = [System.Security.AccessControl.AccessControlType]::Allow
    $inheritanceType = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All
    $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($identity,$adRight,$type,$inheritanceType)
    $acl.AddAccessRule($ace)
    Set-Acl -Path "AD:\$($ouTarget.DistinguishedName)" -AclObject $acl
    Write-Host "[VULN] Domain Users granted GenericAll over the Contractors OU"
} catch { }

# -----------------------------------------------------------------------
# 16. ANONYMOUS LDAP BIND ALLOWED (VULN: unauthenticated enumeration)
# -----------------------------------------------------------------------
try {
    $rootDSE = Get-ADRootDSE
    $configNC = $rootDSE.configurationNamingContext
    $dsHeuristicsPath = "CN=Directory Service,CN=Windows NT,CN=Services,$configNC"
    Set-ADObject -Identity $dsHeuristicsPath -Replace @{dSHeuristics="0000002"} -ErrorAction SilentlyContinue
    Write-Host "[VULN] dSHeuristics set to allow anonymous LDAP binds"
} catch { }

# -----------------------------------------------------------------------
# 17. GPP CPASSWORD IN SYSVOL (VULN: MS14-025, reversible AES key is public)
# -----------------------------------------------------------------------
try {
    $sysvolPath = "C:\Windows\SYSVOL\domain\Policies"
    $gpoName = (New-GUID).Guid
    $gpoPath = Join-Path $sysvolPath "{$gpoName}\Machine\Preferences\Groups"
    New-Item -ItemType Directory -Path $gpoPath -Force | Out-Null

    # Well-known public MS14-025 AES key -> this cpassword decrypts to "P@ssword123!"
    $cpassword = "j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"
    $groupsXml = @"
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="LocalAdmin" image="2" changed="2024-01-01 00:00:00" uid="{$((New-Guid).Guid)}">
    <Properties action="U" newName="" fullName="" description="Local Admin pushed via GPP" cpassword="$cpassword" changeLogon="0" noChange="0" neverExpires="1" acctDisabled="0" userName="LocalAdmin"/>
  </User>
</Groups>
"@
    $groupsXml | Out-File -FilePath (Join-Path $gpoPath "Groups.xml") -Encoding UTF8
    Write-Host "[VULN] Legacy GPP Groups.xml with cpassword dropped in SYSVOL (MS14-025)"
} catch {
    Write-Host "Could not write GPP cpassword file: $_"
}

# -----------------------------------------------------------------------
# 18. SUMMARY
# -----------------------------------------------------------------------
$total = (Get-ADUser -Filter *).Count
Write-Host ""
Write-Host "==== DONE ====" -ForegroundColor Cyan
Write-Host "Total AD user objects: $total"
Write-Host "See README.md for the full vulnerability -> account mapping and attack cheatsheet."
