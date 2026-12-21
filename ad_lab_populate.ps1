<#
  ad_lab_populate.ps1  -  CSA Online, Sessions 32 and 33
  Fills the ictak.lab training domain with OUs, users, groups, computers
  and a set of deliberate weaknesses for learners to find.

  Run ONCE on DC01, in an elevated PowerShell, AFTER the forest is created
  and the server has rebooted:

      Set-ExecutionPolicy -Scope Process Bypass -Force
      .\ad_lab_populate.ps1 -StudentCount 40

  TRAINING LAB ONLY. Every weakness below is on purpose. Never run this
  on a real or shared domain. Take an EBS snapshot of DC01 after it runs,
  and restore that snapshot after Session 32 and after Session 33.
#>
param(
    [int]$StudentCount = 40,
    [string]$StudentPassword = 'Learner@32'
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$domain  = Get-ADDomain
$base    = $domain.DistinguishedName          # DC=ictak,DC=lab
$dns     = $domain.DNSRoot                    # ictak.lab
$netbios = $domain.NetBIOSName                # ICTAK

function New-Ou($name, $path) {
    $dn = "OU=$name,$path"
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$dn'" -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name $name -Path $path -ProtectedFromAccidentalDeletion $false
    }
    return $dn
}

function New-LabUser($sam, $first, $last, $ou, $pwd, $title, $dept, $desc) {
    if (Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue) { return }
    $p = @{
        Name                  = "$first $last"
        GivenName             = $first
        Surname               = $last
        SamAccountName        = $sam
        UserPrincipalName     = "$sam@$dns"
        Path                  = $ou
        AccountPassword       = (ConvertTo-SecureString $pwd -AsPlainText -Force)
        Enabled               = $true
        PasswordNeverExpires  = $true
        Title                 = $title
        Department            = $dept
        Company               = 'ICTAK (training lab)'
    }
    if ($desc) { $p.Description = $desc }
    New-ADUser @p
}

Write-Host "[1/8] Password policy (finding 1)" -ForegroundColor Cyan
# Finding 1 is Windows' own default: minimum length 7 and NO account lockout,
# so a password can be guessed forever (password spraying). We leave the
# Default Domain Policy GPO as it is: it would overwrite any change made here.
# Complexity stays on, so every password below meets it (and none contains
# the user's own name, which complexity also forbids).
Get-ADDefaultDomainPasswordPolicy | Format-List MinPasswordLength, ComplexityEnabled, LockoutThreshold

Write-Host "[2/8] OUs" -ForegroundColor Cyan
$top   = New-Ou 'ICTAK' $base
$kochi = New-Ou 'Kochi' $top
$tvm   = New-Ou 'Thiruvananthapuram' $top
$grpOu = New-Ou 'Groups' $top
$srvOu = New-Ou 'Servers' $top
$wksOu = New-Ou 'Workstations' $top
$svcOu = New-Ou 'Service Accounts' $top
$trnOu = New-Ou 'Training' $top

Write-Host "[3/8] Staff accounts" -ForegroundColor Cyan
$staff = @(
  # sam,              first,     last,       ou,     password,          title,                  dept,      description
  @('anjali.nair',    'Anjali',  'Nair',     $kochi, 'Kochi@Fin#2026',  'Accounts Executive',   'Finance', $null),
  @('joseph.thomas',  'Joseph',  'Thomas',   $kochi, 'Fin!Mgr2026x', 'Finance Manager',      'Finance', $null),
  @('deepa.varghese', 'Deepa',   'Varghese', $kochi, 'Ledger#77Kochi',  'Accountant',           'Finance', $null),
  @('arjun.pillai',   'Arjun',   'Pillai',   $kochi, 'Sales$Kochi2026', 'Sales Lead',           'Sales',   $null),
  @('meera.krishnan', 'Meera',   'Krishnan', $kochi, 'Spice%Route31',   'Sales Executive',      'Sales',   $null),
  @('fathima.beevi',  'Fathima', 'Beevi',    $tvm,   'People&HR2026',  'HR Manager',           'HR',      $null),
  @('lakshmi.iyer',   'Lakshmi', 'Iyer',     $tvm,   'Payroll*4521',  'HR Executive',         'HR',      $null),
  @('rahul.menon',    'Rahul',   'Menon',    $tvm,   'Desk!Tvm2026a', 'IT Support Engineer',  'IT',      $null),
  @('nikhil.das',     'Nikhil',  'Das',      $tvm,   'Desk@Tvm2026b', 'IT Support Engineer',  'IT',      $null),
  @('sreejith.kumar', 'Sreejith','Kumar',    $tvm,   'Sr33jith!Adm1n#', 'Systems Administrator','IT',      $null),
  @('vishnu.prasad',  'Vishnu',  'Prasad',   $kochi, 'Left^Ictak2025', 'Sales Executive',      'Sales',   'Left the company in March 2025'),
  # finding 2: a password written in a description field
  @('helpdesk.temp',  'Helpdesk','Temp',     $tvm,   'Ictak@123',     'Temporary Helpdesk',   'IT',      'New joiner account. Default pwd: Ictak@123 (change on first login)'),
  # finding 3: a forgotten Domain Admin
  @('test.admin',     'Test',    'Admin',    $tvm,   'Migr8!Temp#Adm',  'Migration test',       'IT',      'Temp account for 2024 migration - delete after Jan 2025'),
  # bonus finding: Kerberos pre-authentication switched off (Session 33: AS-REP roasting)
  @('kiran.joseph',   'Kiran',   'Joseph',   $kochi, 'Princess1',       'Warehouse Supervisor', 'Operations', $null)
)
foreach ($u in $staff) { New-LabUser @u }
Disable-ADAccount -Identity 'vishnu.prasad'
Set-ADAccountControl -Identity 'kiran.joseph' -DoesNotRequirePreAuth $true
# Session 33: DCs patched from July 2026 (CVE-2026-20833) give AES-only service tickets to accounts
# with no explicit setting. Allow RC4 here, as admins do for old apps, so impacket gets RC4 hashes.
Set-ADUser 'kiran.joseph' -Replace @{'msDS-SupportedEncryptionTypes' = 0x1C}

Write-Host "[4/8] Service accounts" -ForegroundColor Cyan
# finding 5: a user account with an SPN and a weak password (Session 33: Kerberoasting;
# 'Sunshine1' falls to rockyou.txt with hashcat's best64 rule)
New-LabUser 'svc_sql' 'SQL' 'Service' $svcOu 'Sunshine1' 'Service account' 'IT' 'SQL Server service account for DB01'
Set-ADUser 'svc_sql' -ServicePrincipalNames @{Add = "MSSQLSvc/db01.$($dns):1433", "MSSQLSvc/db01.$($dns)"}
Set-ADUser 'svc_sql' -Replace @{'msDS-SupportedEncryptionTypes' = 0x1C}   # RC4 + AES, see kiran.joseph above
# finding 6 (with the NETLOGON script below): svc_backup can replicate the directory (Session 33: DCSync)
New-LabUser 'svc_backup' 'Backup' 'Service' $svcOu 'Bkp@Kochi2024' 'Service account' 'IT' 'Nightly file share backup'

Write-Host "[5/8] Groups and memberships" -ForegroundColor Cyan
foreach ($g in 'Finance','HR','Sales','IT Support','SQL Admins','VPN Users') {
    if (-not (Get-ADGroup -Filter "Name -eq '$g'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name $g -GroupScope Global -GroupCategory Security -Path $grpOu
    }
}
Add-ADGroupMember 'Finance'    -Members anjali.nair, joseph.thomas, deepa.varghese
Add-ADGroupMember 'HR'         -Members fathima.beevi, lakshmi.iyer
Add-ADGroupMember 'Sales'      -Members arjun.pillai, meera.krishnan, vishnu.prasad
Add-ADGroupMember 'IT Support' -Members rahul.menon, nikhil.das, helpdesk.temp
Add-ADGroupMember 'SQL Admins' -Members sreejith.kumar, svc_sql
Add-ADGroupMember 'VPN Users'  -Members joseph.thomas, arjun.pillai, sreejith.kumar
# finding 3: Domain Admins = 2 direct members + a whole nested group
Add-ADGroupMember 'Domain Admins' -Members sreejith.kumar, test.admin, 'IT Support'

Write-Host "[6/8] Computer objects (finding 4: an end-of-support server)" -ForegroundColor Cyan
$computers = @(
  @('KOC-FIN-PC01', $wksOu, 'Windows 11 Pro',                 '10.0 (26100)'),
  @('KOC-SAL-PC02', $wksOu, 'Windows 11 Pro',                 '10.0 (26100)'),
  @('TVM-HR-PC01',  $wksOu, 'Windows 10 Pro',                 '10.0 (19045)'),
  @('TVM-IT-PC01',  $wksOu, 'Windows 11 Pro',                 '10.0 (26100)'),
  @('DB01',         $srvOu, 'Windows Server 2019 Standard',   '10.0 (17763)'),
  @('FS01',         $srvOu, 'Windows Server 2022 Standard',   '10.0 (20348)'),
  @('LEGACY-FS',    $srvOu, 'Windows Server 2012 R2 Standard','6.3 (9600)')
)
foreach ($c in $computers) {
    if (-not (Get-ADComputer -Filter "Name -eq '$($c[0])'" -ErrorAction SilentlyContinue)) {
        New-ADComputer -Name $c[0] -SamAccountName "$($c[0])`$" -Path $c[1] `
            -DNSHostName "$($c[0].ToLower()).$dns" -OperatingSystem $c[2] -OperatingSystemVersion $c[3] -Enabled $true
    }
}
Set-ADComputer 'LEGACY-FS' -Description 'Old file server - still holds Finance archive. Do not switch off.'

Write-Host "[7/8] NETLOGON script with a stored password (finding 6)" -ForegroundColor Cyan
$scripts = "C:\Windows\SYSVOL\sysvol\$dns\scripts"
@"
# backup_shares.ps1 - maps the backup share before the nightly copy
# Written by sreejith.kumar, 2024
`$user = '$netbios\svc_backup'
`$pass = ConvertTo-SecureString 'Bkp@Kochi2024' -AsPlainText -Force
`$cred = New-Object System.Management.Automation.PSCredential (`$user, `$pass)
New-PSDrive -Name B -PSProvider FileSystem -Root '\\fs01.$dns\backup' -Credential `$cred
robocopy '\\fs01.$dns\finance' 'B:\finance' /MIR /R:1 /W:1
"@ | Set-Content -Path "$scripts\backup_shares.ps1" -Encoding ASCII
"@echo off`r`nnet use H: \\fs01.$dns\home\%USERNAME% /persistent:no" |
    Set-Content -Path "$scripts\logon.bat" -Encoding ASCII

# svc_backup gets the two replication rights that DCSync needs (used in Session 33)
dsacls $base /G "$netbios\svc_backup:CA;Replicating Directory Changes" | Out-Null
dsacls $base /G "$netbios\svc_backup:CA;Replicating Directory Changes All" | Out-Null

Write-Host "[8/8] Learner accounts" -ForegroundColor Cyan
$rows = @()
for ($i = 1; $i -le $StudentCount; $i++) {
    $sam = 'student{0:D2}' -f $i
    New-LabUser $sam 'Student' ('{0:D2}' -f $i) $trnOu $StudentPassword 'Learner' 'Training' 'CSA Online learner account'
    $rows += [pscustomobject]@{ Username = "$netbios\$sam"; Password = $StudentPassword }
}
$rows | Export-Csv -Path "$env:USERPROFILE\Desktop\ictak_learners.csv" -NoTypeInformation

Write-Host ""
Write-Host "Done. Domain $dns is ready for Session 32." -ForegroundColor Green
Write-Host "Learner list: $env:USERPROFILE\Desktop\ictak_learners.csv"
Write-Host "Next: stop DC01 and take an EBS snapshot named ictak-clean."
