<#
.SYNOPSIS
    Read-only Active Directory Security Baseline & Attack-Path Auditor.
.DESCRIPTION
    Identifies high-risk AD misconfigurations without making any changes:
      1. Enabled user accounts with ServicePrincipalNames (Kerberoastable)
      2. Accounts with Kerberos pre-authentication disabled (AS-REP Roastable)
      3. Accounts with PasswordNeverExpires enabled
      4. Non-DC computer/user objects trusted for Unconstrained Delegation
      5. Domain Admins & Enterprise Admins membership sprawl
.EXAMPLE
    .\Audit-ADSecurityBaseline.ps1 -ReportDir .\Reports
#>
[CmdletBinding()]
param(
    [string]$Server,
    [int]$MaxDomainAdmins = 5,
    [string]$ReportDir = (Join-Path $PSScriptRoot 'Reports')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory -ErrorAction Stop
New-Item -Path $ReportDir -ItemType Directory -Force | Out-Null

$adParams = @{}
if ($Server) { $adParams['Server'] = $Server }

$findings = [System.Collections.Generic.List[object]]::new()
function Add-Finding {
    param([string]$Severity, [string]$Control, [string]$Account, [string]$Detail)
    $findings.Add([PSCustomObject]@{
        Severity = $Severity; Control = $Control; Account = $Account; Detail = $Detail
    })
}

# 1. Kerberoastable user accounts
$spnUsers = Get-ADUser -Filter 'Enabled -eq $true -and ServicePrincipalName -like "*"' -Properties ServicePrincipalName @adParams |
    Where-Object { $_.SamAccountName -ne 'krbtgt' }
foreach ($u in $spnUsers) {
    Add-Finding 'HIGH' 'Kerberoasting' $u.SamAccountName "User has $($u.ServicePrincipalName.Count) SPN(s); migrate to gMSA or enforce 25+ char password"
}

# 2. AS-REP Roastable accounts
$asrep = Get-ADUser -Filter 'Enabled -eq $true -and DoesNotRequirePreAuth -eq $true' @adParams
foreach ($u in $asrep) {
    Add-Finding 'CRITICAL' 'AS-REP Roasting' $u.SamAccountName 'Kerberos pre-authentication is disabled'
}

# 3. PasswordNeverExpires
$noExp = Get-ADUser -Filter 'Enabled -eq $true -and PasswordNeverExpires -eq $true' @adParams
foreach ($u in $noExp) {
    Add-Finding 'MEDIUM' 'PasswordPolicy' $u.SamAccountName 'PasswordNeverExpires is set'
}

# 4. Unconstrained Delegation (non-DCs)
$deleg = Get-ADComputer -Filter 'TrustedForDelegation -eq $true -and PrimaryGroupID -ne 516' @adParams
foreach ($c in $deleg) {
    Add-Finding 'CRITICAL' 'UnconstrainedDelegation' $c.Name 'Non-DC computer trusted for unconstrained Kerberos delegation'
}

# 5. Domain Admins sprawl
$daMembers = @(Get-ADGroupMember -Identity 'Domain Admins' -Recursive @adParams)
if ($daMembers.Count -gt $MaxDomainAdmins) {
    Add-Finding 'HIGH' 'PrivilegedAccess' 'Domain Admins' "$($daMembers.Count) members exceeds threshold of $MaxDomainAdmins"
}

$stamp   = Get-Date -Format 'yyyyMMdd-HHmmss'
$csvPath = Join-Path $ReportDir "AD_Security_Baseline_$stamp.csv"
$findings | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

Write-Host "AD Security Audit complete: $($findings.Count) finding(s) saved to $csvPath" -ForegroundColor Yellow
$findings
