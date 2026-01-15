<#

Requires: Microsoft.Graph PowerShell SDK
Outputs: .\PersonaMemberships.csv (with MFARegistered True/False for users)
Author: Dwayne Soare
Date: January 2026

Description:

This PowerShell script connects to Microsoft Entra ID (Azure AD) using Microsoft Graph and builds a single, auditable table of identities and persona group membership.
It enumerates all licensed Microsoft 365 users and all service principals, checks their membership across a defined set of CA-Persona groups, and records which personas each identity belongs to. 
For users, the script also determines whether MFA is registered by inspecting the user’s authentication methods (Authenticator app, phone, FIDO2, Windows Hello, or software OATH). 
The output clearly highlights identities that belong to no persona, multiple personas, or exactly one, making it suitable for Conditional Access validation, identity hygiene reviews, and security audits.

#>

# --- Connect ---
if (-not (Get-Module Microsoft.Graph -ListAvailable)) {
    Install-Module Microsoft.Graph -Scope CurrentUser -Force
}
$scopes = @(
    "User.Read.All",
    "Group.Read.All",
    "Directory.Read.All",
    "Application.Read.All",
    "UserAuthenticationMethod.Read.All"  # <-- key for MFA info
)
Connect-MgGraph -Scopes $scopes | Out-Null

# --- Persona groups to check ---
$PersonaGroups = @(
    "CA-Persona-Microsoft365ServiceAccounts",
    "CA-Persona-Internals",
    "CA-Persona-Developers",
    "CA-Persona-OnPremisesServiceAccounts",
    "CA-Persona-CorpServiceAccounts",
    "CA-Persona-TeamsDevices",
    "CA-Persona-GuestAdmins",
    "CA-Persona-WorkloadIdentities",
    "CA-Persona-Admins",
    "CA-Persona-Global",
    "CA-Persona-Externals",
    "CA-Persona-Guests",
    "CA-Persona-AzureServiceAccounts"
)

# --- Helper: get group id by displayName ---
function Get-GroupId {
    param([string]$Name)
    $escaped = $Name -replace "'", "''"
    (Get-MgGroup -Filter "displayName eq '$escaped'" -ErrorAction SilentlyContinue).Id
}

# --- Helper: get members (user upns + service principal ids) ---
function Get-GroupMembers {
    param([string]$GroupId)

    $users = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $sps   = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    if (-not $GroupId) { return @{Users=$users; SPs=$sps} }

    $members = Get-MgGroupMember -GroupId $GroupId -All -ErrorAction SilentlyContinue
    foreach ($m in $members) {
        switch ($m.AdditionalProperties.'@odata.type') {
            '#microsoft.graph.user' {
                $upn = $m.AdditionalProperties.userPrincipalName
                if ($upn) { [void]$users.Add($upn.ToLower()) }
            }
            '#microsoft.graph.servicePrincipal' {
                $id = $m.AdditionalProperties.id
                if ($id) { [void]$sps.Add($id) }
            }
        }
    }
    return @{Users=$users; SPs=$sps}
}

# --- Helper: build MFA map from auth methods ---
function Get-MfaMapFromAuthMethods {
    param($Users)

    $map = @{}

    # Strong MFA-capable method types we care about
    $mfaTypes = @(
        '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod',
        '#microsoft.graph.phoneAuthenticationMethod',
        '#microsoft.graph.fido2AuthenticationMethod',
        '#microsoft.graph.windowsHelloForBusinessAuthenticationMethod',
        '#microsoft.graph.softwareOathAuthenticationMethod'
    )

    foreach ($u in $Users) {
        $upn = $u.UserPrincipalName.ToLower()
        $hasMfa = $false

        try {
            $methods = Get-MgUserAuthenticationMethod -UserId $u.Id -ErrorAction SilentlyContinue
            if ($methods) {
                $hasMfa = $methods.AdditionalProperties.'@odata.type' -match ($mfaTypes -join '|')
            }
        } catch {
            $hasMfa = $false
        }

        $map[$upn] = [bool]$hasMfa
    }

    return $map
}

# --- Get all licensed users ---
$licensedUsers = Get-MgUser -All -Property Id,DisplayName,UserPrincipalName,AssignedLicenses |
    Where-Object { $_.AssignedLicenses.Count -gt 0 } |
    Select-Object Id,DisplayName,UserPrincipalName

# --- Get all service principals ---
$servicePrincipals = Get-MgServicePrincipal -All -Property Id,AppId,DisplayName |
    Select-Object Id,AppId,DisplayName

# --- Build MFA map (UPN -> True/False) ---
Write-Host "Collecting MFA registration (per-user auth methods)..." -ForegroundColor Cyan
$mfaMap = Get-MfaMapFromAuthMethods -Users $licensedUsers

# --- Build membership maps for each persona group ---
$GroupMaps = @{}
foreach ($g in $PersonaGroups) {
    Write-Host "Collecting members for group: $g"
    $gid = Get-GroupId $g
    $GroupMaps[$g] = Get-GroupMembers $gid
}

# --- Combine principals (users + SPs) ---
$allPrincipals = @()

$allPrincipals += $licensedUsers | ForEach-Object {
    [pscustomobject]@{
        PrincipalType     = 'User'
        DisplayName       = $_.DisplayName
        PrincipalName     = $_.UserPrincipalName.ToLower()
        ObjectId          = $_.Id
        AppId             = $null
    }
}

$allPrincipals += $servicePrincipals | ForEach-Object {
    [pscustomobject]@{
        PrincipalType     = 'ServicePrincipal'
        DisplayName       = $_.DisplayName
        PrincipalName     = $null
        ObjectId          = $_.Id
        AppId             = $_.AppId
    }
}

# --- Build final rows ---
$rows = foreach ($p in $allPrincipals) {
    $line = [ordered]@{
        PrincipalType      = $p.PrincipalType
        DisplayName        = $p.DisplayName
        UserPrincipalName  = $p.PrincipalName
        AppId              = $p.AppId
        MFARegistered      = $null  # will be True/False for users, blank for SPs
    }

    if ($p.PrincipalType -eq 'User' -and $p.PrincipalName) {
        $line.MFARegistered = [bool]$mfaMap[$p.PrincipalName]
    }

    $count = 0
    foreach ($g in $PersonaGroups) {
        $isMember = if ($p.PrincipalType -eq 'User') {
            $GroupMaps[$g].Users.Contains($p.PrincipalName)
        } else {
            $GroupMaps[$g].SPs.Contains($p.ObjectId)
        }
        $line[$g] = $isMember
        if ($isMember) { $count++ }
    }

    $line["GroupCount"]  = $count
    $line["GroupStatus"] = if ($count -eq 0) { "None" } elseif ($count -gt 1) { "Multiple" } else { "Single" }

    [pscustomobject]$line
}

# --- Export ---
$rows |
    Sort-Object PrincipalType, DisplayName |
    Export-Csv ".\PersonaMemberships.csv" -NoTypeInformation

Write-Host "Done! Exported .\PersonaMemberships.csv with MFARegistered = True/False for users." -ForegroundColor Green
