#Requires -Version 5.1
<#
.SYNOPSIS
    Deploys NordGrid's Conditional Access policies from JSON files (policy as code).

.DESCRIPTION
    - Validates every policy file first and refuses to deploy anything if a policy
      does not exclude the break-glass group or has no business justification.
    - Refuses to deploy if the break-glass group does not exist or is empty.
    - Creates or updates the "allowed countries" named location.
    - Creates new policies or updates existing ones (matched by display name).
    - Deploys in report-only mode by default. -State On asks for confirmation per policy.
    - Writes a CSV audit log of every action to .\logs.

.EXAMPLE
    .\scripts\Deploy-CAPolicies.ps1 -ValidateOnly
    Checks all policy files offline. No sign-in, no changes.
.EXAMPLE
    .\scripts\Deploy-CAPolicies.ps1 -TenantId <tenant-id> -WhatIf
    Shows what would be created or updated in the tenant.
.EXAMPLE
    .\scripts\Deploy-CAPolicies.ps1 -TenantId <tenant-id>
    Deploys all P1 policies in report-only mode.
.EXAMPLE
    .\scripts\Deploy-CAPolicies.ps1 -TenantId <tenant-id> -Policy CA003 -State On
    Enforces only CA003 (asks for confirmation).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$TenantId,
    [ValidateSet('ReportOnly', 'On', 'Off')]
    [string]$State = 'ReportOnly',
    [string[]]$Policy,
    [switch]$IncludeP2,
    [switch]$ValidateOnly,
    [switch]$Force,
    [string]$PolicyFolder = 'policies',
    [string]$SettingsPath = 'config\settings.json',
    [string]$LogFolder = 'logs'
)

$ErrorActionPreference = 'Stop'
# Default paths are relative to the repo root (the folder above \scripts)
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path | Split-Path -Parent
foreach ($v in @('PolicyFolder', 'SettingsPath', 'LogFolder')) {
    if (-not $PSBoundParameters.ContainsKey($v)) {
        Set-Variable -Name $v -Value (Join-Path $RepoRoot (Get-Variable -Name $v -ValueOnly)) -WhatIf:$false
    }
}

$BreakGlassToken = '{{BreakGlassGroupId}}'
$LocationToken   = '{{AllowedCountriesLocationId}}'
$StateMap = @{ ReportOnly = 'enabledForReportingButNotEnforced'; On = 'enabled'; Off = 'disabled' }
$script:Log = New-Object System.Collections.Generic.List[object]
$RunId = Get-Date -Format 'yyyyMMdd-HHmmss'

function Write-CALog {
    param([string]$Target, [string]$Action, [string]$Result, [string]$Detail = '')
    $script:Log.Add([pscustomobject]@{
        Timestamp = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss'); RunId = $RunId
        Target = $Target; Action = $Action; Result = $Result; Detail = $Detail
    })
    $color = switch ($Result) { 'Done' { 'Green' } 'WhatIf' { 'Cyan' } 'Valid' { 'Green' } 'Skipped' { 'DarkGray' } 'Invalid' { 'Red' } 'Failed' { 'Red' } default { 'Gray' } }
    $line = '{0,-8} {1,-40} {2}' -f $Result, $Target, $Action
    if ($Detail) { $line += "  [$Detail]" }
    Write-Host $line -ForegroundColor $color
}

function Save-CALog {
    New-Item -ItemType Directory -Force -Path $LogFolder -WhatIf:$false | Out-Null
    $file = Join-Path $LogFolder "ca-deploy-$RunId.csv"
    $script:Log | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    Write-Host "Audit log: $file"
}

# Returns a list of problems with one policy definition (empty list = valid).
function Test-CAPolicyDefinition {
    param($Definition, [string]$FileName)
    $problems = New-Object System.Collections.Generic.List[string]
    $id = [IO.Path]::GetFileNameWithoutExtension($FileName)
    if ($Definition.displayName -ne $id) { $problems.Add("displayName '$($Definition.displayName)' must match the file name '$id'") }
    if ($id -notmatch '^CA\d{3}-') { $problems.Add('name must start with CA<3 digits>-') }
    if (-not $Definition._meta -or -not $Definition._meta.justification) { $problems.Add('missing _meta.justification (every policy needs a business reason)') }
    if (-not $Definition._meta -or $Definition._meta.license -notin @('P1', 'P2')) { $problems.Add('_meta.license must be P1 or P2') }
    $users = $Definition.conditions.users
    if (-not $users) { $problems.Add('missing conditions.users') }
    elseif (@($users.excludeGroups) -notcontains $BreakGlassToken) { $problems.Add("does not exclude the break-glass group ($BreakGlassToken): lock-out risk") }
    if (-not $Definition.conditions.applications) { $problems.Add('missing conditions.applications') }
    if (-not $Definition.grantControls -and -not $Definition.sessionControls) { $problems.Add('needs grantControls or sessionControls') }
    $problems
}

# GET with paging
function Get-GraphAll {
    param([string]$Uri)
    $items = New-Object System.Collections.Generic.List[object]
    while ($Uri) {
        $r = Invoke-MgGraphRequest -Method GET -Uri $Uri
        foreach ($v in @($r.value)) { $items.Add($v) }
        $Uri = $r['@odata.nextLink']
    }
    $items.ToArray()
}

#region Load and validate ------------------------------------------------------------

$settings = Get-Content -Raw -Path $SettingsPath | ConvertFrom-Json
$files = @(Get-ChildItem -Path $PolicyFolder -Filter 'CA*.json' | Sort-Object Name)
if ($Policy) { $files = @($files | Where-Object { $f = $_.Name; @($Policy | Where-Object { $f -like "$_*" }).Count -gt 0 }) }
if ($files.Count -eq 0) { throw "No policy files found in $PolicyFolder$(if ($Policy) { " matching $($Policy -join ', ')" })" }

Write-Host ''
Write-Host "Conditional Access deploy $RunId | target state: $State | $($files.Count) policy file(s)" -ForegroundColor White
Write-Host ('-' * 90) -ForegroundColor DarkGray

$plan = New-Object System.Collections.Generic.List[object]
$invalid = 0
foreach ($file in $files) {
    $raw = Get-Content -Raw -Path $file.FullName
    try { $def = $raw | ConvertFrom-Json }
    catch { Write-CALog $file.BaseName 'Parse JSON' 'Invalid' $_.Exception.Message; $invalid++; continue }
    $problems = @(Test-CAPolicyDefinition -Definition $def -FileName $file.Name)
    if ($problems.Count) {
        foreach ($p in $problems) { Write-CALog $file.BaseName 'Validate' 'Invalid' $p }
        $invalid++
        continue
    }
    Write-CALog $file.BaseName "Validate ($($def._meta.license)): $($def._meta.summary)" 'Valid'
    $plan.Add([pscustomobject]@{ Name = $file.BaseName; Raw = $raw; License = $def._meta.license })
}

if ($invalid) {
    Save-CALog
    throw "$invalid policy file(s) failed validation. Nothing was deployed."
}

if ($ValidateOnly) {
    Write-Host ('-' * 90) -ForegroundColor DarkGray
    Write-Host "All $($plan.Count) policy files are valid. (-ValidateOnly: no sign-in, nothing deployed.)" -ForegroundColor Green
    Save-CALog
    return
}
#endregion

#region Connect and safety checks ----------------------------------------------------

if (-not $TenantId) { throw 'Pass -TenantId <your tenant ID> (Entra admin center > Overview).' }
if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) { throw 'Run: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser' }
Import-Module Microsoft.Graph.Authentication
Connect-MgGraph -TenantId $TenantId -Scopes 'Policy.ReadWrite.ConditionalAccess', 'Policy.Read.All', 'Group.Read.All' -NoWelcome
$ctx = Get-MgContext
Write-Host "Connected to tenant $($ctx.TenantId) as $($ctx.Account)" -ForegroundColor White

# Safety check: the break-glass group must exist and have at least one member
$bgName = $settings.breakGlassGroupName
$groups = @(Get-GraphAll ('v1.0/groups?$filter=' + [uri]::EscapeDataString("displayName eq '$($bgName -replace "'", "''")'")))
if ($groups.Count -ne 1) { throw "Safety check failed: expected exactly one group named '$bgName', found $($groups.Count). Nothing was deployed." }
$bgId = $groups[0].id
$members = @(Get-GraphAll "v1.0/groups/$bgId/members?`$select=id")
if ($members.Count -eq 0) { throw "Safety check failed: break-glass group '$bgName' has no members. Nothing was deployed." }
Write-CALog $bgName "Break-glass group found with $($members.Count) member(s)" 'Valid'

# P2-only policies are skipped unless -IncludeP2
$deployable = @($plan | Where-Object { $IncludeP2 -or $_.License -ne 'P2' })
foreach ($p in @($plan | Where-Object { $_.License -eq 'P2' -and -not $IncludeP2 })) {
    Write-CALog $p.Name 'Requires Entra ID P2' 'Skipped' 'use -IncludeP2 when P2 is licensed'
}
#endregion

#region Named location ----------------------------------------------------------------

$locSettings = $settings.allowedCountriesLocation
$locId = $null
if (@($deployable | Where-Object { $_.Raw -like "*$LocationToken*" }).Count) {
    $existingLoc = @(Get-GraphAll 'v1.0/identity/conditionalAccess/namedLocations' | Where-Object { $_.displayName -eq $locSettings.displayName })
    $locBody = @{
        '@odata.type'                     = '#microsoft.graph.countryNamedLocation'
        displayName                       = $locSettings.displayName
        countriesAndRegions               = @($locSettings.countries)
        includeUnknownCountriesAndRegions = $false
        countryLookupMethod               = 'clientIpAddress'
    } | ConvertTo-Json -Depth 5
    if ($existingLoc.Count -eq 0) {
        if ($PSCmdlet.ShouldProcess($locSettings.displayName, "Create named location ($($locSettings.countries -join ', '))")) {
            $created = Invoke-MgGraphRequest -Method POST -Uri 'v1.0/identity/conditionalAccess/namedLocations' -Body $locBody -ContentType 'application/json'
            $locId = $created.id
            Write-CALog $locSettings.displayName "Create named location ($($locSettings.countries -join ', '))" 'Done'
        }
        else {
            $locId = '00000000-0000-0000-0000-000000000000'
            Write-CALog $locSettings.displayName "Create named location ($($locSettings.countries -join ', '))" 'WhatIf'
        }
    }
    else {
        $locId = $existingLoc[0].id
        $current = @($existingLoc[0].countriesAndRegions) | Sort-Object
        $wanted = @($locSettings.countries) | Sort-Object
        if (($current -join ',') -ne ($wanted -join ',')) {
            if ($PSCmdlet.ShouldProcess($locSettings.displayName, "Update countries to $($wanted -join ', ')")) {
                Invoke-MgGraphRequest -Method PATCH -Uri "v1.0/identity/conditionalAccess/namedLocations/$locId" -Body $locBody -ContentType 'application/json' | Out-Null
                Write-CALog $locSettings.displayName "Update countries to $($wanted -join ', ')" 'Done'
            }
            else { Write-CALog $locSettings.displayName "Update countries to $($wanted -join ', ')" 'WhatIf' }
        }
        else { Write-CALog $locSettings.displayName 'Named location up to date' 'Skipped' }
    }
}
#endregion

#region Policies ----------------------------------------------------------------------

$existing = @{}
foreach ($p in @(Get-GraphAll 'v1.0/identity/conditionalAccess/policies')) { $existing[$p.displayName] = $p.id }

foreach ($p in $deployable) {
    $json = $p.Raw.Replace($BreakGlassToken, $bgId)
    if ($locId) { $json = $json.Replace($LocationToken, $locId) }
    $def = $json | ConvertFrom-Json
    $def.PSObject.Properties.Remove('_meta')
    $def.state = $StateMap[$State]
    $body = $def | ConvertTo-Json -Depth 10

    $isUpdate = $existing.ContainsKey($p.Name)
    $action = "$(if ($isUpdate) { 'Update' } else { 'Create' }) as $State"

    if (-not $PSCmdlet.ShouldProcess($p.Name, $action)) { Write-CALog $p.Name $action 'WhatIf'; continue }
    if ($State -eq 'On' -and -not $Force -and -not $PSCmdlet.ShouldContinue("Enforce $($p.Name)? Users will be blocked or challenged for real.", 'Confirm enforcement')) {
        Write-CALog $p.Name $action 'Skipped' 'not confirmed'
        continue
    }
    try {
        if ($isUpdate) {
            Invoke-MgGraphRequest -Method PATCH -Uri "v1.0/identity/conditionalAccess/policies/$($existing[$p.Name])" -Body $body -ContentType 'application/json' | Out-Null
        }
        else {
            Invoke-MgGraphRequest -Method POST -Uri 'v1.0/identity/conditionalAccess/policies' -Body $body -ContentType 'application/json' | Out-Null
        }
        Write-CALog $p.Name $action 'Done'
    }
    catch { Write-CALog $p.Name $action 'Failed' $_.Exception.Message }
}
#endregion

Write-Host ('-' * 90) -ForegroundColor DarkGray
$script:Log | Group-Object Result | Sort-Object Name | ForEach-Object { Write-Host ('  {0,-8} {1}' -f $_.Name, $_.Count) }
Save-CALog
if (@($script:Log | Where-Object { $_.Result -eq 'Failed' }).Count) { exit 1 }
