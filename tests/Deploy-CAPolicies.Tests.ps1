#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    Offline tests for the Conditional Access policy-as-code repository.
    No sign-in, no tenant, no licence needed.

    Run:  Invoke-Pester -Path .\tests -Output Detailed
#>

BeforeDiscovery {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $policyFiles = @(Get-ChildItem -Path (Join-Path $repoRoot 'policies') -Filter 'CA*.json' |
        ForEach-Object { @{ Name = $_.BaseName; Path = $_.FullName } })
}

BeforeAll {
    $RepoRoot   = Split-Path -Parent $PSScriptRoot
    $Script     = Join-Path $RepoRoot 'scripts\Deploy-CAPolicies.ps1'
    $PolicyDir  = Join-Path $RepoRoot 'policies'
    $Token      = '{{BreakGlassGroupId}}'

    # Runs the deploy script in offline mode against a folder of policies.
    # Write-Host output (stream 6) is hidden to keep the test output readable.
    function Invoke-Validate {
        param([string]$Folder)
        & $Script -ValidateOnly -PolicyFolder $Folder -LogFolder "$Folder-logs" 6>$null
    }

    # Rows of the audit log the script wrote for a folder.
    function Get-AuditLog {
        param([string]$Folder)
        Get-ChildItem "$Folder-logs" -Filter '*.csv' | ForEach-Object { Import-Csv -LiteralPath $_.FullName }
    }

    # Reasons the script gave for refusing policies.
    function Get-InvalidReasons {
        param([string]$Folder)
        Get-AuditLog $Folder | Where-Object Result -eq 'Invalid' | Select-Object -ExpandProperty Detail
    }

    # Copies all real policies into a temp folder, then lets a test break one of them.
    function New-PolicyFolder {
        param([scriptblock]$Break, [string]$Target = 'CA001-Admins-RequireMFA')
        $folder = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $folder | Out-Null
        Copy-Item -Path (Join-Path $PolicyDir 'CA*.json') -Destination $folder
        if ($Break) {
            $file = Join-Path $folder "$Target.json"
            $def = Get-Content -Raw $file | ConvertFrom-Json
            & $Break $def
            $def | ConvertTo-Json -Depth 10 | Set-Content -Path $file -Encoding UTF8
        }
        $folder
    }
}

Describe 'Policy file <Name>' -ForEach $policyFiles {
    BeforeAll {
        $def = Get-Content -Raw $Path | ConvertFrom-Json
    }

    It 'has a displayName that matches the file name' {
        $def.displayName | Should -Be $Name
    }

    It 'follows the naming convention CA###-Who-Control' {
        $Name | Should -Match '^CA\d{3}-[A-Za-z]+-[A-Za-z]+'
    }

    It 'excludes the break-glass group (no lock-out)' {
        @($def.conditions.users.excludeGroups) | Should -Contain $Token
    }

    It 'uses placeholders only, never hard-coded group IDs from a tenant' {
        foreach ($g in @($def.conditions.users.excludeGroups) + @($def.conditions.users.includeGroups)) {
            if ($g) { $g | Should -Match '^\{\{\w+\}\}$' }
        }
    }

    It 'has a written business justification' {
        $def._meta.justification | Should -Not -BeNullOrEmpty
        $def._meta.justification.Length | Should -BeGreaterThan 30
    }

    It 'states the licence it needs (P1 or P2)' {
        $def._meta.license | Should -BeIn @('P1', 'P2')
    }

    It 'is tagged P2 if it uses risk conditions (Identity Protection)' {
        if ($def.conditions.signInRiskLevels -or $def.conditions.userRiskLevels) {
            $def._meta.license | Should -Be 'P2'
        }
    }

    It 'is stored in report-only state' {
        $def.state | Should -Be 'enabledForReportingButNotEnforced'
    }

    It 'has a grant or session control' {
        ($def.grantControls -or $def.sessionControls) | Should -BeTrue
    }

    It 'is documented in docs/policy-design.md' {
        $id = $Name.Substring(0, 5)
        Get-Content -Raw (Join-Path $RepoRoot 'docs\policy-design.md') | Should -Match $id
    }
}

Describe 'Settings' {
    BeforeAll {
        $settings = Get-Content -Raw (Join-Path $RepoRoot 'config\settings.json') | ConvertFrom-Json
    }

    It 'names the break-glass group' {
        $settings.breakGlassGroupName | Should -Not -BeNullOrEmpty
    }

    It 'allows sign-ins from Germany only' {
        @($settings.allowedCountriesLocation.countries) | Should -Be @('DE')
    }
}

Describe 'Deploy script: offline validation' {
    It 'accepts the policies in this repository' {
        $folder = New-PolicyFolder
        { Invoke-Validate $folder } | Should -Not -Throw
    }
}

Describe 'Deploy script: refuses unsafe policies' {
    # Each case breaks one rule in CA001 and checks that the whole run is refused
    # and that the audit log names the reason.
    It 'refuses a policy without the break-glass exclusion (<Case>)' -ForEach @(
        @{ Case = 'exclusion removed';      Break = { param($d) $d.conditions.users.excludeGroups = @() } }
        @{ Case = 'wrong group excluded';   Break = { param($d) $d.conditions.users.excludeGroups = @('{{SomeOtherGroup}}') } }
    ) {
        $folder = New-PolicyFolder -Break $Break
        { Invoke-Validate $folder } | Should -Throw '*failed validation. Nothing was deployed.*'
        Get-InvalidReasons $folder | Should -Contain "does not exclude the break-glass group ($Token): lock-out risk"
    }

    It 'refuses a policy without a business justification' {
        $folder = New-PolicyFolder -Break { param($d) $d._meta.justification = '' }
        { Invoke-Validate $folder } | Should -Throw '*Nothing was deployed*'
        Get-InvalidReasons $folder | Should -Contain 'missing _meta.justification (every policy needs a business reason)'
    }

    It 'refuses a policy with an unknown licence' {
        $folder = New-PolicyFolder -Break { param($d) $d._meta.license = 'E5' }
        { Invoke-Validate $folder } | Should -Throw '*Nothing was deployed*'
        Get-InvalidReasons $folder | Should -Contain '_meta.license must be P1 or P2'
    }

    It 'refuses a policy whose displayName does not match its file' {
        $folder = New-PolicyFolder -Break { param($d) $d.displayName = 'Renamed-In-Portal' }
        { Invoke-Validate $folder } | Should -Throw '*Nothing was deployed*'
        (Get-InvalidReasons $folder) -join "`n" | Should -Match 'must match the file name'
    }

    It 'refuses a policy with no grant or session control' {
        $folder = New-PolicyFolder -Break { param($d) $d.PSObject.Properties.Remove('grantControls') }
        { Invoke-Validate $folder } | Should -Throw '*Nothing was deployed*'
        Get-InvalidReasons $folder | Should -Contain 'needs grantControls or sessionControls'
    }

    It 'refuses a file that is not valid JSON' {
        $folder = New-PolicyFolder
        Set-Content -Path (Join-Path $folder 'CA001-Admins-RequireMFA.json') -Value '{ "displayName": ' -Encoding UTF8
        { Invoke-Validate $folder } | Should -Throw '*Nothing was deployed*'
    }

    It 'refuses the whole run when only one of six policies is broken' {
        $folder = New-PolicyFolder -Target 'CA004-AllUsers-BlockOutsideGermany' -Break { param($d) $d.conditions.users.excludeGroups = @() }
        { Invoke-Validate $folder } | Should -Throw '*1 policy file(s) failed validation*'
        $log = Get-AuditLog $folder
        @($log | Where-Object Result -eq 'Valid').Count | Should -Be 5
        @($log | Where-Object Result -eq 'Done').Count | Should -Be 0
    }

    It 'refuses to run when there are no policy files' {
        $folder = Join-Path $TestDrive 'empty'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        { Invoke-Validate $folder } | Should -Throw '*No policy files found*'
    }
}
