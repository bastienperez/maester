Describe 'Test-MtHighRiskAppPermissions' {
    BeforeAll {
        Import-Module $PSScriptRoot/../../Maester.psd1 -Force
        . "$PSScriptRoot/../helpers/Use-MtModuleFunction.ps1"
        Use-MtModuleFunction -Name Test-MtHighRiskAppPermissions
    }

    BeforeEach {
        $script:TestResult = $null
        Mock -ModuleName Maester Add-MtTestResultDetail {
            param($Result)
            $script:TestResult = $Result
        }
        Mock -ModuleName Maester Invoke-MgGraphRequest { throw 'Graph must be read through Invoke-MtGraphRequest.' }
    }

    It 'passes and reads no assignments when the tenant has no service principals' {
        Mock -ModuleName Maester Invoke-MtGraphRequest {
            switch ($RelativeUri) {
                'servicePrincipals' { return @() }
                'oauth2PermissionGrants' { return @() }
                default { throw "Unexpected Graph request: $RelativeUri" }
            }
        }

        Test-MtHighRiskAppPermissions | Should -BeTrue
        $script:TestResult | Should -Match 'Well done'
        Should -Invoke -ModuleName Maester Invoke-MtGraphRequest -Times 2 -Exactly
    }

    It 'reads the assignments of every service principal in one call and matches them to their service principal' {
        Mock -ModuleName Maester Invoke-MtGraphRequest {
            if ($RelativeUri.Count -gt 1) {
                $RelativeUri | Should -Be @('servicePrincipals/sp-1/appRoleAssignments', 'servicePrincipals/sp-2/appRoleAssignments')
                return @(
                    [pscustomobject]@{ principalId = 'sp-2'; appRoleId = '9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8' }
                    [pscustomobject]@{ principalId = 'sp-1'; appRoleId = '00000000-0000-0000-0000-000000000000' }
                )
            }
            switch ($RelativeUri) {
                'servicePrincipals' {
                    return @(
                        [pscustomobject]@{ id = 'sp-1'; appId = 'app-1'; appDisplayName = 'Delegated app' }
                        [pscustomobject]@{ id = 'sp-2'; appId = 'app-2'; appDisplayName = 'Application app' }
                        [pscustomobject]@{ id = $null; appId = 'app-3'; appDisplayName = 'No id' }
                    )
                }
                'oauth2PermissionGrants' {
                    return @([pscustomobject]@{ clientId = 'sp-1'; scope = ' User.Read RoleManagement.ReadWrite.Directory ' })
                }
                default { throw "Unexpected Graph request: $RelativeUri" }
            }
        }

        Test-MtHighRiskAppPermissions -AttackPath Direct | Should -BeFalse
        $script:TestResult | Should -Match '\| \[Application app\]\([^)]*objectId/sp-2/appId/app-2\) \| app-2 \| RoleManagement\.ReadWrite\.Directory \| Application \| Direct \|'
        $script:TestResult | Should -Match '\| \[Delegated app\]\([^)]*objectId/sp-1/appId/app-1\) \| app-1 \| RoleManagement\.ReadWrite\.Directory \| Delegated \| Direct \|'
        Should -Invoke -ModuleName Maester Invoke-MtGraphRequest -Times 3 -Exactly
    }
}
