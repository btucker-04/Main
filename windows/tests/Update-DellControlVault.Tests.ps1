# Unit tests for Update-DellControlVault.ps1 helpers.
# Run: pwsh -NoProfile -File windows/tests/Update-DellControlVault.Tests.ps1
#
# 2026-12-14 export: plugin 275888 on CSLT-125 (6.0.46.76) and CSLT-211 /
# CSLT-215 / CSLT-233 (6.2.25.24), Fixed version 6.2.35.32 (package 6.2.36.47);
# plugin 245964 on CSLT-135 (5.14.14.6, fixed 5.15.9.9).
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptPath = Join-Path (Split-Path -Parent $here) 'Update-DellControlVault.ps1'
$env:DELLCV_DOTSOURCE = '1'
. $scriptPath
$failed = 0
function Assert-Eq {
    param($Actual, $Expected, [string]$Name)
    if ("$Actual" -ne "$Expected") {
        Write-Host "FAIL $Name : got '$Actual' expected '$Expected'"
        $script:failed++
    } else {
        Write-Host "OK   $Name"
    }
}
function Assert-True {
    param([bool]$Cond, [string]$Name)
    if (-not $Cond) { Write-Host "FAIL $Name"; $script:failed++ } else { Write-Host "OK   $Name" }
}

# --- Line detection from the installed driver ---------------------------------
Assert-Eq (Get-Cv3Line (ConvertTo-DriverVersion -Text '6.2.25.24')) 'Plus' 'CSLT-211 6.2.25.24 is ControlVault3 Plus'
Assert-Eq (Get-Cv3Line (ConvertTo-DriverVersion -Text '6.0.46.76')) 'Plus' 'CSLT-125 6.0.46.76 is ControlVault3 Plus'
Assert-Eq (Get-Cv3Line (ConvertTo-DriverVersion -Text '5.14.14.6')) 'CV3' 'CSLT-135 5.14.14.6 is ControlVault3'
Assert-Eq (Get-Cv3Line (ConvertTo-DriverVersion -Text '4.11.3.1')) '' 'ControlVault2 driver is not handled'
Assert-Eq (Get-Cv3Line $null) '' 'unreadable driver has no line'
Assert-True ((ConvertTo-DriverVersion -Text '6.2.25.24') -lt $DriverMinimum['Plus']) '6.2.25.24 is below Tenable fixed 6.2.35.32'
Assert-True ((ConvertTo-DriverVersion -Text '6.2.35.32') -ge $DriverMinimum['Plus']) '6.2.35.32 meets the Plus file minimum'
Assert-True ((ConvertTo-DriverVersion -Text '5.14.14.6') -lt $DriverMinimum['CV3']) '5.14.14.6 is below 5.15.9.9'
Assert-True ($DriverMinimumIsFinal['Plus'] -and -not $DriverMinimumIsFinal['CV3']) 'only the Plus file minimum is final'

# --- Package name parsing -----------------------------------------------------
$cvName = 'Dell-ControlVault3-Driver-and-Firmware_M32RD_WIN64_5.15.19.20_A33_01.EXE'
$i = Get-DupPackageInfo -Name $cvName
Assert-Eq $i.Version '5.15.19.20' 'EC package file name version'
Assert-Eq $i.Line 'CV3' 'EC package 5.15.19.20 is the ControlVault3 line, not Plus'
$plusName = 'Dell-ControlVault3-Plus-Driver-and-Firmware_DHD31_WIN64_6.2.36.47_A11.EXE'
$p = Get-DupPackageInfo -Name $plusName
Assert-Eq $p.Version '6.2.36.47' 'Plus package version'
Assert-Eq $p.Line 'Plus' 'Plus package line'
Assert-Eq (Get-DupPackageInfo -Name 'Dell-ControlVault3_WIN64_6.2.40.1_A12.exe').Line 'Plus' '6.x package without Plus in the name is Plus'
$u = Get-DupPackageInfo -Name 'ControlVault.exe'
Assert-True ($null -eq $u.Version -and $u.Line -eq '') 'name without a Dell version has no line'
Assert-True ($i.Version -ge $PackageMinimum['CV3']) '5.15.19.20 meets the DSA-2025-228 ControlVault3 package minimum'
Assert-True ([version]'6.2.25.24' -lt $PackageMinimum['Plus']) 'a 6.2.25.24 package would be refused'

# --- Package selection --------------------------------------------------------
$files = @(
    [pscustomobject]@{ Name = $cvName; FullName = 'C:\s\' + $cvName },
    [pscustomobject]@{ Name = $plusName; FullName = 'C:\s\' + $plusName },
    [pscustomobject]@{ Name = 'Dell-ControlVault3-Plus-Driver-and-Firmware_X_WIN64_6.2.36.47_A10.EXE'; FullName = 'C:\s\old.exe' },
    [pscustomobject]@{ Name = 'Dell-ControlVault3-Plus-Driver-and-Firmware_X_WIN64_6.2.40.2_A12.EXE'; FullName = 'C:\s\new.exe' }
)
Assert-Eq (Select-Cv3Package -Files $files -Line 'CV3').Name $cvName 'ControlVault3 machine picks the 5.x package'
Assert-Eq (Select-Cv3Package -Files $files -Line 'Plus').FullName 'C:\s\new.exe' 'Plus machine picks the newest Plus package'
Assert-True ($null -eq (Select-Cv3Package -Files @($files[0]) -Line 'Plus')) 'Plus machine with only the 5.x package staged gets nothing'
Assert-True ($null -eq (Select-Cv3Package -Files @() -Line 'CV3')) 'nothing staged'

# --- DUP exit codes -----------------------------------------------------------
Assert-True ((Get-DupExitMeaning $null) -like 'UNKNOWN*') 'no exit code is UNKNOWN, not success'
Assert-True ((Get-DupExitMeaning 10) -like 'INVALID_CMDLINE_SPEC*environment is incorrect*') 'DUP 10 explains the EC error text'
Assert-True ((Get-DupExitMeaning 5) -like 'QUALIFICATION_ERROR*') 'DUP 5 is not applicable to this system'
Assert-True ((Get-DupExitMeaning 42) -like '*not in the DUP table*') 'unlisted code is reported as unlisted'

# --- Result decision ----------------------------------------------------------
$old = [version]'6.2.25.24'; $new = [version]'6.2.36.47'; $tgt = [version]'6.2.36.47'
$r = { param($a, $c, $pr) (Get-Cv3Result -After $a -Target $tgt -DupCode $c -PendingRename $pr -DriverId 'DHD31').Exit }
Assert-Eq (& $r $new 0 $false) 0 'file updated, DUP 0: done'
Assert-Eq (& $r $new 2 $false) 3010 'file updated, DUP reboot required: 3010'
Assert-Eq (& $r $old 2 $false) 3010 'file still old, DUP reboot required: 3010'
Assert-Eq (& $r $old 9 $false) 3010 'earlier update pending a restart: 3010'
Assert-Eq (& $r $old 1 $true) 3010 'pending rename onto the driver: 3010'
Assert-Eq (& $r $old 0 $false) 2 'DUP 0 but the file is still old: human must look'
Assert-Eq (& $r $old 3 $false) 2 'DUP says up to date but the file is still old: human must look'
Assert-Eq (& $r $old 5 $false) 2 'package not applicable to this model: human must look'
Assert-Eq (& $r $old 4 $false) 2 'no supported device found: human must look'
Assert-Eq (& $r $old 10 $false) 1 'invalid DUP command line: failure'
Assert-Eq (& $r $old $null $false) 1 'DUP timed out, file old: failure'
Assert-Eq (& $r ([version]'6.2.40.2') 3 $false) 0 'newer driver already present: done'
Assert-True ((Get-Cv3Result -After $old -Target $tgt -DupCode 5 -PendingRename $false -DriverId 'DHD31 (x)').Message -like '*DHD31*') 'not-applicable message names the Dell driver ID'

# --- Pending rename -----------------------------------------------------------
$ops = @('\??\C:\WINDOWS\system32\drivers\SET1.tmp', '!\??\C:\WINDOWS\system32\drivers\CVUSBDRV.SYS')
Assert-True (Test-PendingDriverRename -Operations $ops -Name 'cvusbdrv.sys') 'pending rename onto cvusbdrv.sys is found (case-insensitive)'
Assert-True (-not (Test-PendingDriverRename -Operations @('\??\C:\x\other.sys', '') -Name 'cvusbdrv.sys')) 'other renames are ignored'

# --- Payload lookup -----------------------------------------------------------
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('cv_' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Force -Path (Join-Path $tmp 'Driver/x64') | Out-Null
    Set-Content -Path (Join-Path $tmp 'Driver/x64/cvusbdrv.sys') -Value 'x'
    Assert-Eq (Find-PayloadDriver -Dir $tmp -Name 'cvusbdrv.sys').Count 1 'driver found in a nested extract folder'
    Assert-Eq (Find-PayloadDriver -Dir (Join-Path $tmp 'missing') -Name 'cvusbdrv.sys').Count 0 'missing extract folder yields nothing'
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

# --- 64-bit relaunch ----------------------------------------------------------
Assert-True (Test-Needs64BitRelaunch -Is64BitOS $true -Is64BitProcess $false) '32-bit EC agent on 64-bit Windows relaunches'
$ra = Get-RelaunchArguments -ScriptPath 'C:\x\s.ps1' -Bound @{ DryRun = [System.Management.Automation.SwitchParameter]$true }
Assert-Eq ($ra -join '|') '-NoProfile|-ExecutionPolicy|Bypass|-File|C:\x\s.ps1|-DryRun' 'DryRun survives the relaunch'

if ($failed -gt 0) {
    Write-Host "`n$failed test(s) failed"
    exit 1
}
Write-Host "`nAll tests passed"
exit 0
