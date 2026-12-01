# Unit tests for Update-WebexApp.ps1 helpers.
# Run: pwsh -NoProfile -File windows/tests/Update-WebexApp.Tests.ps1
#
# Plugin 234620 (2026-12-01 export), verbatim:
#   Name          : Webex App
#   Path          : C:\Users\grobinson\AppData\Local\Programs\Cisco Spark\
#   Version       : 44.7.0.30285
#   Fixed version : 44.8
# Cisco MSIs read with msiinfo on 2026-12-01:
#   WebexTeamsDesktop-Windows-Gold/Webex.msi    ProductVersion 44.7.0.30285 (frozen, vulnerable)
#   WebexOfclDesktop-Win-64-Gold/Webex_en.msi   ProductVersion 46.11.0.36194, MSI_ARCHTYPE x64,
#     UpgradeCode {B9DCA8E9-B3A9-419A-9D6F-9BC3557EE72C}, signer O=Cisco Systems, Inc.
#   KillSpark (unconditional): taskkill /F /IM CiscoCollabHost.exe /IM Webex.exe /T
#   LaunchCondition: (ALLUSERS=1) OR NOT MACHINETEAMSINSTALLEXISTS ...
#     MACHINETEAMSINSTALLEXISTS = HKLM\Software\Cisco Spark Native OriginalInstallPath
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptPath = Join-Path (Split-Path -Parent $here) 'Update-WebexApp.ps1'
$env:WEBEX_UPDATE_DOTSOURCE = '1'
. $scriptPath
$failed = 0
function Assert-Eq {
    param($Actual, $Expected, [string]$Name)
    if (('' + $Actual) -ne ('' + $Expected)) {
        Write-Host ('FAIL ' + $Name + ' : got ' + [char]39 + $Actual + [char]39 + ' expected ' + [char]39 + $Expected + [char]39)
        $script:failed++
    } else {
        Write-Host ('OK   ' + $Name)
    }
}
function Assert-True {
    param([bool]$Cond, [string]$Name)
    if (-not $Cond) { Write-Host ('FAIL ' + $Name); $script:failed++ } else { Write-Host ('OK   ' + $Name) }
}

# --- Versions -----------------------------------------------------------------
Assert-Eq (ConvertTo-WbVersion -Text '44.8') '44.8.0.0' 'Tenable fixed version 44.8 parses'
Assert-Eq $FixedVersion (ConvertTo-WbVersion -Text '44.8') 'script floor matches the plugin'
Assert-True ((ConvertTo-WbVersion -Text '44.7.0.30285') -lt $FixedVersion) 'cslt-217 44.7.0.30285 is vulnerable'
Assert-True ((ConvertTo-WbVersion -Text '44.8.0.30404') -ge $FixedVersion) 'first 44.8 build is fixed'
Assert-True ((ConvertTo-WbVersion -Text '46.11.0.36194') -ge $FixedVersion) 'the 2026-12-01 permalink build is fixed'
Assert-Eq (ConvertTo-WbVersion -Text 'n/a') '' 'unreadable version is null'

# --- Architecture and permalinks ----------------------------------------------
Assert-Eq (Get-WbArch -ProcArch 'x86' -ProcArchW6432 'AMD64') 'x64' '32-bit EC agent on 64-bit Windows is x64'
Assert-Eq (Get-WbArch -ProcArch 'ARM64' -ProcArchW6432 '') 'arm64' 'ARM64 matches MSI_ARCHTYPE arm64'
Assert-Eq (Get-WbDownloadUrl -Arch 'x64') 'https://binaries.webex.com/WebexOfclDesktop-Win-64-Gold/Webex_en.msi' 'x64 permalink is the WebexOfcl one'
Assert-Eq (Get-WbDownloadUrl -Arch 'arm64') 'https://binaries.webex.com/WebexOfclDesktop-Win-Arm-64-Gold/Webex_en.msi' 'ARM64 permalink'
Assert-Eq (Get-WbDownloadUrl -Arch 'x86') '' '32-bit has no fixed build'
Assert-True ((Get-WbDownloadUrl -Arch 'x64') -notmatch 'WebexTeamsDesktop-Windows-Gold') 'never the frozen 44.7 link'

# --- Per-user copy -> profile -------------------------------------------------
$profiles = @(
    [pscustomobject]@{ Sid = 'S-1-5-21-1-2-3-1001'; ProfilePath = 'C:\Users\grob'; Name = 'COMPOSECURE\grob' },
    [pscustomobject]@{ Sid = 'S-1-5-21-1-2-3-1002'; ProfilePath = 'C:\Users\grobinson'; Name = 'COMPOSECURE\grobinson' }
)
Assert-Eq (Get-WbProfileUser -Dir 'C:\Users\grobinson\AppData\Local\Programs\Cisco Spark' -Profiles $profiles).Name 'COMPOSECURE\grobinson' 'cslt-217: copy maps to grobinson, not the grob prefix'
Assert-Eq (Get-WbProfileUser -Dir 'C:\Users\gone\AppData\Local\Programs\Cisco Spark' -Profiles $profiles) '' 'folder of a deleted profile maps to nobody'

# --- Installer selection --------------------------------------------------------
$cands = @(
    [pscustomobject]@{ Path = 'teams-gold.msi'; ProductName = 'Webex'; Arch = 'x64'; Version = [version]'44.7.0.30285'; Signed = $true },
    [pscustomobject]@{ Path = 'unsigned.msi'; ProductName = 'Webex'; Arch = 'x64'; Version = [version]'99.0.0.0'; Signed = $false },
    [pscustomobject]@{ Path = 'arm.msi'; ProductName = 'Webex'; Arch = 'arm64'; Version = [version]'47.0.0.0'; Signed = $true },
    [pscustomobject]@{ Path = 'meetings.msi'; ProductName = 'Cisco Webex Meetings'; Arch = 'x64'; Version = [version]'45.0.0.0'; Signed = $true },
    [pscustomobject]@{ Path = 'ofcl.msi'; ProductName = 'Webex'; Arch = 'x64'; Version = [version]'46.11.0.36194'; Signed = $true },
    [pscustomobject]@{ Path = 'staged.msi'; ProductName = 'Webex'; Arch = 'x64'; Version = [version]'44.8.0.30404'; Signed = $true }
)
Assert-Eq (Select-WbInstaller -Candidates $cands -Fixed $FixedVersion -Arch 'x64').Path 'ofcl.msi' 'newest signed x64 Webex MSI at or above the fix wins'
Assert-Eq (Select-WbInstaller -Candidates $cands -Fixed $FixedVersion -Arch 'arm64').Path 'arm.msi' 'ARM64 host gets the ARM64 MSI'
Assert-Eq (Select-WbInstaller -Candidates @($cands[0], $cands[1], $cands[3]) -Fixed $FixedVersion -Arch 'x64') '' 'frozen 44.7, unsigned or other-product MSIs are refused'

# --- Per-copy decision ----------------------------------------------------------
$act = { param($scope, $v, $busy, $force, $signed) Get-WbItemAction -Scope $scope -Version ([version]$v) -Target $FixedVersion -Busy $busy -ForceClose $force -SignedIn $signed }
Assert-Eq (& $act 'User' '44.7.0.30285' $false $false $true) 'UserTask' 'cslt-217: grobinson signed in, Webex closed: task as them'
Assert-Eq (& $act 'User' '44.7.0.30285' $false $false $false) 'AtSignIn' 'cslt-217: grobinson signed out: Active Setup'
Assert-Eq (& $act 'User' '44.7.0.30285' $true $false $true) 'DeferInUse' 'cslt-217: Webex open: deferred, meeting not ended'
Assert-Eq (& $act 'User' '44.7.0.30285' $true $true $true) 'UserTask' 'Webex open with -ForceClose: task as them'
Assert-Eq (& $act 'Machine' '44.7.0.30285' $false $false $false) 'InstallMachine' 'per-machine copy is upgraded by SYSTEM'
Assert-Eq (& $act 'Machine' '44.7.0.30285' $true $false $false) 'DeferInUse' 'per-machine copy with Webex running: deferred'
Assert-Eq (& $act 'User' '46.11.0.36194' $true $false $true) 'Current' 'a fixed copy is left alone'

# --- Which running processes the installer's taskkill would end ----------------
$procs = @(
    [pscustomobject]@{ Name = 'Webex.exe'; Id = 10; Sid = 'S-1-5-21-1-2-3-1002' },
    [pscustomobject]@{ Name = 'CiscoCollabHost.exe'; Id = 11; Sid = 'S-1-5-21-1-2-3-1001' }
)
Assert-Eq @(Select-WbBusy -Scope 'Machine' -Sid $null -Procs $procs).Count 2 'per-machine install as SYSTEM kills every user''s Webex'
Assert-Eq (@(Select-WbBusy -Scope 'User' -Sid 'S-1-5-21-1-2-3-1002' -Procs $procs) | ForEach-Object { $_.Id }) '10' 'per-user step only kills that user''s Webex'
Assert-Eq @(Select-WbBusy -Scope 'User' -Sid 'S-1-5-21-1-2-3-1009' -Procs $procs).Count 0 'another user''s Webex does not block'

# --- msiexec arguments ----------------------------------------------------------
$q = [char]34
Assert-Eq (Get-WbMachineArguments -Msi 'C:\ProgramData\CompoSecure\Webex\Webex_46.11.0.36194_x64.msi' -Log 'C:\Logs\CompoSecure\m.log') ('/i ' + $q + 'C:\ProgramData\CompoSecure\Webex\Webex_46.11.0.36194_x64.msi' + $q + ' /qn /norestart ALLUSERS=1 ACCEPT_EULA=TRUE /l*v ' + $q + 'C:\Logs\CompoSecure\m.log' + $q) 'per-machine msiexec line'
Assert-Eq (Get-WbMsiExitMeaning -Code 76) 'a per-machine copy exists, but the per-user Webex registration to remove was not found' '76 is named'
Assert-Eq (Get-WbMsiExitMeaning -Code 4242) 'unknown (look it up; do not assume)' 'unknown code is not guessed'

# --- Per-user fix script ---------------------------------------------------------
$us = Get-WbUserFixScript -Msi 'C:\ProgramData\CompoSecure\Webex\Webex_46.11.0.36194_x64.msi' -Target $FixedVersion
$usErr = $null
$null = [System.Management.Automation.Language.Parser]::ParseInput($us, [ref]$null, [ref]$usErr)
Assert-Eq @($usErr).Count 0 'per-user fix script parses'
Assert-True ($us -match 'ALLUSERS=2 MSIINSTALLPERUSER=1 ACCEPT_EULA=TRUE') 'per-user fix installs per-user'
Assert-True ($us -match '\$env:LOCALAPPDATA \+ .\\Programs\\Cisco Spark') 'per-user fix only looks at the user''s own copy'
Assert-True ($us -match 'Cisco Spark Native.+OriginalInstallPath') 'per-user fix checks for a per-machine copy'
Assert-True ($us -match '/x ') 'per-user fix removes its copy when a per-machine one exists'
Assert-True ($us -match 'SessionId -eq \$session') 'per-user fix only waits on Webex in its own session'
Assert-True ($us -match 'exit 75') 'per-user fix stops when Webex is running'
Assert-True ($us -notmatch [char]34) 'per-user fix has no literal double quote'
$enc = Get-EncodedCommandLine -Script $us
Assert-Eq ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String(($enc -split ' ')[-1]))) $us 'encoded command decodes to the fix script'
Assert-True ((('powershell.exe ' + $enc).Length) -lt 8000) 'Active Setup StubPath stays under the command-line limit'

# Run it for a user with no per-user copy: exits 0 without touching msiexec.
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('wbx_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $savedLad = $env:LOCALAPPDATA
    $env:LOCALAPPDATA = $tmp
    $pwsh = (Get-Process -Id $PID).Path
    & $pwsh -NoProfile -NonInteractive -EncodedCommand (($enc -split ' ')[-1]) | Out-Null
    Assert-Eq $LASTEXITCODE 0 'user without a per-user copy: nothing to do'
} finally {
    $env:LOCALAPPDATA = $savedLad
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

# --- Outcome ----------------------------------------------------------------------
$it = { param($v, $r) [pscustomobject]@{ Version = [version]$v; Result = $r } }
Assert-Eq (Get-WbOutcome -Items @() -Fixed $FixedVersion -InstallerMissing $false -NoFixedBuild $false).Exit 0 'not installed: 0'
Assert-Eq (Get-WbOutcome -Items @((& $it '46.11.0.36194' '')) -Fixed $FixedVersion -InstallerMissing $false -NoFixedBuild $false).Exit 0 'all fixed: 0'
Assert-Eq (Get-WbOutcome -Items @((& $it '46.11.0.36194' 'Reboot')) -Fixed $FixedVersion -InstallerMissing $false -NoFixedBuild $false).Exit 3010 'fixed, reboot pending: 3010'
Assert-Eq (Get-WbOutcome -Items @((& $it '44.7.0.30285' '')) -Fixed $FixedVersion -InstallerMissing $false -NoFixedBuild $false).Exit 2 'per-user copy waiting for sign-in: 2'
Assert-Eq (Get-WbOutcome -Items @((& $it '44.7.0.30285' 'Failed')) -Fixed $FixedVersion -InstallerMissing $false -NoFixedBuild $false).Exit 1 'install failed: 1'
Assert-Eq (Get-WbOutcome -Items @((& $it '44.7.0.30285' '')) -Fixed $FixedVersion -InstallerMissing $true -NoFixedBuild $false).Exit 1 'no installer: 1'
Assert-Eq (Get-WbOutcome -Items @((& $it '44.7.0.30285' '')) -Fixed $FixedVersion -InstallerMissing $true -NoFixedBuild $true).Exit 2 '32-bit Windows: human decision, 2'

# --- Relaunch ------------------------------------------------------------------------
Assert-Eq (Test-Needs64BitRelaunch -Is64BitOS $true -Is64BitProcess $false) 'True' '32-bit agent relaunches'
Assert-Eq ((Get-RelaunchArguments -ScriptPath 'C:\x\s.ps1' -ForceClose $true -DryRun $false) -join ' ') '-NoProfile -ExecutionPolicy Bypass -File C:\x\s.ps1 -ForceClose' 'relaunch keeps -ForceClose'

# --- Every Verb-Noun the script calls exists (or is Windows-only) ------------------
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
Assert-Eq $parseErrors.Count 0 'script parses'
$defined = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
$called = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
    ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -match '^[A-Za-z]+-[A-Za-z]+$' } | Sort-Object -Unique)
$windowsOnly = @('Get-CimInstance', 'Invoke-CimMethod', 'Get-AuthenticodeSignature', 'New-ScheduledTaskAction', 'New-ScheduledTaskPrincipal',
    'New-ScheduledTaskSettingsSet', 'Register-ScheduledTask', 'Start-ScheduledTask', 'Get-ScheduledTask', 'Get-ScheduledTaskInfo',
    'Stop-ScheduledTask', 'Unregister-ScheduledTask')
$unknown = @($called | Where-Object { $defined -notcontains $_ -and $windowsOnly -notcontains $_ -and -not (Get-Command $_ -ErrorAction SilentlyContinue) })
Assert-Eq ($unknown -join ',') '' 'every Verb-Noun command the script calls exists'
Assert-Eq (@($tokens | Where-Object { $_.Text -match [char]34 }).Count) 0 'no literal double quote in the script'

if ($failed -gt 0) {
    Write-Host ''
    Write-Host ('' + $failed + ' test(s) failed')
    exit 1
}
Write-Host ''
Write-Host 'All tests passed'
exit 0
