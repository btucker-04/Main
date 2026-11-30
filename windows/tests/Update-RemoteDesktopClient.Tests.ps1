# Unit tests for Update-RemoteDesktopClient.ps1 helpers.
# Run: pwsh -NoProfile -File windows/tests/Update-RemoteDesktopClient.Tests.ps1
#
# Plugin 350096 (2026-11-30 export), verbatim:
#   cslt-013    Path : C:\Program Files\Remote Desktop                       Installed version : 1.2.6424.0
#   csprxps-03  Path : C:\Users\dmoloney\AppData\Local\Apps\Remote Desktop   Installed version : 1.2.7214.0
#   Fixed version : 1.2.7279
# go.microsoft.com/fwlink/?linkid=2139369 served RemoteDesktop_1.2.7430.0_x64.msi
# (ProductName Remote Desktop, ProductVersion 1.2.7430.0) on 2026-11-30.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptPath = Join-Path (Split-Path -Parent $here) 'Update-RemoteDesktopClient.ps1'
$env:RDCLIENT_UPDATE_DOTSOURCE = '1'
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
$fixed = ConvertTo-RdVersion -Text '1.2.7279'
Assert-Eq $fixed '1.2.7279.0' 'Tenable fixed version 1.2.7279 parses with a 0 revision'
Assert-Eq $FixedVersion $fixed 'script floor matches the plugin'
Assert-True ((ConvertTo-RdVersion -Text '1.2.6424.0') -lt $FixedVersion) 'cslt-013 1.2.6424.0 is vulnerable'
Assert-True ((ConvertTo-RdVersion -Text '1.2.7214.0') -lt $FixedVersion) 'csprxps-03 1.2.7214.0 is vulnerable'
Assert-True ((ConvertTo-RdVersion -Text '1.2.7430.0') -ge $FixedVersion) 'the 2026-11-30 MSI 1.2.7430.0 is fixed'
Assert-Eq (ConvertTo-RdVersion -Text '') '' 'unreadable version is null'

# --- Architecture and permalinks ----------------------------------------------
Assert-Eq (Get-RdArch -ProcArch 'x86' -ProcArchW6432 'AMD64') 'x64' '32-bit EC agent on 64-bit Windows is x64'
Assert-Eq (Get-RdArch -ProcArch 'ARM64' -ProcArchW6432 '') 'ARM64' 'ARM64'
Assert-Eq (Get-RdArch -ProcArch 'x86' -ProcArchW6432 '') 'x86' '32-bit Windows'
Assert-Eq (Get-RdDownloadUrl -Arch 'x64') 'https://go.microsoft.com/fwlink/?linkid=2139369' 'x64 permalink'
Assert-Eq (Get-RdDownloadUrl -Arch 'x86') 'https://go.microsoft.com/fwlink/?linkid=2139456' 'x86 permalink'
Assert-Eq (Get-RdDownloadUrl -Arch 'ARM64') 'https://go.microsoft.com/fwlink/?linkid=2139370' 'ARM64 permalink'

# --- Per-user copy -> profile -------------------------------------------------
$profiles = @(
    [pscustomobject]@{ Sid = 'S-1-5-21-1-2-3-1001'; ProfilePath = 'C:\Users\dmolo'; Name = 'COMPOSECURE\dmolo' },
    [pscustomobject]@{ Sid = 'S-1-5-21-1-2-3-1002'; ProfilePath = 'C:\Users\dmoloney'; Name = 'COMPOSECURE\dmoloney' }
)
Assert-Eq (Get-RdProfileUser -Dir 'C:\Users\dmoloney\AppData\Local\Apps\Remote Desktop' -Profiles $profiles).Name 'COMPOSECURE\dmoloney' 'csprxps-03: copy maps to dmoloney, not the dmolo prefix'
Assert-Eq (Get-RdProfileUser -Dir 'c:\users\DMOLONEY\AppData\Local\Apps\Remote Desktop' -Profiles $profiles).Sid 'S-1-5-21-1-2-3-1002' 'profile match is case-insensitive'
Assert-Eq (Get-RdProfileUser -Dir 'C:\Users\gone\AppData\Local\Apps\Remote Desktop' -Profiles $profiles) '' 'folder of a deleted profile maps to nobody'

# --- Installer selection --------------------------------------------------------
$good = [pscustomobject]@{ Path = 'dl.msi'; ProductName = 'Remote Desktop'; Version = [version]'1.2.7430.0'; Signed = $true }
$cands = @(
    [pscustomobject]@{ Path = 'old.msi'; ProductName = 'Remote Desktop'; Version = [version]'1.2.7214.0'; Signed = $true },
    [pscustomobject]@{ Path = 'unsigned.msi'; ProductName = 'Remote Desktop'; Version = [version]'1.2.9999.0'; Signed = $false },
    [pscustomobject]@{ Path = 'other.msi'; ProductName = 'Windows App'; Version = [version]'2.0.0.0'; Signed = $true },
    $good,
    [pscustomobject]@{ Path = 'staged.msi'; ProductName = 'Remote Desktop'; Version = [version]'1.2.7279.0'; Signed = $true }
)
Assert-Eq (Select-RdInstaller -Candidates $cands -Fixed $FixedVersion).Path 'dl.msi' 'newest signed Remote Desktop MSI at or above the fix wins'
Assert-Eq (Select-RdInstaller -Candidates @($cands[0], $cands[1], $cands[2]) -Fixed $FixedVersion) '' 'old, unsigned or other-product MSIs are refused'
Assert-Eq (Select-RdInstaller -Candidates @() -Fixed $FixedVersion) '' 'no candidates'

# --- Per-copy decision ----------------------------------------------------------
$act = { param($scope, $v, $busy, $force, $signed) Get-RdItemAction -Scope $scope -Version ([version]$v) -Target $FixedVersion -Busy $busy -ForceClose $force -SignedIn $signed }
Assert-Eq (& $act 'Machine' '1.2.6424.0' $false $false $false) 'InstallMachine' 'cslt-013: per-machine copy is upgraded by SYSTEM'
Assert-Eq (& $act 'Machine' '1.2.6424.0' $true $false $false) 'DeferInUse' 'client in use: deferred, sessions not dropped'
Assert-Eq (& $act 'Machine' '1.2.6424.0' $true $true $false) 'InstallMachine' 'client in use with -ForceClose: upgraded'
Assert-Eq (& $act 'User' '1.2.7214.0' $false $false $true) 'UserTask' 'csprxps-03: dmoloney signed in, task as them'
Assert-Eq (& $act 'User' '1.2.7214.0' $false $false $false) 'AtSignIn' 'user signed out: Active Setup at next sign-in'
Assert-Eq (& $act 'User' '1.2.7214.0' $true $false $true) 'DeferInUse' 'per-user client open: deferred'
Assert-Eq (& $act 'User' '1.2.7279.0' $false $false $true) 'Current' 'a copy at the fix is not reinstalled'
Assert-Eq (& $act 'Machine' '1.2.7300.0' $true $false $false) 'Current' 'a newer copy in use is left alone'

# --- msiexec arguments ----------------------------------------------------------
$q = [char]34
Assert-Eq (Get-RdMsiArguments -Msi 'C:\ProgramData\CompoSecure\RemoteDesktop\RemoteDesktop_1.2.7430.0_x64.msi' -Log 'C:\Logs\CompoSecure\m.log' -Scope 'Machine') ('/i ' + $q + 'C:\ProgramData\CompoSecure\RemoteDesktop\RemoteDesktop_1.2.7430.0_x64.msi' + $q + ' /qn /norestart ALLUSERS=1 /l*v ' + $q + 'C:\Logs\CompoSecure\m.log' + $q) 'per-machine msiexec line'
Assert-True ((Get-RdMsiArguments -Msi 'a.msi' -Log 'l.log' -Scope 'User') -match 'ALLUSERS=2 MSIINSTALLPERUSER=1') 'per-user msiexec line uses Microsoft''s per-user properties'
Assert-Eq (Get-RdMsiExitMeaning -Code 1638) 'another version of this product is already installed' '1638 is named'
Assert-Eq (Get-RdMsiExitMeaning -Code 4242) 'unknown (look it up; do not assume)' 'unknown code is not guessed'

# --- Per-user fix script ---------------------------------------------------------
$us = Get-RdUserFixScript -Msi 'C:\ProgramData\CompoSecure\RemoteDesktop\RemoteDesktop_1.2.7430.0_x64.msi' -Target ([version]'1.2.7430.0')
$usErr = $null
$null = [System.Management.Automation.Language.Parser]::ParseInput($us, [ref]$null, [ref]$usErr)
Assert-Eq @($usErr).Count 0 'per-user fix script parses'
Assert-True ($us -match 'ALLUSERS=2 MSIINSTALLPERUSER=1') 'per-user fix installs per-user'
Assert-True ($us -match '\$env:LOCALAPPDATA') 'per-user fix only looks at the user''s own copy'
Assert-True ($us -match 'exit 75') 'per-user fix stops when the client is running'
Assert-True ($us -notmatch [char]34) 'per-user fix has no literal double quote'
$enc = Get-EncodedCommandLine -Script $us
Assert-True ($enc -match '^-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand [A-Za-z0-9+/=]+$') 'encoded command line'
Assert-Eq ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String(($enc -split ' ')[-1]))) $us 'encoded command decodes to the fix script'
Assert-True ((('powershell.exe ' + $enc).Length) -lt 8000) 'Active Setup StubPath stays under the command-line limit'

# Run it for a user with no per-user copy: exits 0 without touching msiexec.
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('rdc_' + [guid]::NewGuid().ToString('N'))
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

Assert-Eq (Get-ActiveSetupVersion -Now ([datetime]'2026-11-30 11:23')) '2026,1130,1123,0' 'Active Setup version increases with time'

# --- Outcome ----------------------------------------------------------------------
$it = { param($v, $r) [pscustomobject]@{ Version = [version]$v; Result = $r } }
Assert-Eq (Get-RdOutcome -Items @() -Fixed $FixedVersion -InstallerMissing $false).Exit 0 'not installed: 0'
Assert-Eq (Get-RdOutcome -Items @((& $it '1.2.7430.0' '')) -Fixed $FixedVersion -InstallerMissing $false).Exit 0 'all fixed: 0'
Assert-Eq (Get-RdOutcome -Items @((& $it '1.2.7430.0' 'Reboot')) -Fixed $FixedVersion -InstallerMissing $false).Exit 3010 'fixed, reboot pending: 3010'
Assert-Eq (Get-RdOutcome -Items @((& $it '1.2.7430.0' ''), (& $it '1.2.7214.0' '')) -Fixed $FixedVersion -InstallerMissing $false).Exit 2 'per-user copy waiting for sign-in: 2'
Assert-Eq (Get-RdOutcome -Items @((& $it '1.2.6424.0' 'Failed')) -Fixed $FixedVersion -InstallerMissing $false).Exit 1 'install failed: 1'
Assert-Eq (Get-RdOutcome -Items @((& $it '1.2.6424.0' '')) -Fixed $FixedVersion -InstallerMissing $true).Exit 1 'no installer: 1'

# --- Relaunch ------------------------------------------------------------------------
Assert-Eq (Test-Needs64BitRelaunch -Is64BitOS $true -Is64BitProcess $false) 'True' '32-bit agent relaunches'
Assert-Eq ((Get-RelaunchArguments -ScriptPath 'C:\x\s.ps1' -ForceClose $true -DryRun $true) -join ' ') '-NoProfile -ExecutionPolicy Bypass -File C:\x\s.ps1 -ForceClose -DryRun' 'relaunch keeps both switches'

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
