# Script Arguments Reference

A per-script list of the arguments each remediation/diagnostic script accepts, with a brief description of what each one does. Defaults are shown where the script defines one.

For deployment conventions (Endpoint Central / Mosyle), exit-code meanings, and cross-cutting design notes, see the top-level [`README.md`](../README.md).

## How arguments are passed

- **Windows (PowerShell / Endpoint Central):** arguments are real PowerShell `param()` entries. They are passed as bare switches (e.g. `-DryRun`) or named values (e.g. `-TargetVersion 1.29.280`). EC invokes scripts with `-File`, so pass switches only (no `$` or quotes). Most scripts that change state accept `-DryRun` (or `-WhatIf`) to preview.
- **macOS (bash / Mosyle):** **Mosyle passes no environment variables.** Scripts that take configuration expose either an in-script `CONFIG`/constant block you edit before deploying, and/or read environment variables when run from a terminal. A few also accept positional arguments. Each script below notes which mechanism it uses.
- Wherever a script reads a value as `${VAR:-default}` it is listed as an **environment variable**; where it is a plain top-of-file assignment it is listed as an **in-script constant** (edit before deploying — it cannot be overridden at runtime under Mosyle).

---

# Windows (`windows/`)

## Update-VisualStudio.ps1
Updates every Visual Studio 2017+ instance (all editions, including Build Tools: vswhere `-all -prerelease -products *`) to the latest build of its channel, for Nessus 375491 (15.9.84 / 16.11.61 / 17.14.43 / 18.11.2), 344292 (17.14.40) and 338059 (17.14.38). Tenable reports the instance build (`17.14.37301.10`) against a display version (`17.14.38`), so the script compares vswhere's `catalog.productDisplayVersion` with the required version and logs the build beside it. It first reads the version each instance's channel serves today from its channel manifest. On 2026-12-07, 15/release served 15.9.85, 16/release 16.11.63, 17/release 17.14.45 and 18/stable 18.12.1, all at or above the fix. LTSC channels (17.12 tops out at 17.12.22) and stale offline layouts cannot reach 17.14.43.

Steps: update the VS Installer with the channel's bootstrapper (`aka.ms/vs/<n>/<channel>/vs_<edition>.exe --update --quiet --wait`, Microsoft-signed; a staged `vs_*.exe` beside the script or in `C:\` is the fallback). Then run `setup.exe update --installPath <path> --quiet --norestart` per instance, waiting up to 15 min for other installer processes first. 1001/1618 (installer busy) retry after 60s and 120s, and a connectivity failure retries once. An update still running after 90 min is left running, not killed. A fresh vswhere then checks every instance. VS 2015 and older are logged as out of support and never change the exit code. The 32-bit EC agent is relaunched into 64-bit PowerShell.

Exit `0` = every instance at or above its required version (or none installed), `3010` = same, reboot to finish, `2` = an instance is still below: VS was running, the installer stayed busy or is still running, the run budget (240 min) ran out, or its channel cannot reach the fix. `1` = an update failed (including exit 0 with the version unchanged) or the installer is missing. EC success codes `0,3010`. Log: `C:\Logs\CompoSecure\VSUpdate_<timestamp>.log`. The console shows only the script's own lines. The bootstrapper's and `setup.exe`'s stdout/stderr (the ~90 `Preparing:` lines, `Package … is not applicable`, telemetry properties, downloads) go to `C:\Logs\CompoSecure\VSUpdate_<timestamp>_installer-output.log`, one block per run of each. After a failed exit (anything but 0, 3010 or 1641), or exit 0 with the version unchanged, the console gets that step's last 20 error/warning lines and the file's path. The installer's `dd_*.log` files from a failed step are copied to `C:\Logs\CompoSecure\VSUpdate_<timestamp>_ddlogs\`.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-ForceCloseVS` | switch | off | Close a running `devenv.exe` for the instance and pass `--force` so the installer closes other VS processes, instead of deferring it (exit `2`). Unsaved work is lost. |
| `-MoveToReleaseChannel` | switch | off | When an instance's channel (LTSC, stale layout) cannot reach the required version but the major's release channel can, update it with `--channelUri` set to that channel (e.g. `aka.ms/vs/17/release/channel`). |
| `-DryRun` | switch | off | Report the instances, channel versions and intended actions without changing anything. |

## Update-SSMS.ps1
Clears Nessus 344797 (SQL Server Management Studio, September 2026, CVE-2026-65669: fixed in 22.8.2) by updating SSMS 21/22 and, when asked, replacing older copies. SSMS 21 and 22 are VS Installer products, so vswhere (`-all -prerelease -products *`, filtered to `SSMS.*` channels) finds them. Tenable's version is the display version (`22.1.0`), which the script compares to 22.8.2. On 2026-12-08, `SSMS.22.SSMS.Release` served 22.12.1, which is at or above the fix. `SSMS.21.SSMS.Release` tops out at 21.6.17, and SSMS 20 and older (WiX Burn bundles, "Microsoft SQL Server Management Studio - 20.2" in Add/Remove Programs, both registry views) get no fixed build. Those copies are cleared only by installing SSMS 22 and removing them.

Steps: update the VS Installer with `aka.ms/ssms/22/release/vs_SSMS.exe --update --quiet --wait` (Microsoft-signed; a staged `vs_SSMS*.exe` beside the script or in `C:\` is the fallback). Then run `setup.exe update --installPath <path> --quiet --norestart` per instance. 1001/1618 (installer busy) are retried, and a connectivity failure is retried once. A running `Ssms.exe` defers that instance unless `-ForceClose` is given. With `-ReplaceLegacy`, the script installs SSMS 22 (`vs_SSMS.exe --quiet --norestart --wait`) if no copy at the fix exists and checks it with vswhere. Only then does it uninstall SSMS 20 and older, using the cached bundle (`/uninstall /quiet /norestart /log`), or SSMS 21 (`setup.exe uninstall --installPath`). A fresh vswhere, Add/Remove Programs and the `Ssms.exe` path Tenable reads then check every copy. A leftover `Ssms.exe` with no registration stays flagged for a human. The 32-bit EC agent is relaunched into 64-bit PowerShell.

Exit `0` = every copy at or above 22.8.2, or removed (or none installed); `3010` = same, but a reboot is needed to finish. `2` = a copy is still below 22.8.2: SSMS was running, the installer stayed busy, a copy needs `-ReplaceLegacy`, or a leftover folder remains. `1` = an update, install or uninstall failed, including a success code with the version unchanged or the copy still present. EC success codes are `0,3010`. Log: `C:\Logs\CompoSecure\SSMSUpdate_<timestamp>.log`. Installer stdout/stderr go to `SSMSUpdate_<timestamp>_installer-output.log`, and the uninstaller's log goes to `SSMSUpdate_<timestamp>_uninstall_ssms<n>.log`. Only on a real failure (not 0, 3010 or 1641), or a success code that changed nothing, does the console show the last 20 error/warning lines and the file's path. The `dd_*.log` files from a failed step are copied to `SSMSUpdate_<timestamp>_ddlogs\`.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-ReplaceLegacy` | switch | off | For SSMS 20 and older, and SSMS 21, install SSMS 22 and verify it, then uninstall the old copy. Without it, those copies are reported (exit `2`) and left alone. The script does not migrate SSMS 20 settings or registered servers; export them first if users need them. |
| `-ForceClose` | switch | off | Close a running `Ssms.exe` for the copy (and pass `--force` to the installer) instead of deferring it (exit `2`). Unsaved queries are lost. |
| `-DryRun` | switch | off | Report the copies, channel versions and intended actions without changing anything. |

## Update-Wsl2.ps1
Updates WSL to the current release via `wsl --update --web-download`. **No arguments and no minimum version.** A completed update is success. The version `wsl` prints (`Updating ... to version: 2.7.14`) is logged when present. An unreadable Appx version after exit 0 is a warning, not a failure — under SYSTEM that read often comes back empty and must not be treated as `0.0.0`.

## Update-WinGet.ps1
Updates WinGet / App Installer (Microsoft.DesktopAppInstaller) via the AppX/DISM layer.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-TargetVersion` | string | `1.29.280` | Minimum acceptable version (plugin 334617 / CVE-2026-68821: WinGet < 1.29.280). |
| `-InstallerPath` | string | `''` | Path to a staged `Microsoft.DesktopAppInstaller*.msixbundle`. If empty, searches beside the script then `C:\`, then downloads from `https://aka.ms/getwinget`. |
| `-DryRun` | switch | off | Report current version and the resolved installer without installing. |

## Update-ThirdPartyAppBundle.ps1
Bundle remediation (Notepad++, Cursor, Office C2R) for the cspc-100 profile.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-RemoveCursor` | switch | off | Remove per-user Cursor install(s) entirely instead of just notifying the user. |
| `-ForceCloseApps` | switch | off | Kill `notepad++.exe` / `Cursor.exe` if running instead of skipping the component. |
| `-SkipNotepadPP` | switch | off | Skip the Notepad++ component. |
| `-SkipCursor` | switch | off | Skip the Cursor component. |
| `-SkipOffice` | switch | off | Skip the Office Click-to-Run component. |
| `-DryRun` | switch | off | Log every action without changing anything. |

The Notepad++ component pins 8.9.6.1, which no longer clears plugin 327203 (< 8.9.7). For Notepad++ use `Update-NotepadPlusPlus.ps1`, or run this bundle with `-SkipNotepadPP`.

## Update-NotepadPlusPlus.ps1
Updates every installed Notepad++ to the **latest release**, resolved at run time from where `github.com/notepad-plus-plus/notepad-plus-plus/releases/latest` redirects (no pinned version, no REST API rate limit). Clears plugins 327203 (< 8.9.7), 318684 (< 8.9.6.1), 299664 (< 8.9.2) and later ones. Finds installs in both Program Files folders and in any Notepad++ uninstall entry's `InstallLocation`. It upgrades each install in place with the installer for that install's architecture (x64, x86 or arm64, read from `notepad++.exe`), using the release MSI for MSI-managed x64 installs. Before running an installer it checks the PE or MSI header, the SHA-256 in the release's `checksums.sha256`, and an Authenticode signature from `CN=NOTEPAD++`. It defers while `notepad++.exe` is running and messages the user. Success is judged by re-reading the file version. Offline or Zscaler-blocked hosts: stage `npp.<ver>.Installer.x64.exe` (or `.Installer.exe` for x86) in Dependency Files or `C:\`. Exit `0` = all current or not installed, `2` = deferred / not verified / dry run with work, `1` = no target version, or download / checksum / signature failed.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-ForceClose` | switch | off | Kill running `notepad++.exe` before installing (Notepad++ usually restores unsaved tabs from its session backup, but that is a user setting). |
| `-DryRun` | switch | off | Report what would be installed and change nothing. |
| `-TargetVersion` | string | latest release | Install a specific version (e.g. `8.9.8.1`). Not needed for EC; leave blank. |

## Update-OracleJava8.ps1
Updates Oracle Java SE 8 JRE, both 64-bit (`C:\Program Files\Java`) and 32-bit (`C:\Program Files (x86)\Java`), to 8u511 b33 or later from staged installers (plugin 372933, CVE-2026-114820; also plugin 371349, CVE-2026-91403). Versions are read from `bin\java.exe`, because every 8u511 build shares the `jre1.8.0_511` folder. b33 (Oracle, Oct 24) is newer than the b32 BPR and fixes CVE-2026-114820, which affects b32, so a staged installer below b33 (GA, b31, b32) is refused with exit `1` before anything is installed. Plugin 371349 still names b32 and can flag b33 until Tenable updates it; treat that finding as stale and do not downgrade. Every 8u511 build also shares one MSI product code, so an installed older 8u511 build is uninstalled (`msiexec /x`, product code from Add/Remove Programs) right before the b33 installer runs. Java 8u511 is absent for that minute. Download: Oracle's [Java SE 8 archive](https://www.oracle.com/java/technologies/javase/javase8u211-later-archive-downloads.html) (Oracle account required), `jre-8u511-windows-x64.exe` and `jre-8u511-windows-i586.exe` from the newest 8u511 build listed; check that the file version reads `8.0.5110.33` or higher. Upload the `.ps1` with the installers and run it as the package's Installation Command, with no arguments.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-InstallerPath` | string | `''` | Full path to the 64-bit `jre-8u511-windows-x64.exe` (b32 BPR or later). Defaults to the newest `jre-8u*-windows-x64.exe` beside the script (then `C:\`). Never downloads. |
| `-InstallerPathX86` | string | `''` | Full path to the 32-bit `jre-8u511-windows-i586.exe` (b32 BPR or later). Defaults to the newest `jre-8u*-windows-i586.exe` beside the script (then `C:\`). Only needed when a 32-bit JRE is installed. |
| `-ForceCloseJava` | switch | off | Kill running `java.exe` / `javaw.exe` before installing. Default is to abort (exit 2) if Java is running so a human decides. |
| `-DryRun` | switch | off | Report what would happen without changing anything. |

## Update-OfficeC2R.ps1
Channel-agnostic Office Click-to-Run updater.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-WaitMinutes` | int | `0` | Minutes to poll for the reported version to advance. `0` = fire and exit without waiting. |
| `-ForceAppShutdown` | bool | `$true` | Force-close open Office apps so the update finalizes immediately. Pass `-ForceAppShutdown:$false` to stage in the background and finalize only when the user closes Office. |
| `-LeaveUpdatesDisabled` | switch | off | If `UpdatesEnabled` is False, report it and exit `2` instead of temporarily overriding it. |
| `-NotifyMinutes` | int | `0` | Warn the signed-in user N minutes before open Office apps are force-closed: a message box (`msg.exe`) lists the open apps, then the script waits N minutes before triggering the update. Skipped when no Office app is open, and ignored with `-ForceAppShutdown:$false`. `0` = no warning. |
| `-NotifyMessage` | string | (built-in) | Custom warning text. Default names the open apps and the delay. |

## Get-OfficeC2RState.ps1
Read-only check for an Office C2R finding that stays open after `Update-OfficeC2R.ps1` (which only launches the update and exits 0). Reports the file versions of the Office binaries on disk (what Tenable reads) in both Program Files roots, for C2R and MSI layouts. Alongside them it reports C2R's `VersionToReport`, the channel, `UpdatesEnabled` / `UpdateToVersion`, the GPO and cloud-policy update settings, running Office apps, and error lines from the newest C2R logs in `C:\Windows\Temp`. Prints one `VERDICT:` line and appends a row to `C:\Logs\CompoSecure\OfficeC2RState.csv`. The verdicts, most severe first: `NOT_C2R`, `LEFTOVER_FILES`, `PINNED_TARGET`, `UPDATES_DISABLED`, `CUSTOM_SOURCE`, `PENDING_APPLY` (a newer build is downloaded in `Updates\UpdatesReadyToApply` but not applied because Office apps are open), `NOT_FINALIZED`, `BELOW_EXPECTED`, `CONSISTENT`. `Updates\*Time` values are decoded to UTC dates in the log. Exit `0` = report written, `1` = could not create the log folder.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-ExpectVersion` | string | none | Fixed build from the Tenable finding (e.g. `16.0.20228.20190`). Any active Office binary below it is reported as `BELOW_EXPECTED`. |

## Remediate-OfficeMacroSecurity.ps1
Plugins 123459 and 123461 (replaces `Disable-OfficeVbaProjectAccess.ps1`). Fixes the Office Trust Center macro settings Tenable flags, for every Office app and version: `AccessVBOM` nonzero → `0` (VBA project access), `VBAWarnings` `1` (enable all macros) or `2` (disable with notification) → `3` (disable all except digitally signed), and Outlook `Level` `1`/`2` → `3`. Tenable flags `2` because users can still run an unsigned macro from the Enable Content bar (CSXPS-001, 2026-11-23); after the fix, unsigned macros run only from a Trusted Location. `4` (disable all) is left alone, and absent values are not written. Covers HKLM (both registry views), every local user profile, and the Default profile new accounts copy.

Users' hives that are already loaded (signed in, left mounted by an earlier script, or loaded under a different key) are found through `HKLM\SYSTEM\CurrentControlSet\Control\hivelist` and written through the key that holds them, so `reg load` never hits the "in use" error for them. `reg load` is only used for hives that are not loaded anywhere; if it still fails (the file is held open by something other than the registry), the script logs the loaded hives and registers an Active Setup component (`CompoSecure-OfficeMacroSecurity`) that runs the same fix once as each user at their next sign-in. The script relaunches itself in 64-bit PowerShell when EC starts it as 32-bit, so 64-bit Office's HKLM settings are read. Group Policy / Intune values (`SOFTWARE\Policies\...`) are reported, not changed, unless `-EnforcePolicy`. Exit `0` = nothing flagged remains, `2` = still flagged in a policy value or a hive could not be opened, `1` = a write failed.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-EnforcePolicy` | switch | off | Also write per-user policy values (`AccessVBOM` 0, `VBAWarnings` 3, Outlook `Level` 3) for Office 16.0 (Excel, Word, PowerPoint, Access, Outlook, Visio, Project, Publisher). Greys out the options so users cannot change them back, and overwrites local policy values. A real GPO/Intune policy still wins at its next refresh. |
| `-DryRun` | switch | off | Report what would change without writing anything. |

## Update-DellBios.ps1
Stages a model-appropriate Dell BIOS update via Dell Command | Update, with firmware safety guards.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-BiosPassword` | string | `''` | BIOS admin/setup password, if one is set. Without it the flash can fail (often silently) on protected systems. |
| `-MinBatteryPercent` | int | `30` | Minimum battery charge required on laptops before flashing (desktops on AC pass automatically). |
| `-RebootAfter` | switch | off | Restart immediately after staging so the flash applies and BitLocker resumes promptly. |
| `-DryRun` | switch | off | Scan and report only; does not suspend BitLocker and does not flash. |

## Update-DellControlVault.ps1
Updates the Dell ControlVault3 driver and firmware (`C:\Windows\System32\drivers\cvusbdrv.sys`) from a staged Dell Update Package (plugins 275888, DSA-2025-228, and 245964, DSA-2025-053). Upload the `.ps1` as the package's Installation Command with no arguments. Add as Dependency Files the ControlVault3 Plus DUP (driver 6.x, Dell driver ID DHD31, 6.2.36.47 or later) and the ControlVault3 DUP (driver 5.x, RKJWJ, 5.15.14.19 or later). Each machine uses the package for its own line, chosen from the installed driver's major version, because a package for one line will not install on the other. Any `*ControlVault*.exe` is found, and the line and version come from Dell's file name (`..._6.2.36.47_A11.exe`). A package below the DSA-2025-228 version for its line is refused with exit `1`. The script extracts the DUP (`/s /e=`) to read its `cvusbdrv.sys`, then runs `/s /l=C:\Logs\CompoSecure\DellControlVault_dup_<stamp>.log` and re-reads the driver file. DUPs take `/s`, not `/QUIET /NORESTART`: unknown switches make them exit 10, which EC shows as "The environment is incorrect". The script relaunches in 64-bit PowerShell, because the 32-bit agent sees `System32\drivers` redirected. Exit codes: `0` = driver at or above the fixed version (or no ControlVault3 driver); `3010` = installed, restart needed (set EC success codes to `0,3010`); `2` = a human must look (DUP 4 or 5, package not applicable to this model, or the DUP reported success while the file is still old); `1` = failure (no package staged for this machine's line, package too old, DUP failed).

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-InstallerPath` | string | `''` | Full path to one DUP, for terminal use only. Under EC, leave it empty. |
| `-DryRun` | switch | off | Inventory, pick and inspect the staged DUP; does not install. |

## Update-DellWatchdogTimer.ps1
Updates the Dell Watchdog Timer kernel driver (`C:\Windows\System32\drivers\WDTKernel.sys`) to 2.0.0.1 or later from a staged Dell Update Package (plugin 339708, DSA-2026-248, CVE-2026-61407). Upload the `.ps1` as the package's Installation Command with no arguments, and add the DUP `.exe` as a Dependency File. Any file name matching `*Watchdog*.exe` or `*WDT*.exe` is found. Before installing, the script extracts the DUP (`/s /e=`) and refuses it with exit `1` if the `WDTKernel.sys` inside is below 2.0.0.1. It then runs `/s /l=C:\Logs\CompoSecure\DellWatchdogTimer_dup_<stamp>.log` and re-reads the driver file. It relaunches in 64-bit PowerShell, because the 32-bit EC agent sees `System32\drivers` redirected to `SysWOW64`. Exit codes: `0` = driver at or above 2.0.0.1 (or no driver present); `3010` = installed, restart needed (set EC success codes to `0,3010`); `2` = a human must look (DUP code 5, "not applicable to this system", or the DUP reported success while the file is still old); `1` = failure.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-InstallerPath` | string | `''` | Full path to the DUP, for terminal use only. Under EC, leave it empty. |
| `-DryRun` | switch | off | Inventory and inspect the staged DUP; does not install. |

## Update-DotNetRuntimes.ps1
Patches every installed .NET runtime channel to its latest build and prunes superseded versions.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-DryRun` | switch | off | Preview all phases without downloading, installing, uninstalling, or deleting. |
| `-RemoveStaleFolders` | switch | off | Delete superseded version folders that survive uninstall with no Installer dependency references (guarded by an in-use test). |
| `-AbortOnPendingReboot` | switch | off | Exit 3010 immediately when a reboot is pending, instead of running installs that may roll back. |
| `-RemoveSupersededSdks` | switch | off | First installs the current SDK patch for every (major, arch) present — x86 included — then removes superseded .NET SDKs within a major (keeps the newest). Guarded by a `global.json` pin scan. Build-environment change. |
| `-RemoveOrphanedRegistrations` | switch | off | Uninstall ARP registrations with no runtime payload backing them — a whole major with zero payload anywhere, or a specific flavor/arch/major with zero payload even though that major exists elsewhere on the host. Both cases can clear a real version finding, not just tidy inventory: plugin 326863 and the "Security Update for Microsoft .NET Core" plugin family both read the ARP `DisplayVersion` directly. |
| `-InstallSuccessorMajor` | switch | off | For each EOL major found installed, or one within 180 days of its end of support, also install the mapped successor major (`$EolSuccessorMajor`; currently 6, 7, 8 and 9 → 10) alongside it — purely additive, never removes or retargets anything. Does not clear the SEoL finding by itself; apps must still be recompiled or opt into `"rollForward": "LatestMajor"` before they use the new major. |
| `-RemoveRetiredMajor` | switch | off | Implies `-InstallSuccessorMajor`. After verification (Phase 4), removes the EOL or near-EOL major, such as .NET 6 or 8, by running `Remove-DotNetEolChannel.ps1 -DotNet<N> -RemoveStaleFolders`. Stage that script as a Dependency File. It runs only when the successor is on disk for every flavor/arch that had the old major, and the rest of the run succeeded with no reboot pending. It refuses, with exit 2, when any of these is found: an app `*.runtimeconfig.json` that targets the old major without `rollForward` `Major`/`LatestMajor` (scanned in Program Files, ProgramData, `C:\inetpub`, user AppData and `.dotnet\tools`; a `CWAInstaller.runtimeconfig.json` in a Citrix installer cache folder, `<Program Files>\Citrix\Ctx-<GUID>` or `<Program Files>\Citrix\Citrix Workspace <version>`, is logged as "Not a blocker: Citrix installer cache" and not deleted; `ICA Client` files still count), an SDK or hosting bundle of that major, or a non-Microsoft WiX holder (checked by the removal script). |
| `-RepairBrokenHost` | switch | off | When `dotnet.exe` cannot load its host (`host\fxr` folder or `hostfxr.dll` missing), install the latest runtime patch of the newest major found under `shared\` (the current major if none), then `/repair` it if `dotnet --list-runtimes` still fails. The run continues once the host works. Skipped for a root whose `host\fxr` replacement is already queued for the next boot; that host needs a reboot. Also repairs a `dotnet.exe` whose file version is older than the newest `Microsoft.NETCore.App` on disk (CSLT-217: 8.0.27.36030 beside 8.0.34 and 10.0.15). It repairs the newest registered `Microsoft .NET Host` MSI (`msiexec /fomus`), then installs, and if needed `/repair`s, that major's runtime. The run exits `1` if `dotnet.exe` is still older afterwards. |

Exit for `Update-DotNetRuntimes.ps1`: `0` = done, `3010` = reboot needed, `1` = failed, `2` = updates done, but either `-RemoveRetiredMajor` refused and a human decides, or `dotnet.exe` is older than the runtimes and `-RepairBrokenHost` was not passed. Keep EC success codes `0,3010`. Nessus reports `<root>\dotnet.exe`'s file version as an install at `C:\Program Files\dotnet\`, and `--list-runtimes` never shows it, so the log prints each `dotnet.exe` beside the newest runtime at the start and end of the run. When its replacement is queued in `PendingFileRenameOperations`, the run exits `3010` (reboot). A broken .NET host (`dotnet --list-runtimes` cannot load `hostfxr.dll`, or the `host\fxr` folder is missing) stops the run with exit `1` before anything changes; the log lists the runtimes found on disk and says to reboot, then repair the newest of them. Pass `-RepairBrokenHost` to have the script do that repair. A TLS failure on a download (certificate chain not trusted, usually the Zscaler root CA missing from `LocalMachine\Root`, or a failed handshake) is not retried. Every later download in the run is skipped, and the run exits `1` with the likely cause in the log.

**Offline fallback (staged installers).** If a download fails, the script uses a staged installer instead. Put it beside the script as an EC Dependency File, or in `C:\`, under the name Microsoft publishes it as on dotnet.microsoft.com:

| Covers | Staged file name |
|--------|------------------|
| Windows Desktop runtime, and the .NET runtime inside it | `windowsdesktop-runtime-10.0.5-win-x64.exe` |
| .NET runtime only | `dotnet-runtime-6.0.36-win-x64.exe` |
| ASP.NET Core runtime | `aspnetcore-runtime-8.0.22-win-x86.exe` |
| Hosting Bundle | `dotnet-hosting-8.0.22-win.exe` |
| SDK (`-RemoveSupersededSdks`) | `dotnet-sdk-8.0.416-win-x64.exe` |

These rules apply to staged files:
- The newest staged build of the needed major and arch is used.
- It must have a valid Microsoft Corporation signature.
- A staged build that is not newer than what is installed is not run, and the runtime counts as current.
- Previews and unversioned names (`dotnet-runtime-win-x64.exe`) are ignored. A duplicate-download suffix before the extension (`… (1).exe`, `… 1.exe`, `Remove-DotNetEolChannel 1.ps1`) is accepted.
- Each installer covers only its own flavor, except that `windowsdesktop-runtime` also covers the .NET runtime. A host with Windows Desktop needs the `windowsdesktop-runtime` file; `dotnet-runtime` alone does not install it.
- The start of the log lists the staged files found. The end of the log lists everything that came from them, which was not checked online for a newer patch.

Once a download cannot connect at all (`Unable to connect to the remote server`, DNS failure), the rest of the run goes straight to staged files. With `-RemoveRetiredMajor`, a failed patch of the major being removed does not block Phase 4. It fails the run only if that major is still installed at the end. To move an offline .NET 6 host to 10, stage `windowsdesktop-runtime-10.0.x-win-<arch>.exe`, or `dotnet-runtime-…` if it has no Windows Desktop runtime, plus `Remove-DotNetEolChannel.ps1`.

## Update-NodeJS.ps1
Updates the Program Files Node.js MSI install to the latest release of its installed major line, looked up at run time from `https://nodejs.org/dist/index.json`. No pinned target version; if nodejs.org is unreachable, the newest staged `node-v<major>.x.y-<arch>.msi` is used.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-TargetVersion` | string | `''` | Explicit version to install (e.g. `22.23.3`), for a deliberate pin or major jump. Default: the latest release of the installed major line. |
| `-InstallerPath` | string | `''` | Full path to a staged Node MSI. If empty, searches beside the script then `C:\`, then downloads from nodejs.org. |
| `-ForceCloseNode` | switch | off | Kill running `node.exe` before installing. Default aborts (exit 2) if Node is running. |
| `-DryRun` | switch | off | Report what would happen without changing anything. |

## Update-Python.ps1
Updates every python.org Python on the machine (Nessus plugin 373609) to the newest Windows build of its own branch, looked up at run time from `https://www.python.org/ftp/python/index-windows.json`. No pinned versions. Machine-wide installs (registered under `HKLM\SOFTWARE\Python\PythonCore`) are upgraded now as SYSTEM. Per-user installs (`%LOCALAPPDATA%\Programs\Python\Python3xx`) get a signature-checked installer staged in `C:\ProgramData\CompoSecure\Python`, plus a RunOnce entry that runs it as that user at their next sign-in. Python install manager runtimes (`%LOCALAPPDATA%\Python\pythoncore-*`) get a RunOnce entry that runs `pymanager install --update --yes`. End-of-life branches (2.7, 3.10) and copies no installer owns are reported and left alone.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-ForceClose` | switch | off | Stop python processes running from a machine-wide copy's folder before upgrading it. Default skips that copy (exit 2). |
| `-DryRun` | switch | off | Report every copy and the planned action without changing anything. |

Exit: `0` = every copy is on the newest Windows build of a supported branch, `3010` = the same plus a reboot request, `2` = a human or a sign-in is needed, `1` = a fetch, download or install failed. Exit 2 covers an update staged for next sign-in, a copy that is in use, an end-of-life or unowned copy, and a branch whose fixed version has no Windows build. For that last case: once a branch is security-only, python.org publishes source only. In November 2026 the Windows builds stopped at 3.11.9, 3.12.10 and 3.13.17, below the plugin's fixed versions, so those copies only clear by moving to 3.14 or later. Keep EC success codes `0,3010`.

## Update-Chrome.ps1
Downloads and installs the latest Chrome enterprise MSI.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-DryRun` | switch | off | Report actions (download, close, install) without performing them. |
| `-MinVersion` | string | `149.0.7827.53` | Minimum acceptable Chrome version (the higher of the two plugin thresholds); the install is verified against it. |

## Update-CitrixWorkspace.ps1
Upgrades Citrix Workspace app (CWA) from a staged installer (target: 2607 LTSR) and moves the machine from .NET 8 to .NET 10. CWA 2409 through 2507.1 LTSR CU2 need the x86 .NET Desktop Runtime 8.x; 2607 LTSR needs 10.0.9 or later, so upgrading CWA is what lets .NET 8 (end of support 2026-11-10) be removed.

The script installs the x86 .NET Desktop Runtime 10 first when it is missing. It uses a staged `windowsdesktop-runtime-10.*-win-x86.exe` if present, otherwise downloads it from `aka.ms`, so the CWA installer never needs `downloadplugins.citrix.com`. It then runs the CWA installer with `/silent AutoUpdateCheck=disabled EnableCEIP=False` and verifies the new version in Add/Remove Programs. Finally it reports what still needs .NET 8: a CWA older than 26.7, or any app whose `*.runtimeconfig.json` binds to an 8.x shared framework without `rollForward: LatestMajor`. The scan covers Program Files and per-user `AppData\Local\Programs`. An app only counts when a .NET 8 runtime it can load is installed: the same framework, and the same architecture as the `.exe` beside its runtimeconfig. For example, an x64 app on a machine with only x86 .NET 8 is listed as "Not a blocker". So is the `CWAInstaller.runtimeconfig.json` that CWA setup leaves in its installer cache folders, `<Program Files>\Citrix\Ctx-<GUID>` and `<Program Files>\Citrix\Citrix Workspace <version>` (CSPC-049: CWA 2610 installed, `-RemoveDotNet8` refused on `Ctx-9593E7B1-…\CWAInstaller.runtimeconfig.json`). Nothing runs it, and the script does not delete it. The same file name anywhere else, and every file under `ICA Client`, still counts. The CWA install is allowed 60 minutes. An installer that reports no exit code is judged by the version check. It relaunches as 64-bit under the 32-bit EC agent.

**Architecture selection:** stage the 32-bit and 64-bit (and optionally ARM64) installers together; the script picks one per machine.
- 32-bit Windows always gets 32-bit.
- An existing 64-bit or ARM64 CWA keeps its architecture, since Citrix does not support going back to 32-bit.
- An existing 32-bit CWA stays 32-bit unless `-MigrateTo64Bit` is passed.
- A machine without CWA gets the native build, or 32-bit if that is the only one staged.

The installed architecture comes from CWA's install folder (`Program Files (x86)` means 32-bit), falling back to whether its uninstall entry is under WOW6432Node. A staged installer's architecture comes from its file name (`ARM64`, then `x64`/`amd64`/`64bit`), otherwise the executable's PE header, otherwise 32-bit; each file's detected architecture is logged. A switch to 64-bit at the same version is reported (exit 2), because Citrix's installer will not change architecture without a version change: uninstall the 32-bit build first.

Dependency files: the CWA installer(s) (required), plus optionally the .NET 10 x86 installer and `Remove-DotNetEolChannel.ps1`. Exit `0` = done, `3010` = done with reboot needed, `2` = deferred (open Citrix session) or .NET 8 still needed with `-RemoveDotNet8`, `1` = failed. Log: `C:\Logs\CompoSecure\CitrixWorkspace_<timestamp>.log`.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-InstallerPath` | string | `''` | Full path to one CWA installer, used as-is. Default: choose among the `CitrixWorkspace*.exe` files beside the script, then `C:\` (see architecture selection). Local use; in EC, stage the files. |
| `-MigrateTo64Bit` | switch | off | Replace a 32-bit CWA with the native 64-bit build (x64, or ARM64 on ARM devices) during the upgrade. Default keeps a 32-bit install 32-bit. Check for 32-bit third-party virtual channel add-ons first. |
| `-InstallIfMissing` | switch | off | Install CWA where it is not installed. Default upgrades existing installs only. |
| `-ForceClose` | switch | off | Close open Citrix sessions (`wfica32`, `CDViewer`) and CWA processes instead of deferring (exit 2). Disconnects the user. |
| `-AutoUpdate` | switch | off | Keep Citrix auto-update on, limited to LTSR cumulative updates (`AutoUpdateCheck=auto AutoUpdateStream=LTSR`). Default turns it off so EC controls the version. |
| `-SkipThirdPartyVCCheck` | switch | off | Pass `/SkipThirdPartyVCCheck`. Only for a 64-bit installer replacing a 32-bit CWA, where the silent install otherwise pauses or fails on 32-bit third-party virtual channel add-ons. Confirm none are in use. |
| `-ForceInstall` | switch | off | Pass `/forceinstall` (Citrix's cleanup-and-reinstall) for a retry after a failed upgrade. |
| `-SkipDotNetPrestage` | switch | off | Do not install .NET 10 x86 first; let the CWA installer download it. |
| `-RemoveDotNet8` | switch | off | When nothing still needs .NET 8, run the staged `Remove-DotNetEolChannel.ps1 -DotNet8 -RemoveStaleFolders` (also removes the swidtag and Package Cache leftovers Tenable reads). Blocked (exit 2) on a CWA below 26.7, without .NET 10 x86, or when a .NET 8 app is found; skipped after a failed upgrade. |
| `-DryRun` | switch | off | Report what would happen without changing anything (passes `-DryRun` to the remover too). |

## Update-VCRedist.ps1
Updates the Microsoft Visual C++ 2015-2022 (v14) runtimes to Microsoft's **latest**, and clears the broken Windows Installer registrations that block that upgrade.

On CSPRLT-94 (2026-10-26), "Microsoft Visual C++ 2022 X86 Minimum Runtime - 14.42.34433" had lost its cached `.msi`. Every upgrade, repair or uninstall failed with MSI 1714 / System Error 1612, so Citrix Workspace's prerequisite step exited 101603. Run this script first, then `Update-CitrixWorkspace.ps1`.

How it works:
- **Broken registrations:** a VC++ runtime MSI whose `LocalPackage` is missing, or a v14 bundle whose `BundleCachePath` is missing. Every key involved is exported to `C:\Logs\CompoSecure\VCRedist_backup_<timestamp>\` before anything is deleted (undo with `reg import`). Only Windows Installer's records are removed; the runtime DLLs stay, so apps keep working.
- **Target:** `vc_redist.<arch>.exe` staged beside the script or in `C:\`, else downloaded from `https://aka.ms/vc14/vc_redist.<arch>.exe`. That is Microsoft's current permalink; the older `aka.ms/vs/17/release` link stops at the VS 2022 build 14.44. There is no pinned version; the target is that file's own version. The file must have an MZ header and a Valid Authenticode signature from `O=Microsoft Corporation`.
- **Install:** for each architecture below the target, whose registration was cleared, or whose bundle is registered without its Minimum Runtime MSI. It first waits up to 10 minutes for Windows Installer to be idle. On 1618 (another install in progress) it logs the installer processes running and retries, up to 3 attempts.
- **Verify:** by re-reading Add/Remove Programs and the registrations. The version that counts is the Minimum Runtime MSI's, because a bundle entry can stay registered after its MSIs failed. `vcruntime140.dll` versions are logged before and after.
- **Unsupported 2005-2013 runtimes** are listed, and removed only with `-RemoveUnsupported`.

Exit `0` = current, `3010` = reboot needed, `2` = dry run with work / another install in progress / unsupported removal failed, `1` = no verified installer, or an install or cleanup failed.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-SkipBrokenCleanup` | switch | off | Report broken registrations but leave them. The upgrade of that architecture will then fail with 1714 / 1612. |
| `-InstallMissing` | switch | off | Also install the v14 runtime for architectures that have none (x86 and x64; plus arm64 on ARM64 Windows). |
| `-RemoveUnsupported` | switch | off | Uninstall Visual C++ 2005, 2008, 2010, 2012 and 2013 runtimes. Apps built against them stop working; use only where Tenable flags them and nothing needs them. A cache-less one has its registration cleared instead (its DLLs stay). |
| `-DryRun` | switch | off | Report what would be cleared, installed or removed; change nothing. |

## Remove-CitrixWorkspaceLegacy.ps1
Removes old Citrix Workspace app / Citrix Receiver copies that `Update-CitrixWorkspace.ps1` can't see: per-user installs and leftover files. Use it when Tenable reports an old Citrix Workspace version (for example plugin 207238, CTX691485) but the Update script logs `Citrix Workspace : not installed (machine-wide)`. That was the case on CSPRLT-94 on 2026-10-15.

**What it checks:** anything below 26.7 (the fleet target) is old. It looks in:
- machine uninstall entries (both registry views);
- every user's uninstall entries, including unloaded profiles, whose `NTUSER.DAT` is loaded temporarily;
- the `wfica32.exe`/`wfica.exe` binaries in `Program Files\Citrix\ICA Client`, `Program Files (x86)\Citrix\ICA Client` and each profile's `AppData\Local\Citrix\ICA Client`;
- the `Citrix\PluginPackages\XenAppSuite\ICA_Client` version key.

**What it removes:**
- **Per-user installs:** uninstalled with their own `TrolleyExpress.exe /uninstall /cleanup /silent`. Anything left behind is then deleted: the user's ICA Client, SelfService and AuthManager folders, the uninstall entry, and startup (Run) entries pointing into the folder.
- **Leftover machine files with no machine uninstall entry:** `ICA Client`, `SelfServicePlugin` and `AuthManager` under `Program Files\Citrix`, plus the PluginPackages key. Other Citrix products are not touched.
- **An old machine-wide install:** left for `Update-CitrixWorkspace.ps1` to upgrade (exit 2), unless `-IncludeMachineInstall` is passed.

Before deleting any folder, the script closes every process running from inside it, whatever its name. Workspace 2603 runs helpers such as `crashpad_handler.exe` and `AnalyticsSrv.exe` that are not on its process list and lock the per-user `ICA Client` folder (CSPRLT-68, 2026-12-18). An open Citrix session defers the run (exit 2) unless `-ForceClose`. Citrix will not install machine-wide over a per-user install, so `-ReinstallMachineWide` removes the per-user copy first and then runs the staged `Update-CitrixWorkspace.ps1 -InstallIfMissing`.

Dependency files: none for removal. With `-ReinstallMachineWide`, also stage `Update-CitrixWorkspace.ps1`, the CWA installers and optionally the .NET 10 x86 installer. Exit `0` = nothing old left, `3010` = reboot needed, `2` = deferred or old machine install left for the upgrade, `1` = failed or still present. Log: `C:\Logs\CompoSecure\CitrixWorkspaceLegacy_<timestamp>.log`.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-ForceClose` | switch | off | Close open Citrix sessions and CWA processes instead of deferring. |
| `-IncludeMachineInstall` | switch | off | Also uninstall an old machine-wide CWA (normally upgraded by `Update-CitrixWorkspace.ps1`). |
| `-ReinstallMachineWide` | switch | off | After cleanup, run the staged `Update-CitrixWorkspace.ps1 -InstallIfMissing` (passes `-ForceClose` and `-DryRun` through). |
| `-DryRun` | switch | off | Report what would happen; change nothing. |

## Install-SqlExpress2022.ps1
Installs SQL Server 2022 Express from staged offline media. It does not remove an older SQL Server; use `Remove-UnsupportedSqlServer.ps1` for plugin 64784. Stage `SQLEXPR_x64_ENU.exe` (Express Core) or `SQLEXPRADV_x64_ENU.exe` (Express Advanced, needed for `FullText`/`PolyBase`), taken from `SQL2022-SSEI-Expr.exe` > Download Media. The script extracts the package to `C:\Windows\Temp\SQLEXPR2022`, checks that `setup.exe` is version 16.x (SQL Server 2019 Express uses the same file name), and runs setup quietly. Setup runs as SYSTEM under EC, so it adds the `-SqlSysAdmins` accounts as sysadmins rather than the current user.

Stage a `SQLServer2022-KB<number>-x64.exe` cumulative update or GDR alongside the media. If several are staged, the highest KB number is used. A new install gets it slipstreamed (`/UPDATEENABLED=True /UPDATESOURCE`). An existing 2022 instance on an older build gets it with `/ACTION=Patch`. The RTM build (16.0.1000.6) is vulnerable, so always stage the current update. Without an update, setup runs with `/UPDATEENABLED=False`.

An existing instance of the same name is handled as follows:
- **SQL Server 2022:** left alone, apart from the staged update.
- **Older (for example 2019, `MSSQL15`):** reported (exit 2) unless `-UpgradeExisting` is passed.
- **Newer than 2022:** left alone.

A pending reboot defers the run (exit 2), because setup's RebootRequiredCheck rule would fail. Setup also needs .NET Framework 4.7.2 or later.

After installing, the script checks that the instance is registered as `MSSQL16.<name>`, logs its build, and checks that the service (`MSSQL$<name>`) is running. It copies the Final result and Exit message from setup's `Summary.txt` (`C:\Program Files\Microsoft SQL Server\160\Setup Bootstrap\Log`) into its own log. It relaunches as 64-bit under the 32-bit EC agent.

Dependency files: the Express package (required) and optionally the update. Exit `0` = installed or already present, `3010` = done with reboot needed, `2` = deferred (pending reboot) or an older instance needs `-UpgradeExisting`, `1` = failed. Log: `C:\Logs\CompoSecure\SqlExpress2022_<timestamp>.log`.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-InstanceName` | string | `SQLEXPRESS` | Instance to install. `MSSQLSERVER` installs the default instance. |
| `-Features` | string | `SQLEngine` | Comma-separated setup features. `FullText`/`PolyBase` need the Advanced package. |
| `-SqlSysAdmins` | string | `BUILTIN\Administrators` | Comma-separated Windows accounts or groups made sysadmin. |
| `-SaPassword` | string | `''` | Enables mixed-mode authentication with this `sa` password. Masked in the log, but visible in EC's script arguments; prefer Windows authentication. |
| `-EnableTcp` | switch | off | Enable TCP/IP (off by default for Express). The firewall is not changed. |
| `-TcpPort` | int | `0` | Fixed TCP port; implies `-EnableTcp`. `0` = dynamic. |
| `-DataDir` | string | `''` | Root folder for database files (`/INSTALLSQLDATADIR`). |
| `-MediaPath` | string | `''` | Full path to the package, an extracted media folder, or its `setup.exe`. Default: the `SQLEXPR*.exe` beside the script, then `C:\`. |
| `-UpgradeExisting` | switch | off | Upgrade an older instance of the same name in place (`/ACTION=Upgrade`). Back up its databases first. |
| `-IgnorePendingReboot` | switch | off | Install despite a pending reboot (`/SKIPRULES=RebootRequiredCheck`). |
| `-DryRun` | switch | off | Report what would happen without changing anything. |

## Remove-UnsupportedSqlServer.ps1
Removes end-of-support SQL Server database engine instances and LocalDB (Tenable plugin 64784, Microsoft SQL Server Unsupported Version Detection). Installing a newer SQL Server does not clear 64784, because the old engine stays installed alongside it until it is uninstalled. On CSLT-135, 64784 stayed active after the 2022 Express install.

As of 2026-10-14, SQL Server 2016 (extended support ended 2026-07-14) and earlier are unsupported. 2017 is supported until 2027-10-12. Supported instances, such as a 2022 Express install, are never touched.

What the script checks and removes:
- **Engine instances:** read from both registry views, so 32-bit instances (registered under WOW6432Node) are found too. Each unsupported instance is uninstalled with its own `setup.exe` from `<Program Files>\Microsoft SQL Server\<NNN>\Setup Bootstrap`, using `/Q /ACTION=Uninstall /FEATURES=SQL /INSTANCENAME=<name>`.
- **LocalDB:** found from `Local DB\Installed Versions` and removed through its MSI. Any running LocalDB `sqlservr.exe` is stopped first.
- **Leftover engine packages:** for example Database Engine Services, Common Files, Setup, RsFx, VSS Writer and Browser for that year. These are removed with `msiexec /x`, which also covers an instance whose `setup.exe` is missing or fails.
- **Client libraries are kept:** Native Client, ODBC / OLE DB, Management Objects, CLR Types and Management Studio. Other apps load them, and 64784 does not report them.

An unsupported instance with user database files in its DATA folder is not removed: the run exits 2 unless `-AllowUserDatabases` is passed. Uninstall keeps those files on disk either way. The script finishes by re-reading the inventory. It relaunches as 64-bit under the 32-bit EC agent.

Exit `0` = nothing unsupported left, `3010` = removed, reboot needed, `2` = blocked by user databases, `1` = failed or still installed. Log: `C:\Logs\CompoSecure\RemoveUnsupportedSql_<timestamp>.log`, with one MSI log per package.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-AllowUserDatabases` | switch | off | Remove an unsupported instance even if its DATA folder has user databases. The files stay on disk, so they can be attached to the supported instance. |
| `-KeepLocalDB` | switch | off | Leave unsupported LocalDB versions installed. |
| `-KeepSharedComponents` | switch | off | Skip removing the leftover engine packages. |
| `-DryRun` | switch | off | Report what would be removed; change nothing. |

## Get-DriveInventory.ps1
Read-only drive/storage inventory. **No arguments.**

## Stop-NessusAgentService.ps1
Pre-install helper that stops the Nessus Agent service before an MSI upgrade. **No arguments.** Requires administrator.

## NessusAgent_CleanReinstall.ps1
Full teardown + reinstall of a broken Nessus Agent, with optional relink.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-MsiPath` | string | `''` | Path to the Nessus Agent MSI. Leave empty in Endpoint Central: upload `NessusAgent-*.msi` as a Dependency File (EC extracts it into `$PSScriptRoot`). If empty, searches `$PSScriptRoot` then `C:\`, preferring the architecture-matching, highest-versioned file. Do not pass a quoted path as an EC argument. |
| `-LinkKey` | string | embedded CompoSecure key | Tenable linking key used to relink after install. |
| `-LinkGroups` | string | `''` | Agent group(s) for relink. If empty, groups are resolved per-host from the embedded prefix-rule/override map. |
| `-LinkHost` | string | `sensor.cloud.tenable.com` | Tenable manager host. |
| `-NoLink` | switch | off | Install without linking (skip the relink step). |
| `-WaitForInstallerMinutes` | int | `0` | How long to wait for a concurrent Windows Installer operation (`Global\_MSIExecute` held) to finish before giving up with exit 2. `0` checks once. Nothing is torn down while waiting, so raising this is safe; keep it under the EC script timeout. |
| `-IgnoreConcurrentMsi` | switch | off | Tear down even though another install holds the installer mutex. **Dangerous:** the teardown is destructive, so a reinstall that then fails with 1618 leaves the host with no agent. Use only when the mutex holder is known to be stuck. |
| `-DryRun` | switch | off | Log every action without changing anything. |

The pre-flight tests whether the installer mutex is *held*, not merely whether it exists — an idle `msiexec` service process keeps the object alive, which previously made the check report "install in progress" permanently (CSLT-192).

Exit 0 means installed, running, **and linked** (or `-NoLink`). If the link does not take, the script probes DNS / TCP 443 / TLS issuer to `-LinkHost`, names the cause in a `RESULT`/`CAUSE` summary, and exits 2 — even when a reboot (3010) is also pending (CSPRPC-76).

## Repair-NessusAgent.ps1
Checks agent state and fixes only what is broken (installs if missing, ensures service running, links/relinks).

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-LinkKey` | string | embedded CompoSecure key | Tenable linking key. |
| `-LinkHost` | string | `sensor.cloud.tenable.com` | Tenable manager host. |
| `-LinkGroups` | string | `''` | Agent group(s) to join. If empty, resolved from the prefix-rule/override map; a host that resolves to no group exits 2. |
| `-ForceRelink` | switch | off | Unlink and relink even if the agent reports healthy. |
| `-ResetTenableTag` | switch | off | On HTTP 409 duplicate-identity, delete `HKLM:\SOFTWARE\Tenable\TAG` and link as a new agent. Off by default: a 409 exits 2 with the diagnosis instead of probing DNS/TCP/TLS. The stale Tenable record keeps a license seat until deleted (Sensors > Agents). |

## Set-NessusAgentLink.ps1
Relinks the agent with group preservation (Windows).

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-LinkKey` | string | embedded CompoSecure key | Tenable linking key. |
| `-LinkHost` | string | `sensor.cloud.tenable.com` | Tenable manager host. |
| `-FallbackGroups` | string | `''` | Groups to use for a host not in the embedded map. If empty, such a host is skipped (exit 2) rather than relinked with no group. |

## Get-NessusAgentState.ps1
Read-only triage returning a single verdict token. **No arguments.**

## Get-NessusAgentInstallDiagnostics.ps1
Read-only diagnostic collection for a failed agent install (1603/1612). **No arguments.**

## Remove-Msxml5.ps1
Removes the orphaned Office 2003 `Msxml5.dll` / `msxml5r.dll` from `Common Files\Microsoft Shared\Office11` (Nessus plugin 63420, MS13-002). Files are unregistered and moved to `C:\Logs\CompoSecure\Quarantine\MSXML5` with a run timestamp suffix, for rollback. Exit: `0` = removed or nothing to do, `2` = an Office 2003-era product (Office 11, Compatibility Pack, Word/Excel Viewer) is still installed and nothing was touched, `1` = a file could not be moved (usually loaded by a running program: reboot and re-run).

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-WhatIf` | switch | off | Preview only (provided via `SupportsShouldProcess`); shows what would be unregistered/quarantined without changing anything. `-Confirm` is likewise available. |

## Repair-UnquotedServicePath.ps1
Quotes service `ImagePath` values that contain unquoted spaces. Requires administrator.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-WhatIf` | switch | off | Preview only (via `SupportsShouldProcess`); reports the services it would fix without writing to the registry. |

## Remove-DotNetEolChannel.ps1
Removes an end-of-support .NET runtime channel. With no `-DotNetN` switch the target is major 6. Multiple `-DotNetN` switches in one run are processed independently.

Inventory and verification cover ARP, `shared\`/`host\fxr\`/`sdk\` folders, `dotnet --list-runtimes`, **SWID tags** (`<root>\swidtag`) and **host binary file versions**. The last two matter when an uninstall returns 1612 (cached MSI missing) and removes no files: the ARP key can end up stripped while a four-part file version such as `6.0.18.32522` still satisfies plugin 172179 (CSLT-020). `<root>\dotnet.exe` is the shared muxer and is never deleted — repair or reinstall the newest .NET Host instead.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-Major` | int | `6` | The .NET major channel to remove. Local/terminal use only (do not pass a valued parameter through EC). Ignored when any `-DotNetN` switch is set. |
| `-DotNet5` | switch | off | Remove the .NET 5 channel. Bare switch for EC. |
| `-DotNet6` | switch | off | Remove the .NET 6 channel. Bare switch for EC. Same as the no-switch default; use it when combining with other majors. |
| `-DotNet7` | switch | off | Remove the .NET 7 channel. Bare switch for EC. |
| `-DotNet8` | switch | off | Remove the .NET 8 channel. Bare switch for EC. .NET 8 is in support until 2026-11-10; the script warns and proceeds. |
| `-DotNet9` | switch | off | Remove the .NET 9 channel. Bare switch for EC. |
| `-Force` | switch | off | Proceed even if a non-Microsoft (or other-major) product holds a WiX dependency on this channel. Will break that app — confirm with the owner first. |
| `-RemoveStaleFolders` | switch | off | After uninstall, delete leftover `shared\`/`host\fxr\` folders, SWID tags, versioned `hostfxr.dll` files, and orphan Package Cache installers for this major when no live *foreign* dependent remains. Never deletes `<root>\dotnet.exe`. |
| `-DryRun` | switch | off | Report what would be removed; change nothing. |

## Remove-TeamsClassic.ps1
Removes classic Microsoft Teams 1.x (Nessus 175408, 179635 -- "Microsoft Teams < 1.6.x"). Classic Teams reached end of availability on 2025-07-01, so removal is the fix; new Teams (MSTeams MSIX, `ms-teams.exe`) is never touched, and the log says whether it is installed. For every user profile, signed in or not: stops classic `Teams.exe`/`Update.exe`, deletes `%LOCALAPPDATA%\Microsoft\Teams` (the folder Tenable reads) and `ProgramData\<user>\Microsoft\Teams`, deletes Desktop/Start Menu shortcuts that target the classic `Update.exe` or `current\Teams.exe`, and removes the user's `Uninstall\Teams` key and `com.squirrel.Teams.Teams` Run value (loading `NTUSER.DAT` when needed). Also uninstalls the **Teams Machine-Wide Installer** MSI, which would otherwise reinstall classic Teams at each sign-in, plus its `TeamsMachineInstaller` Run value and `Teams Installer` folder. `%APPDATA%\Microsoft\Teams` (settings, custom backgrounds) is left alone. Every removal is re-checked on disk / in the registry. Exit `0` = verified gone, `3010` = gone, reboot to finish the MSI uninstall, `2` = files gone but a profile hive could not be cleaned, `1` = something could not be removed. EC success codes `0,3010`. Log: `C:\Logs\CompoSecure\RemoveTeamsClassic_<timestamp>.log`.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-DryRun` | switch | off | Report what would be removed; change nothing. |

## Remove-DellSupportAssist.ps1
Removes Dell SupportAssist so its .NET 8 app files stop blocking .NET 8 removal. On CSPC-041 and CSPC-042 (Citrix Workspace already 2610), the .NET 8 readiness scan in `Update-CitrixWorkspace.ps1` blocked only on Dell files: eleven `C:\Program Files\Dell\DTP\DiagnosticsSubAgent\*DiagnosticWrapper.runtimeconfig.json` and `C:\Program Files\Dell\SupportAssistAgent\bin\Dell.SupportAssist.Client.UIHelper.runtimeconfig.json`.

**What it removes:** every Add/Remove Programs entry (both registry views, hidden Burn bundle children included) with publisher Dell whose name starts with `Dell SupportAssist` (home, business, Remediation, PC Analytics), plus whatever Dell product owns `Dell\SupportAssistAgent` or `Dell\DTP\DiagnosticsSubAgent`. The owner is read from Windows Installer component registrations and ARP `InstallLocation`. Services and processes running from those folders are stopped first. Burn bundles are uninstalled with their `QuietUninstallString` (`/uninstall /quiet /norestart`), then MSIs with `msiexec /x {code} /qn /norestart REBOOT=ReallySuppress`, and old NSIS uninstallers with `/S`. Each removal is verified by re-reading ARP. Leftover `SupportAssistAgent` and `DTP\DiagnosticsSubAgent` folders are deleted only when no product that owns them is still installed.

**Leftover Dell .NET 8 folders (v3, CSLT-139):** after the uninstalls, every folder under `Program Files\Dell` or `Program Files (x86)\Dell` that still holds a .NET 8 `*.runtimeconfig.json` is deleted when no installed product owns it. Owners are re-read after the uninstalls from Windows Installer component registrations and ARP `InstallLocation`, so this covers both a folder the uninstalled product left behind (on CSLT-139 the PC Analytics MSI exited 0 but left `DTP\AnalyticsSubAgent`, `DTP\DataManagerSubAgent`, `DTP\InstrumentationSubAgent` and `TechHub`) and a folder nothing owned before the run (`Dell Connected Service Delivery\SubAgent`, `MyDell\Manager`). The unit deleted is the folder holding the runtimeconfig, never `Program Files\Dell` or `Dell\DTP` themselves. A folder owned by Dell Command | Update, the kept OS Recovery plugin, a held Core Services / TechHub or any other installed product is kept and reported in step 5. Services and processes running from the folders are stopped first. Each deletion or failure is listed in the summary; `-DryRun` lists what would be deleted.

**Dell Connected Service Delivery SubAgent and Dell Core Services (v5, CSLT-139 rerun):** on CSLT-139 the eight .NET 8 runtimeconfigs v3 kept were owned by two installed products with hidden uninstall entries (`SystemComponent=1`). v5 always uninstalls `Dell Connected Service Delivery SubAgent`. It is found even with no Add/Remove Programs entry at all, from the Windows Installer product registrations (`UserData\*\Products\*\InstallProperties`), and uninstalled by product code. `Dell Core Services` (and TechHub) is uninstalled too, unless something needs it:
- **Dell Command | Update 5.5 or later installed** (Classic or Universal; version read from Add/Remove Programs or Windows Installer): DCU 5.5+ bundles Core Services, and Dell documents that removing it leaves DCU in an Unknown State (KB 000177325). Core Services is kept and logged as `EXCEPTION ... (required by Dell Command | Update <version>)`. Its .NET 8 runtimeconfigs are listed in the summary under `KNOWN EXCEPTION`, not `REMAINS`.
- **Dell Optimizer, Pair, Peripheral Manager or Power Manager installed** (and no DCU 5.5+): Core Services is held (`HELD ... used by <product>`), as in v3/v4. Its .NET 8 files count as `REMAINS`.

Services and processes running from each product's folders (read from its Windows Installer components) are stopped before the uninstalls. The order is SupportAssist, then the SubAgent, then Core Services. Each uninstall is verified by re-reading the registry.

**Dry-run first on a new machine:** the `-DryRun` log shows the installed Dell Command | Update version and a `Dell Core Services:` line that says whether it will be uninstalled, kept for DCU, or held.

**What it keeps:** `Dell SupportAssist OS Recovery Plugin for Dell Update` (Dell Update uses it) unless `-IncludeOSRecoveryPlugin`. It never touches Dell Command | *, Dell Update and its plugins, Dell Optimizer, Dell Power Manager or drivers, even when one of them owns a target folder. Dell Core Services / TechHub is kept for Dell Command | Update 5.5+ or held for Dell Optimizer, Pair, Peripheral Manager or Power Manager, as above.

At the end it re-scans `Program Files\Dell` and `Program Files (x86)\Dell` for `*.runtimeconfig.json` bound to .NET 8 (same rule as the readiness scan). It logs each file that remains with its owner, for example a file owned by the kept OS Recovery plugin. When none remain, re-run `Update-CitrixWorkspace.ps1 -RemoveDotNet8` to remove .NET 8.

Dependency files: none. Exit `0` = SupportAssist gone and no Dell .NET 8 file remains, or the only ones left are the known exception (Core Services kept for DCU 5.5+); that case logs `RESULT: done with known exception (Dell Core Services kept for Dell Command | Update <version>); .NET 8 stays on this machine until Dell Command | Update drops it.` `3010` = same, reboot needed. `2` = something unexpected remains that needs a human (a .NET 8 file owned by a kept, protected or held product or by no product, an entry with no silent uninstall command, or the 50-minute run budget ran out). `1` = an uninstall or delete failed, including an uninstaller that left its product registered. EC success codes `0,3010`. Log: `C:\Logs\CompoSecure\DellSupportAssist_<timestamp>.log`, msiexec logs beside it.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-IncludeOSRecoveryPlugin` | switch | off | Also uninstall Dell SupportAssist OS Recovery Plugin for Dell Update. |
| `-DryRun` | switch | off | List what would be removed, deleted and kept, the Dell Command \| Update version and whether Core Services is removed or kept; change nothing. |

## Update-WebpImageExtension.ps1
Updates the Microsoft WebP Image Extension Store app past 1.2.31.0 (Nessus 346896, CVE-2026-70351). Tenable reads the version in the `C:\Program Files\WindowsApps\Microsoft.WebpImageExtension_<version>_…` folder name, so success means no folder below 1.2.31.0 is left. The 32-bit EC agent is relaunched into 64-bit PowerShell.

The script gets the fixed build from one of two sources:
1. A staged package beside the script (EC Dependency File) or in `C:\`. Get it with `winget download --id 9PG2DK419DRG --source msstore` on an admin workstation, and stage the `Microsoft.WebpImageExtension…` package plus the `Microsoft.VCLibs…` x64 dependency it saves. The version, architecture and Microsoft publisher are read from the manifest inside the package, so file names don't matter. A package below 1.2.31.0 is refused. The script provisions it, then removes the old registration for every user, and each user gets the new build at their next sign-in.
2. Otherwise, a Microsoft Store update scan through the MDM bridge, which works as SYSTEM. The old provisioned entry is then removed. `UpdateScanMethod` returns only when the Store finishes its whole update pass, which took 2 h 51 min on CSLT-171 and 7.5 min on CSLT-090. The scan therefore runs in its own process while the script checks for the fixed build every 30 s, for up to 15 minutes in all. At the deadline, the scan process is left running so the Store can still deliver; re-run later to verify and clean up. Before the scan, the log shows what decides whether the Store can deliver at all:
   - Store policy (`RemoveWindowsStore`, `DisableStoreApps`, `AutoDownload` = 2, `RequirePrivateStoreOnly`);
   - the `InstallService`, `wuauserv` and `DoSvc` services;
   - port 443 to the Store hosts.

   The scan result is written to `WebpStoreScan_<timestamp>.txt` in the log folder.

If neither source works, nothing is removed. Exit `0` = no vulnerable build left (or not installed), `3010` = fixed build in place but an old folder still held (reboot, re-run), `1` = no fixed build could be installed. EC success codes `0,3010`. Log: `C:\Logs\CompoSecure\WebpImageExtension_<timestamp>.log`.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-Remove` | switch | off | Remove the extension for every user and deprovision it instead of updating. Explorer and Photos stop showing `.webp` files; browsers are unaffected. Exit `3010` when only a SYSTEM-staged remnant is left for the restart to finish. |
| `-DryRun` | switch | off | Inventory and report what would be done; change nothing. |

## Update-RemoteDesktopClient.ps1
Updates every copy of the Remote Desktop client for Windows (MSRDC) past 1.2.7279.0 (Nessus 350096, September 2026). Tenable reports each `msrdcw.exe` folder: per machine (`C:\Program Files\Remote Desktop`) and per user (`C:\Users\<user>\AppData\Local\Apps\Remote Desktop`). The 32-bit EC agent is relaunched into 64-bit PowerShell.

The MSI is downloaded from Microsoft's permalink for the machine's architecture (`go.microsoft.com/fwlink/?linkid=2139369` x64, `2139456` x86, `2139370` ARM64; served 1.2.7430.0 on 2026-11-30). If the download fails, the script uses a staged `RemoteDesktop_*_<arch>.msi` beside the script (EC Dependency File) or in `C:\`. The MSI must be signed by Microsoft, be the `Remote Desktop` product and be at least the fixed version. The version is read from the MSI, so file names don't matter.

- **Per-machine copy:** `msiexec /i … /qn ALLUSERS=1` as SYSTEM.
- **Per-user copy:** SYSTEM cannot upgrade another user's per-user install. If the user is signed in, a one-time scheduled task runs `ALLUSERS=2 MSIINSTALLPERUSER=1` as them (waits up to 10 minutes). Active Setup is registered too, so a signed-out user, or one whose task failed, is updated at their next sign-in before the desktop starts.
- **Client running:** a copy whose `msrdc.exe` / `msrdcw.exe` is running is left alone (closing it drops the user's remote sessions) unless `-ForceClose`. A per-user copy left this way is still updated at the next sign-in.

The log also shows the `HKLM\Software\Microsoft\MSRDC\Policies\AutomaticUpdates` policy (0 = off), which explains a per-user copy that never updated itself. Exit `0` = every copy at the fix (or not installed), `3010` = fixed, reboot to finish, `2` = a copy still waits for its user to close the client or sign in (re-run to confirm), `1` = no usable installer or an install failed. EC success codes `0,3010`. Log: `C:\Logs\CompoSecure\RemoteDesktopClient_<timestamp>.log`.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-ForceClose` | switch | off | Close a running Remote Desktop client before updating. Drops every open remote session on that copy. |
| `-DryRun` | switch | off | Inventory and report what would be done; change nothing. |

## Update-WebexApp.ps1
Updates every copy of Cisco Webex App past 44.8 (Nessus 234620, CVE-2025-20236). Tenable reports each `Cisco Spark` folder: per user (`C:\Users\<user>\AppData\Local\Programs\Cisco Spark`, Cisco's default) and per machine (`C:\Program Files\Cisco Spark`). A copy's version is its Windows Installer registration (`DisplayVersion`, read from `HKLM\…\Installer\UserData\<SID>` so signed-out users need no hive load). That is the value Tenable reports. If there is no registration, the script reads `spark-windows-app.dll`, then `Webex.exe`. It never reads `CiscoCollabHost.exe`, a launcher stub that is versioned 1.0.0.2 in 44.7. The 32-bit EC agent is relaunched into 64-bit PowerShell.

The MSI comes from Cisco's admin permalink, `binaries.webex.com/WebexOfclDesktop-Win-64-Gold/Webex_en.msi` (or `WebexOfclDesktop-Win-Arm-64-Gold`), which served 46.11.0.36194 on 2026-12-01. The MSI is cached as `C:\ProgramData\CompoSecure\Webex\Webex_<arch>.msi` and reused while a HEAD request shows the permalink still serves the same file (the download took 9.5 minutes on CSLT-217). If the download fails, the script uses a staged `Webex*.msi` beside the script (EC Dependency File) or in `C:\`. The MSI must be signed by Cisco, be the `Webex` product for the host's architecture and be at least 44.8. Don't stage the older `WebexTeamsDesktop-Windows-Gold/Webex.msi`: it is frozen at 44.7.0.30285, the vulnerable build. 32-bit Windows has no fixed build (exit `2`).

- **Per-machine copy:** `msiexec /i … /qn ALLUSERS=1 ACCEPT_EULA=TRUE` as SYSTEM.
- **Per-user copy:** SYSTEM cannot upgrade another user's per-user install. If the user is signed in, a one-time scheduled task runs as them (waits up to 15 minutes). Active Setup is registered too, so a signed-out user, or one whose task failed, is handled at their next sign-in before Webex autostarts. The user step upgrades the copy (`ALLUSERS=2 MSIINSTALLPERUSER=1`). If a per-machine copy exists, it uninstalls the per-user copy instead, because Cisco's MSI refuses a per-user install once `HKLM\Software\Cisco Spark Native\OriginalInstallPath` is set.
- **Webex running:** Cisco's MSI always runs `taskkill /F /IM CiscoCollabHost.exe /IM Webex.exe /T`, which ends a meeting in progress. A per-machine install is deferred while anyone's Webex runs, and a per-user step while that user's Webex runs, unless `-ForceClose`. A per-user copy deferred this way is still handled at the next sign-in.

The log also shows `HKLM\Software\Cisco Spark Native\AutoUpgradeEnabled` (0 = Webex self-update off). Exit `0` = every copy at the fix (or not installed), `3010` = fixed, reboot to finish, `2` = a copy still waits for its user to close Webex or sign in (re-run to confirm), or 32-bit Windows, `1` = no usable installer or an install failed. EC success codes `0,3010`. Log: `C:\Logs\CompoSecure\WebexApp_<timestamp>.log`; the per-user msiexec log is `%TEMP%\Webex_PerUserUpdate.log` in that user's profile.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-ForceClose` | switch | off | Close a running Webex App before updating. Ends any meeting or call in progress. |
| `-DryRun` | switch | off | Inventory and report what would be done; change nothing. |

## Update-Zoom.ps1
Updates Zoom Workplace for Windows to the release Zoom currently ships. Tenable's ZSB plugins, for example 365307 (ZSB-26020) and 365308 (ZSB-26022), are fixed in 7.2.0. There is no pinned version: the target is whatever `zoom.us/client/latest/ZoomInstallerFull.msi?archType=x64` (or `archType=arm64`) redirects to. On 2026-12-16 that was `cdn.zoom.us/prod/7.2.5.51704/x64/ZoomInstallerFull.msi`. Zoom writes one version three ways. `Zoom.exe` says 7.2.5.51704, the MSI and its Add/Remove entry say 7.2.51704 (major.minor.build, the form Tenable reports, e.g. 7.0.38856), and the link says 7.2.5.51704. The script compares them build-aware. A copy's version is the lower of `Zoom.exe` and its Add/Remove entry. The 32-bit EC agent is relaunched into 64-bit PowerShell.

The MSI is cached as `C:\ProgramData\CompoSecure\Zoom\ZoomInstallerFull_<version>_<arch>.msi`. If the download fails, the script uses a staged `ZoomInstallerFull*.msi` beside the script (EC Dependency File) or in `C:\`. Any MSI must be:
- a real MSI;
- Authenticode-signed by Zoom (`O=Zoom Communications, Inc.`, or the former `Zoom Video Communications, Inc.`);
- the `Zoom Workplace (64-bit)` (or ARM64) product;
- not older than the latest version.

The x64 MSI shares its UpgradeCode with the 32-bit MSI, so it replaces a 32-bit copy in `Program Files (x86)`. The 32-bit line ended at 6.6.x, so 32-bit Windows has no fixed build (exit `2`).

- **Machine-wide copy** (`C:\Program Files\Zoom\bin`, Tenable's usual path): `msiexec /i … /qn /norestart` as SYSTEM. The install is deferred while a meeting is in progress (`CptHost.exe` running) unless `-ForceClose`. An open Zoom with no meeting is closed first and reopened for its user afterwards.
- **Broken machine-wide copy:** a Zoom Workplace MSI can still be registered after its program files are gone. On CSLT-217 on 2026-12-17 only sounds and license files were left in `bin`. Tenable reads that registration, so it keeps reporting the old version. The script counts such a registration as an old machine-wide copy. The upgrade has to uninstall the old MSI first. That fails with Error 1714 / System Error 1612 when the old copy's `Zoom.exe` or its cached MSI in `C:\Windows\Installer` is missing. So before upgrading, the script repairs the old copy (`msiexec /fvomus`) using that build's own MSI from `cdn.zoom.us/prod/<major.minor.patch.build>/`. The registration has no patch number, so the script tries patches 0–15, starting with any version found in the registered package name. Windows accepts the file only under the name it registered (for example `359321-ZoomInstallerFull_7.0.5.38856_x64.msi`) and only if its product and package codes match. If no matching MSI is found or the repair fails, the script skips the upgrade and exits `1`.
  - **Manual equivalent:**
    1. Download the old build's MSI.
    2. Save it under the registered `PackageName`, read from `HKLM\SOFTWARE\Classes\Installer\Products\<packed product code>\SourceList`.
    3. Run `msiexec /fvomus <that file> /qn`.
    4. Install the new MSI.
- **Per-user copy** (`C:\Users\<user>\AppData\Roaming\Zoom\bin`): SYSTEM cannot upgrade it, and Zoom updates it itself when the user opens Zoom. Once the machine-wide copy is verified current, an older per-user copy that is not running is removed. The script deletes its `bin` folder and the `ZoomUMX` Add/Remove entry, and keeps the user's data. With no machine-wide copy, per-user copies are only reported, unless `-InstallMachineWide`.

Exit codes:
- `0`: every copy is current, or Zoom is not installed.
- `3010`: updated; reboot to finish.
- `2`: a copy is still old. The cause is a meeting in progress, a per-user copy that is running or kept, 32-bit Windows, or a staged MSI used while the latest version could not be confirmed online. Re-run to confirm.
- `1`: no usable installer, msiexec failed, or a broken old copy could not be repaired.

EC success codes: `0,3010`. Logs: `C:\Logs\CompoSecure\Zoom_<timestamp>.log`, plus `Zoom_<timestamp>_msiexec.log` beside it.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-ForceClose` | switch | off | Close Zoom even during a meeting. Ends the meeting. |
| `-KeepUserCopies` | switch | off | Report older per-user copies instead of removing them. |
| `-InstallMachineWide` | switch | off | On a machine with only per-user copies, install the machine-wide copy (then remove the older per-user copies). |
| `-DryRun` | switch | off | Inventory and report what would be done; change nothing. |

## Remove-3DViewer.ps1
Removes the Microsoft 3D Viewer Store app.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-CleanOrphanedProfiles` | switch | off | Remove on-disk profiles whose SID no longer resolves to an account (deleted users), then retry package removal. Only unloaded, non-special profiles are touched. |
| `-DryRun` | switch | off | Report what would be removed without removing anything. |

## Fix-InsecureServicePermissions.ps1
Tightens loose Everyone / Users / Domain Users / Authenticated Users ACLs on **discovered** service-executable directories (Nessus plugin 65057). Default run walks `HKLM:\SYSTEM\CurrentControlSet\Services`, skips Windows / Defender / WindowsApps, and only changes the folder that contains the `.exe` (e.g. swissQprint `...\mariadb-<ver>\bin`, not the vendor tree). Empty EC arguments = full discovery. Optional `-Service MariaDB` limits the run to that service (recommended first pass on OT / shop-floor hosts).

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-DryRun` | switch | off | Show current ACLs and what would change, without modifying anything. |
| `-Path` | string | `''` | Semicolon-separated extra directories to consider in addition to discovery. |
| `-Service` | string | `''` | Semicolon-separated service-name filter (registry / Win32 name, wildcards allowed). Empty = all non-protected services. |
| `-IncludeMicrosoft` | switch | off | Also consider services under Windows / Defender / WindowsApps (normally skipped). |

## Set-SpeculativeExecutionMitigation.ps1
Intel BHI speculative-execution mitigation (CVE-2022-0001, Nessus plugin 302873). Sets `FeatureSettingsOverrideMask` / `FeatureSettingsOverride` under `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management` to one of the scan's three accepted settings. Empty EC arguments = BHI only (`0x00800000`, mask `0x3`). An existing accepted value is left alone. An existing value that only lacks the BHI bit is merged (`0x48` -> `0x00800048`). Any other existing value is held (exit 2), because it may deliberately disable a mitigation. Takes effect at boot: exits 3010 after a change, and keeps returning 3010 until the host has rebooted. EC success codes: `0,3010`.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-Combined` | switch | off | Write `0x00800048` (Tenable Recommended Settings 3: BHI + combined mitigations, Hyper-Threading on). |
| `-CombinedDisableHT` | switch | off | Write `0x00802048` (Recommended Settings 2: also disables Hyper-Threading; costs CPU throughput). |
| `-Force` | switch | off | Overwrite an existing value that is not an accepted setting. |
| `-DryRun` | switch | off | Log the plan, write nothing. |

## Get-DotNetDependencyReferences.ps1
Read-only: lists MSI dependency providers holding references on old .NET versions.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-VersionMatch` | string | `10.0.3` | Version string to match in provider key names. |

## Get-DotNetArtifactInventory.ps1
Read-only: classifies where each .NET version exists (`LIVE` / `CACHE-ONLY` / `FILE-ONLY` / `REGISTERED-NO-PAYLOAD` / orphaned cache). Cross-references `dotnet --list-runtimes`, `shared\` folders, `host\fxr`, ARP, Package Cache, **SWID tags** and **host binary file versions**. `FILE-ONLY` is the CSLT-020 state: no runtime folder and no cached installer, but a SWID tag or `dotnet.exe`/`hostfxr.dll` file version still reports the version to plugin 172179. Run this first when an SEoL finding will not clear. **No arguments.**

## Get-VisualStudioInstallerLogs.ps1
Read-only: dumps the tail of recent Visual Studio installer logs. **No arguments.**

## Update-ClaudeCode.ps1
Remediates per-user Claude Code installs (plugin 322792 / CVE-2026-54316). Because Claude Code lives under the user's own profile, SYSTEM cannot update it directly; the default mode stages the update into that user's `RunOnce` so it runs as them at next logon.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-TargetVersion` | string | `2.1.163` | Minimum acceptable version (the fix for CVE-2026-54316). |
| `-RemoveClaudeCode` | switch | off | Remove the per-user install(s) outright instead of staging an update. Immediate and verifiable, but destructive to that user's tool. |
| `-NotifyUser` | switch | off | Also send a console message to any logged-on user so the next-logon update isn't a surprise. |
| `-DryRun` | switch | off | Report every install found and the intended action without changing anything. |

## Detect-CursorClaudeCodeIOC.ps1
Check, and optional removal, for the malicious Anthropic.claude-code 2.1.312 / 2.1.313 extension from the Cursor marketplace (Cursor security notice, Oct 29, 2026). Read-only by default. Scans every user profile, not SYSTEM's `$HOME`. It reports **IMPACTED** (the svc-telemetry key, smt/stk payload files, a SysMon task or Startup script that runs them, a tunnel process or connection to 134.209.82.225, or the malicious `extension.js`), **EXPOSED** (the affected version was installed but no backdoor artifact was found; detected from the extension folder, `extensions.json`, `.obsolete`, Cursor's VSIX cache or Cursor logs, because auto-update deletes the old folder) or **REVIEW** (a SysMon task with no payload reference, or a location it could not read).

`-Remediate` removes what the vendor's `remediate-windows.ps1` removes, plus the gaps that script leaves:
- `administrators_authorized_keys`
- `C:\Windows\Temp\.stk_*`
- payload tasks in any task folder
- the cached malicious VSIX

It copies each removed file, and each `authorized_keys` before editing, to `C:\Logs\CompoSecure\CursorClaudeCodeIOC_Quarantine_<stamp>` (SYSTEM and Administrators only). It then re-scans and grades on the second scan. REVIEW items and EXPOSED log traces are never removed.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-Remediate` | switch | off | Remove IMPACTED items (and the cached malicious VSIX), then re-scan. |
| `-ForceCloseEditors` | switch | off | With `-Remediate`: close Cursor / VS Code (every instance on the machine) when a tampered extension folder must be deleted. Unsaved work can be lost. Without it a locked folder makes the run INCOMPLETE. |
| `-DisableSshd` | switch | off | With `-Remediate`: stop the OpenSSH Server service and set it to Disabled. Leave off on hosts that use sshd on purpose. |

Exit codes:
- `0`: clean.
- `2`: needs attention. Detect mode found something, `-Remediate` removed a backdoor (rotate credentials), or only EXPOSED / REVIEW items exist.
- `3`: `-Remediate` ran, but IMPACTED items remain.
- `1`: could not run.

## Get-AppxBundleContents.ps1
Read-only: reports which version(s) an `.msixbundle`/`.msix` actually contains, so a staged installer can be verified before or after provisioning. Note the bundle's own Identity version is *not* the app version.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-BundlePath` | string | `''` | Path to the `.msixbundle`/`.msix` to inspect. If empty, searches beside the script then `C:\` for `Microsoft.DesktopAppInstaller*.msixbundle`. |
| `-TargetVersion` | string | `1.29.280` | Version the contained application packages are judged against (the fix for plugin 334617 / CVE-2026-68821). |
| `-ExpectedName` | string | `Microsoft.DesktopAppInstaller` | Package Identity name to sanity-check, so a completely wrong artifact is called out. |

## Repair-ZscalerAgent.ps1
Diagnoses and applies bounded remediation (start/restart the critical services only) for a Zscaler Client Connector that has stopped checking in. Emits exactly one machine-parseable line to stdout for fleet aggregation, plus a full evidence log per run.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-Format` | string (`Kv`/`Csv`/`Json`) | `Kv` | Output shape for the single result line. |
| `-IncludeHeader` | switch | off | Emit a CSV header row before the data row (ignored for Kv/Json). Leave off for fleet runs — add the header once at the collector. |
| `-ServiceWaitSeconds` | int | `45` | Seconds to wait for a service to reach `Running` after a start/restart. |
| `-CheckInStaleMinutes` | int | `60` | Minutes of ZCC log inactivity after which check-in is treated as STALE. |
| `-TextFieldMaxLength` | int | `160` | Truncation ceiling for free-text fields, so one chatty host cannot blow up a fleet report row. |

## windows/superseded/Repair-NessusAgentOrphanInstall.ps1
Superseded by `NessusAgent_CleanReinstall.ps1`. Retained for reference.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `-MsiPath` | string | `''` | Path to the Nessus Agent MSI. If empty, searches beside the script, then `C:\NessusAgent-11.2.0-x64.msi`. |

---

# macOS (`macos/`)

> Reminder: Mosyle passes no environment variables. For Mosyle deployment, set values in the script's `CONFIG`/constant block. Environment variables and positional arguments below apply to local/terminal runs.

## set-nessus-agent-link.sh
Relinks the Nessus Agent with per-host group preservation. Configuration is via **in-script constants** (edit before deploying — not environment-overridable as written).

| Constant | Default | Description |
|----------|---------|-------------|
| `LINK_KEY` | embedded CompoSecure key | Tenable linking key. |
| `LINK_HOST` | `sensor.cloud.tenable.com` | Tenable manager host. |
| `FALLBACK_GROUPS` | `''` | Groups for a host not matched by the prefix map. If empty, such a host is skipped (exit 2) rather than linked with no group. |

## get-nessus-agent-version.sh
Read-only. Reports every Nessus Agent version the Mac can self-report (running binaries, `pkgutil` receipts, bundle plists, leftover trees) and names whichever source disagrees. Written for CSPRIM-08 (plugin 326953 / TNS-2026-18), where the finding said 11.2.0 at `/Library/NessusAgent` while Sensors > Agents showed 11.2.3. Reads **environment variables**, with an in-script `CFG_*` block for Mosyle. Changes nothing.

| Environment variable | CONFIG default | Description |
|----------------------|----------------|-------------|
| `FIXED_VERSION` | `CFG_FIXED_VERSION="11.2.1"` | Version floor each source is judged against. |
| `AGENT_ROOT` | `CFG_AGENT_ROOT="/Library/NessusAgent"` | Agent install root. |
| `DEEP_SCAN` | `CFG_DEEP_SCAN="0"` | Set `1` to also search `/Applications`, `/opt` and `/usr/local` for stray agent binaries (slower). |

Exit codes: `0` PATCHED (every source current — a finding is stale Tenable-side data) / `1` VULNERABLE (running binary below the floor) / `2` STALE_METADATA (binaries current, another source still reports old) / `3` NOT_INSTALLED. The last line is machine-parseable: `NESSUS_AGENT_VERSION|host=..|running=..|floor=..|verdict=..|stale_sources=..`.

## repair-nessus-agent.sh
Checks agent state and fixes only what is broken. Reads **environment variables** (usable from a terminal).

| Environment variable | Default | Description |
|----------------------|---------|-------------|
| `LINK_KEY` | embedded CompoSecure key | Tenable linking key. |
| `LINK_HOST` | `sensor.cloud.tenable.com` | Tenable manager host. |
| `LINK_GROUPS` | `''` | Override group resolution with an explicit group set. If empty, resolved from the prefix map. |
| `FORCE_RELINK` | `0` | Set `1` to unlink and relink even if the agent reports healthy. |
| `RESET_TENABLE_TAG` | `0` | Set `1` to recover from an HTTP 409 duplicate-identity link rejection by deleting `/private/etc/tenable_tag` (agent regenerates one) and retrying the link. Off by default: the host then links as a **new** agent and the stale record stays in Tenable holding a license seat until a human deletes it (Sensors > Agents). Without this, a 409 exits 2 with the diagnosis. |

## update-adobe-rum.sh
Generic Adobe updater via Remote Update Manager. Reads **environment variables**, with in-script `CFG_*` defaults for Mosyle (which cannot pass env at deploy). A terminal-set variable wins over `CFG_*`. Only one copy runs at a time: a second copy started while the first is still running logs the first copy's pid and command line and exits `2` without calling RUM. The lock is `/var/run/composecure-adobe-rum.lock`, and a lock left by a killed run is taken over. When the script defers to a live RemoteUpdateManager, it logs which process started it. When RUM fails, only RemoteUpdateManager.log lines from the current run are printed, so the version diff and RESULT fit in Mosyle's output; step [7] also lists what RUM offered.

| Environment variable | Default | Description |
|----------------------|---------|-------------|
| `TARGETS` | `''` | Semicolon-separated `NamePattern=MinVersion` pairs; any listed app still below its minimum makes the run fail (exit 1). |
| `SAP_CODES` | `''` (unfiltered) | Comma-separated SAP codes to target specific Adobe products (e.g. `PHSP,ILST`). Falls back to unfiltered unless `NO_FALLBACK=1`. |
| `FORCE_CLOSE` | `CFG_FORCE_CLOSE="0"` | Set `1` to quit running Adobe apps instead of aborting (exit 2). |
| `KILL_STALE_RUM` | `CFG_KILL_STALE_RUM="1"` | Set `1` (default) to SIGTERM/SIGKILL a live `RemoteUpdateManager` that is still running after `WAIT_FOR_RUM_SECONDS` **and** whose `ps` elapsed age is `>= STALE_RUM_SECONDS`. Younger processes are treated as concurrent jobs and deferred (exit 2). `DRY_RUN=1` never kills. A lock with **no** process still requires a reboot. |
| `WAIT_FOR_RUM_SECONDS` | `CFG_WAIT_FOR_RUM_SECONDS="120"` | Seconds to wait for an already-running RUM to exit before considering a kill. |
| `STALE_RUM_SECONDS` | `CFG_STALE_RUM_SECONDS="600"` | Minimum `ps etime` (seconds) before a live RUM is treated as hung. Default 10 minutes so a just-started Mosyle/manual download is not killed. |
| `NO_FALLBACK` | `CFG_NO_FALLBACK="0"` | Set `1` to not retry unfiltered when a targeted call fails. |
| `DRY_RUN` | `CFG_DRY_RUN="0"` | Set `1` to inventory + run `RUM --action=list` only; install nothing. |
| `IGNORE_HELPERS` | `CFG_IGNORE_HELPERS="1"` | Set `0` to treat Adobe background helper/XPC processes as blockers (strict behavior). |

On a Mac with only Acrobat/Reader installed, RUM's `No new updates are available` with Return Code (2) is treated as nothing offered (`END (nothing offered)`, exit 2), not a failure. Its `Failed to initialize the HDPIM module` log lines are expected there. When a Creative Cloud app is installed, the same HDPIM failure is reported as the blocker. For Bridge (plugin 331360): `TARGETS="Bridge 2026=16.0.6;Bridge 2025=15.1.7"`.

## remediate-ruby-gem.sh
Generic vulnerable-gem remediator. A stock Mosyle paste needs **no edits**: it runs rexml, net-imap and webrick in one go. Precedence: **positional args > environment variables > in-script `CONFIG` block**.

| Positional | Environment | CONFIG default | Description |
|-----------|-------------|----------------|-------------|
| — | `GEMS` | `CFG_GEMS="rexml net-imap=branch webrick"` | Gems to remediate, one run each. Entry = `NAME` or `NAME=SPEC`. SPEC `latest` (default) = newest release from rubygems.org; `branch` = newest release of each major.minor line; anything else = explicit THRESHOLDS. Overall exit is the worst per-gem result (1 > 2 > 0). |
| `$1` | `GEM` | — | Single gem; overrides `GEMS`. |
| `$2` | `THRESHOLDS` | `latest` | `latest`, `branch`, a single minimum (`3.4.2`), or per-branch `prefix:minimum` pairs (`0.4:0.4.24;0.5:0.5.15;0.6:0.6.4.1`). An explicit floor is strict: copies below it that the script cannot change (default gems, current portable-ruby, current formula keg) exit 2. With `latest`/`branch` they are listed `OUTDATED` and do not fail the run. |
| `$3` | `PLUGIN` | — | Plugin ID, for the log only. |
| — | `SYSTEM_RUBY` | `CFG_SYSTEM_RUBY="1"` | When macOS system Ruby has an outdated **non-default** spec in `/Library/Ruby/Gems/<abi>`, install the patched release there with `/usr/bin/gem install --install-dir /Library/Ruby/Gems/<abi>` as root, so the old copy can be removed. Without `--install-dir`, recent macOS points root's gem at the SIP-protected `Ruby.framework` gem dir (`Gem::FilePermissionError`, CSPRMB-14-A). `0` = report only (exit 2). Default gems are never deleted. |
| — | `NO_INSTALL` | `CFG_NO_INSTALL="0"` | Set `1` to clean up only; never install a patched gem. |
| — | `DRY_RUN` | `CFG_DRY_RUN="0"` | Set `1` to report only, delete nothing. |
| — | `PURGE_SPEC_CACHE` | `CFG_PURGE_SPEC_CACHE="1"` | RubyGems' remote spec cache (`~/.gem/specs/<source>/quick/Marshal.4.8/*.gemspec`) is never counted as an installed copy. With `1`, its entries below the floor are deleted (`gem` refetches them on demand); `0` leaves them. |

Every `gem` call and the rubygems.org version lookup get a CA bundle exported from `/Library/Keychains/System.keychain` and `SystemRootCertificates.keychain` (`SSL_CERT_FILE` / `--cacert`), because Ruby's OpenSSL ignores the keychain and Zscaler re-signs rubygems.org. "TLS inspection rejected the fetch" is logged only when certificate errors actually stopped `gem install`; when they are printed but the gem still installs, the log says they did not stop it. `brew upgrade` runs only for a formula that vendors an outdated copy and that `brew outdated` reports as outdated. Brew lock errors ("Another `brew update` process is already running") are retried 4 times with a growing wait (30 s, 60 s, 90 s).

Examples (terminal): `./remediate-ruby-gem.sh` (all defaults) · `./remediate-ruby-gem.sh rexml` (latest) · `./remediate-ruby-gem.sh net-imap "0.4:0.4.24;0.5:0.5.15;0.6:0.6.4.1" 321503` (fixed floors)

`latest`/`branch` need rubygems.org; if it cannot be read the gem exits 1 and nothing changes. `branch` cannot tell an end-of-life line from a maintained one (net-imap 0.3.10 is the newest 0.3.x but is not a fix for 321503); use explicit floors when an advisory lists only some branches.

Cleanup is gated on a patched sibling in the **same Ruby tree and ABI** (`gem install` writes only to the current Ruby). A Homebrew gem dir whose ABI no longer has any `Cellar/ruby*` keg (e.g. `lib/ruby/gems/3.3.0` left behind after ruby moved to 4.0) is logged `ORPHAN` and its vulnerable spec removed: nothing can load it and no patched sibling can ever appear there (ARMB-09). A gem dir whose interpreter still exists is left alone (`KEEP`).

## remediate-python-certifi.sh
CVE-2026-144304 (certifi / pip trusting the emSign ECC Root CA - G3 hierarchy). Changes no Python. Builds a CA bundle from the System keychains without the distrusted roots (keeping the Zscaler root) and sets `[global] cert` in the site-wide `pip.conf`, which replaces pip's vendored certifi for pip before 24.2 and on Python below 3.10 (Apple's CLT / Xcode Python 3.9 with pip 21.2.4). Then reports, without changing, environments the config cannot cover. A stock Mosyle paste needs no edits.

| Environment | CONFIG default | Description |
|-------------|----------------|-------------|
| `DRY_RUN` | `CFG_DRY_RUN="0"` | `1` = show the bundle size and the new `pip.conf`, write nothing (exit 2). |
| `UNDO` | `CFG_UNDO="0"` | `1` = remove the `cert` line this script wrote (other keys and any other cert are kept) and delete the bundle. |
| `PIP_CONF` | `CFG_PIP_CONF="/Library/Application Support/pip/pip.conf"` | Site-wide pip config. Other settings are kept; a changed file is backed up as `pip.conf.bak.<timestamp>`. |
| `BUNDLE` | `CFG_BUNDLE="/Library/Application Support/CompoSecure/pip-ca-bundle.pem"` | CA bundle written (mode 644). |
| `DISTRUST_CNS` | `CFG_DISTRUST_CNS="emSign ECC Root CA - G3;AAA Certificate Services"` | Root CNs left out, `;`-separated. Drop `AAA Certificate Services` if an internal index chains to it. |
| `FIXED_PIP` | `CFG_FIXED_PIP="26.2.2"` | pip at or above this is reported `ok`. |
| `FIXED_CERTIFI` | `CFG_FIXED_CERTIFI="2026.10.19"` | Standalone certifi at or above this is reported `ok` (2026.10.18 also removed the unaffected emSign roots). |
| `SCAN_TIMEOUT` / `PIP_TIMEOUT` | `300` / `60` | Seconds for the environment scan and for `python3 -m pip config list`. |

Exit: `0` = config and bundle verified and nothing else found · `2` = in place, but an environment needs `pip>=26.2.2` (pip 24.2–26.2.1 on Python 3.10+, where truststore makes `cert` add CAs instead of replacing certifi — e.g. a venv or uv-managed Python), a standalone certifi needs `>=2026.10.19`, a per-user `pip.conf` sets its own `cert`, or no Zscaler root is in the System keychain · `1` = bundle or config not written or not verified (also when fewer than 50 certificates come out of the keychains). Each environment line shows its Python version and site-packages path; `UPGRADE` lines give that environment's own interpreter (`--break-system-packages` for a Homebrew prefix). A per-user site (`~/Library/Python/X.Y/lib/python/site-packages`, from `pip install --user`) is read as Python X.Y, and its line says which user to run as and which Python owns it: Homebrew's `pythonX.Y` (with `--break-system-packages`), the python.org framework, or Apple's `/usr/bin/python3` for the CLT / Xcode version, always with `--user`. Free-threaded `pythonX.Yt` folders are read as X.Y. A Homebrew `/opt/homebrew` or `/usr/local` `lib/pythonX.Y/site-packages` with no `bin/pythonX.Y` or `opt/python@X.Y` left is logged `ORPHAN` with the folder to delete, since no upgrade can reach it. An older `pip-*`/`certifi-*.dist-info` sitting next to the live one in the same site-packages (the package's `__init__.py` reports the newer version, which has its own `.dist-info`) is logged `STALE` with the `.dist-info` folder to delete: scanners read its metadata and pip upgrades never remove it. Apple's pip 21.2.4 is logged `apple` and stays reported by scanners by version; it needs an exception until Apple ships a fixed CLT / Xcode.

## update-claude-code.sh
Updates per-user Claude Code installs under `/Users/*/.local/bin/claude` (plugin 322792 / CVE-2026-54316). Runs `claude update` as each owning user via `sudo -u`, which works even when that user is not logged in. Reads **environment variables**, with an in-script `CONFIG` block for Mosyle.

| Environment variable | CONFIG default | Description |
|----------------------|----------------|-------------|
| `TARGET_VERSION` | `CFG_TARGET_VERSION="2.1.163"` | Minimum acceptable version. |
| `ONLY_USER` | `CFG_ONLY_USER=""` | Restrict to a single account; empty means every user with an install. |
| `DRY_RUN` | `CFG_DRY_RUN="0"` | Set `1` to report only and change nothing. |

## update-golang.sh
Updates Go (official tree + Homebrew; per-user managers report-only). Each install stays on its current **N.M** line and is raised to the latest **stable** patch for that line from `https://go.dev/dl/?mode=json&include=all` (plugin 327411: 1.25.x stays 1.25.x). Unversioned Homebrew `go` is not `brew upgrade`d (it would jump minors). Reads **environment variables**, with an in-script `CONFIG` block for Mosyle.

| Environment variable | CONFIG default | Description |
|----------------------|----------------|-------------|
| `DRY_RUN` | `CFG_DRY_RUN="0"` | Set `1` to report only; change nothing. |
| `FORCE_CLOSE` | `CFG_FORCE_CLOSE="0"` | Set `1` to terminate running Go toolchain processes before swapping `/usr/local/go`. Default refuses to swap under a running compile. |
| `GO_DL_URL` | `CFG_GO_DL_URL` (`include=all` catalog) | Catalog URL. Override only for an internal mirror. |
| `GO_DL_JSON` | empty | Path to a cached catalog JSON (tests / air-gapped). When set to an existing file, the network fetch is skipped. |

## get-mac-reboot-reason.sh
Read-only diagnostic explaining the last restart. Reads one **environment variable**.

| Environment variable | Default | Description |
|----------------------|---------|-------------|
| `LOOKBACK_DAYS` | `30` | How many days back to search logs / panic reports (also the fallback window when the boot epoch cannot be parsed). |

## mac-update-force-after-1day.sh
Notifies of pending macOS updates and force-installs after a grace period. Configuration is via **in-script constants** (edit before deploying).

| Constant | Default | Description |
|----------|---------|-------------|
| `DEFER_SECONDS` | `86400` (24h) | Grace period a pending update may be deferred before it is force-installed. |
| `GRACE_SECONDS` | `300` (5 min) | On-screen warning window before the forced install starts. |
| `DRY_RUN` | `false` | Set `true` to log every action but never actually install/reboot. |
| `STATE_FILE` | `/var/db/.cs_update_first_seen` | Where the first-seen timestamp is recorded. |

## mac-update-notify.sh
Prompts the logged-in user to install pending macOS updates. **No arguments.**

## update-intellij.sh
Updates JetBrains IntelliJ IDEA for macOS (Tenable plugin 362589 "IntelliJ IDEA < 2026.2.3 Remote Code Execution", CVE-2026-100256, csmb-060; earlier 312365; and later advisories of the same shape: raise `MIN_VERSION`). **No pinned version:** each copy moves to the newest release of its own line (2026.2.0.1 → 2026.2.6 on 2026-12-08), read from JetBrains' releases API, `https://data.services.jetbrains.com/products/releases?code=IIU&type=release&latest=true&majorVersion=<line>`. Staying on the line keeps a perpetual fallback license valid, because those licenses cover only versions released before a date. If the line has no release ≥ `MIN_VERSION`, the copy moves to the newest release of all (`ALLOW_NEW_LINE=1`) or is reported (exit 2). v3 pinned `TARGET_VERSION=2026.1.1`, so on csmb-060's 2026.2.0.1 it logged "Already at or above" and exited 0 while the finding stayed open. Since 2025.3 Community and Ultimate ship as a single "IntelliJ IDEA" (`idea-<version>.dmg`, bundle ID `com.jetbrains.intellij`). An `IntelliJ IDEA CE.app` is reported, not replaced, as are Toolbox symlinks and other copies Spotlight finds. The script updates `/Applications/IntelliJ IDEA.app` and per-user `~/Applications` copies. A running IDE is quit first, as in v3, but more gently. It is asked to quit as the console user, then sent TERM (IntelliJ saves and exits on TERM), and only then KILL, waiting `QUIT_TIMEOUT` after each step. A copy that is already ≥ `MIN_VERSION` is never closed; its newer patch waits for a run while the IDE is closed. Before downloading, the script checks for free disk of about four times the DMG size. The DMG must match the API's size and its `.sha256` file and mount read-only. Its `IntelliJ IDEA.app` must have the expected bundle ID and version, meet its `LSMinimumSystemVersion`, pass `codesign --verify --deep --strict`, and be signed with a Developer ID Application certificate for JetBrains' team ID `2ZEFAR8TH3`. Each copy is copied beside the old one, keeps its owner, and is swapped in; the old app is put back if the swap fails. Reads **environment variables**, with an in-script `CONFIG` block for Mosyle. Exit `0` = current or not installed, `2` = deferred / dry run / no fixed release on the line with `ALLOW_NEW_LINE=0` / copy left old, `1` = API, disk space, download, checksum, DMG or signature check failed (nothing changed).

| Environment variable | CONFIG default | Description |
|----------------------|----------------|-------------|
| `DRY_RUN` | `CFG_DRY_RUN="0"` | Set `1` to report each copy's target and change nothing (exit 2). |
| `MIN_VERSION` | `CFG_MIN_VERSION="2026.2.3"` | The finding's fixed version. Decides whether a line has a fixed release and whether a running IDE may be closed. |
| `ALLOW_NEW_LINE` | `CFG_ALLOW_NEW_LINE="1"` | Move a copy whose line has nothing ≥ `MIN_VERSION` to the newest line. `0` = report it (exit 2); use when perpetual fallback licenses may not cover a newer line. |
| `FORCE_CLOSE` | `CFG_FORCE_CLOSE="1"` | Quit a running IDE that is below `MIN_VERSION` (quit request, TERM, then KILL). `0` = defer that copy (exit 2). |
| `QUIT_TIMEOUT` | `CFG_QUIT_TIMEOUT="45"` | Seconds to wait after the quit request, and again after TERM. |
| `UPDATE_USER_COPIES` | `CFG_UPDATE_USER_COPIES="1"` | Update older `~/Applications/IntelliJ IDEA.app` copies in place. `0` = report them (exit 2). |
| `API_URL` | `CFG_API_URL="https://data.services.jetbrains.com/products/releases?code=IIU&type=release&latest=true"` | JetBrains releases API; `&majorVersion=<line>` is appended. |
| `DOWNLOAD_TIMEOUT` / `COPY_TIMEOUT` | `2400` / `900` | Wall-clock limits in seconds for the download (about 1.5 GB) and for copying the app into place. |

## update-homebrew.sh
Weekly Homebrew maintenance: `brew update`, upgrade every outdated formula and cask, then `brew cleanup` to remove superseded `Cellar/<formula>/<version>` kegs and old portable-ruby trees (the leftovers Tenable keeps reporting after an upgrade). Then keeps the gems bundled with Homebrew Ruby (net-imap, rexml) current and deletes their stale copies, which brew never touches. Maintains both `/opt/homebrew` and an Intel `/usr/local` prefix (under Rosetta). brew runs as the owner of each prefix. Casks upgrade one at a time and failures are named with a reason. Reads **environment variables**, with an in-script `CONFIG` block for Mosyle. First it checks that github.com, formulae.brew.sh and ghcr.io answer, waiting up to `NETWORK_WAIT` for them. Then it accepts an unaccepted Xcode license and installs a pending Command Line Tools update. Time limits count awake time only and stop the whole process tree; a step that fails on a network error is retried once. stdout is a digest kept under `OUTPUT_LIMIT` so the SUMMARY reaches Mosyle; brew's full output is in `/var/log/composecure/homebrew_update.log` and the per-step logs. The SUMMARY lists:
- failed steps and their errors;
- steps that never ran because of the time limit or budget;
- formulae that are installed but not linked, with the file in the way;
- untrusted taps that something is installed from (brew silently ignores those formulae and casks), with the exact `brew trust` commands. Untrusted taps with nothing installed from them are only a Note;
- for casks that failed for want of sudo, the `CFG_CASK_SUDO="..."` line that would let them upgrade.

Exit `0` = all current. `2` = something is still outdated (failed, pinned or skipped) or a step failed or timed out. `1` = a prefix could not be maintained, or there was no network (OFFLINE).

| Environment variable | CONFIG default | Description |
|----------------------|----------------|-------------|
| `DRY_RUN` | `CFG_DRY_RUN="0"` | Set `1` to list what is outdated and change nothing. |
| `GREEDY` | `CFG_GREEDY="0"` | Set `1` to also upgrade casks that auto-update themselves (Chrome, Slack, Zoom...). Off by default: those apps keep themselves current and rarely appear in Tenable. |
| `CASK_SUDO` | `CFG_CASK_SUDO="0"` | Set `1` to give the brew user passwordless sudo for the duration of the cask step (a `/etc/sudoers.d` drop-in, validated with `visudo`, removed on exit and at the start of the next run). Or set a space-separated list of casks (`"temurin@21 docker-desktop"`) to grant it only while those casks upgrade. Without it, casks with a `.pkg` installer fail and are listed as "needs sudo". |
| `SKIP_KNOWN_SUDO_CASKS` | `CFG_SKIP_KNOWN_SUDO_CASKS="1"` | A cask that failed with "needs sudo" on the last run, is still at the same installed version and is still not covered by `CASK_SUDO` is listed as failed without being downloaded again (`/var/log/composecure/casks_needing_sudo`; delete it to retry every cask). `0` = try it every run. |
| `AUTOREMOVE` | `CFG_AUTOREMOVE="0"` | Set `1` to run `brew autoremove` (uninstall dependencies nothing needs any more). While `0`, `brew cleanup` is also run with `HOMEBREW_NO_AUTOREMOVE=1`, because cleanup autoremoves by default. |
| `SKIP_FORMULAE` | `CFG_SKIP_FORMULAE=""` | Space-separated formulae to leave alone. Reported as still outdated. |
| `SKIP_CASKS` | `CFG_SKIP_CASKS=""` | Space-separated casks to leave alone. Reported as still outdated. |
| `BREW_TIMEOUT` | `CFG_BREW_TIMEOUT="3600"` | Limit in seconds for `update`, the formula upgrade and `cleanup`. Once one hits it, the remaining steps are skipped. `0` = no limit. |
| `CASK_TIMEOUT` | `CFG_CASK_TIMEOUT="900"` | Limit in seconds per cask. A slow cask fails alone and the rest still run. |
| `RUN_BUDGET` | `CFG_RUN_BUDGET="6600"` | Budget in seconds of awake time for the whole run (time the Mac spends asleep, per `kern.sleeptime` / `kern.waketime`, is not counted; the same applies to `BREW_TIMEOUT` and `CASK_TIMEOUT`). Each step's limit is capped to what is left; once it is used up the remaining steps are listed as "not run" and the summary is still written. `0` = no budget. |
| `KEEP_AWAKE` | `CFG_KEEP_AWAKE="1"` | Hold `caffeinate -i -s` while the job runs so the Mac does not idle-sleep mid-run. The display can still sleep, and closing the lid still sleeps the Mac. `0` = don't. |
| `NETWORK_WAIT` | `CFG_NETWORK_WAIT="600"` | When github.com, formulae.brew.sh and ghcr.io all fail to answer at the start, wait up to this many awake seconds for them, and for at least `NETWORK_WAIT / 30` probe rounds 30 seconds apart (Power Nap can sleep the Mac between probes without the awake clock seeing it). If none answer, the run stops with `RESULT: OFFLINE` (exit `1`) and changes nothing. If only some fail, the run continues and lists them under Problems. |
| `OUTPUT_LIMIT` | `CFG_OUTPUT_LIMIT="7000"` | Bytes of stdout. Mosyle shows only the first ~9 KB. Step lines stop at 3/5 of the limit and the SUMMARY may use the rest; the RESULT and END lines always print. Everything is also in `homebrew_update.log`. `0` = no limit. |
| `ACCEPT_XCODE_LICENSE` | `CFG_ACCEPT_XCODE_LICENSE="1"` | When full Xcode is the selected developer dir and its license is not accepted (every brew command fails), run `xcodebuild -license accept` as root. `0` = report only. |
| `UPDATE_CLT` | `CFG_UPDATE_CLT="1"` | When the Command Line Tools are installed and `softwareupdate --list` offers a newer "Command Line Tools for Xcode" label, install it before brew runs. `0` = report only. |
| `REPAIR_CASKS` | `CFG_REPAIR_CASKS="1"` | A cask that fails with "App source ... is not there" is force-uninstalled and installed again. `0` = report only. |
| `RUBY_GEMS` | `CFG_RUBY_GEMS="net-imap:branch rexml:latest"` | Gems bundled with Homebrew Ruby to keep current (step 5b). For each Homebrew Ruby (`opt/ruby`, `opt/ruby@*`; aliases such as `ruby@4` that point at the same keg are done once): `gem install` the newest release, then delete older copies wherever that Ruby loads from (its Cellar keg and `lib/ruby/gems/<abi>`), and delete copies in `lib/ruby/gems/<abi>` dirs whose Ruby is gone. `:branch` keeps the newest of each installed major.minor (net-imap backports fixes); `:latest` keeps only the newest. Default gems (`specifications/default`) and macOS system Ruby are never deleted. Needs no fixed-version list. Gem dirs inside the prefix are chowned back to the brew user first (root-owned files cause `Gem::FilePermissionError`). A Ruby whose `gem` reports no gem dir for its own ABI is skipped and listed as a problem. Empty = skip. |

## update-nodejs.sh
Updates Node.js across Homebrew / official pkg (per-user managers report-only). **No runtime arguments and no pinned target version.** Installed Homebrew `node` / `node@N` formulae are `brew upgrade`d to the current formula. An official `/usr/local` pkg is raised to the latest stable release of its installed major from `https://nodejs.org/dist/index.json` (a test can point `NODE_DIST_JSON` at a cached index). Brew's download bar and the new/deleted formula and cask catalogs are omitted from the log.

## update-powershell.sh
Updates PowerShell to the fixed version. **No arguments** (self-escalates via `sudo`; target is the in-script constant `FIXED_VERSION`).

## repair-zscaler-agent.sh
Diagnoses and applies bounded remediation (`launchctl kickstart -k` on an already-loaded, non-running/stale daemon only) for a Zscaler Client Connector that has stopped checking in. Emits one machine-parseable line in the same schema as `Repair-ZscalerAgent.ps1`, plus a full evidence log per run under `/var/log/composecure`. Reads **environment variables**, with an in-script `CONFIG` block for Mosyle.

| Environment variable | CONFIG default | Description |
|----------------------|----------------|-------------|
| `CHECKIN_STALE_MINUTES` | `CFG_CHECKIN_STALE_MINUTES="60"` | Minutes of log inactivity after which check-in is treated as STALE. |
| `DRY_RUN` | `CFG_DRY_RUN="0"` | Set `1` to report only; kickstart nothing. |

## update-office-macos.sh
Updates App Store-installed Microsoft Office (Word/Excel/PowerPoint/Outlook/OneNote) via `mas`, quitting and updating only apps the App Store itself currently reports as outdated — no hardcoded target version. Takes **command-line flags** (Mosyle-compatible; no environment variables or `CONFIG` block).

| Flag | Description |
|------|-------------|
| `--dry-run` | Report which apps `mas outdated` currently flags; change nothing beyond ensuring `mas` itself is installed (a detection dependency, not an Office change). |
| `--accurate` | Pass `--accurate` through to `mas outdated`/`mas upgrade` for a slower, more precise check (may prompt for App Store sign-in). |

## update-zoom.sh
Updates Zoom Workplace to the release Zoom currently ships (Tenable ZSB advisories such as plugins 334489 / 334491). **No pinned version:** the target is read from where `https://zoom.us/client/latest/ZoomInstallerIT.pkg` redirects (`cdn.zoom.us/prod/<N.N.N.build>/...`). Inventories `/Applications/zoom.us.app` and per-user `~/Applications/zoom.us.app` copies, and exits 0 without downloading when everything is current. Defers while a meeting is in progress (`CptHost` / `aomhost` running). If Zoom is open with no meeting, it is quit (AppleScript as the console user, then TERM) just before the install and reopened afterwards: Zoom's own preinstall will not update a running Zoom 6.6+ from the command line. It copies the package to `/Applications/.zoomusUpdateUseOnly` and exits 1 ("An error occurred while running scripts from the package", CSPRMB-15-A). When verification fails, `/Library/Logs/zoomusinstall.log` is copied into the run log and the cause is named. Checks the package is signed with a Developer ID Installer certificate for Zoom's Apple team ID `BJ4HAAB9B3` (the team ID, not the company name, which changed to "Zoom Communications, Inc."; the signer is logged either way), installs with a time limit, and re-reads the app version before claiming success. Older per-user copies are removed only after the machine-wide copy is verified. Reads **environment variables**, with an in-script `CONFIG` block for Mosyle. Exit `0` = current or not installed, `2` = deferred / not verified / per-user copy left, `1` = latest version, download or signature check failed.

| Environment variable | CONFIG default | Description |
|----------------------|----------------|-------------|
| `DRY_RUN` | `CFG_DRY_RUN="0"` | Set `1` to report what would be installed or removed and change nothing. |
| `FORCE_CLOSE` | `CFG_FORCE_CLOSE="0"` | Set `1` to install even during a meeting (Zoom is quit first, which drops the call). |
| `CLOSE_IDLE_ZOOM` | `CFG_CLOSE_IDLE_ZOOM="1"` | Quit an open Zoom that is not in a meeting, install, then reopen it. `0` = defer (exit 2) while Zoom is open. |
| `QUIT_TIMEOUT` | `CFG_QUIT_TIMEOUT="30"` | Seconds to wait for Zoom to exit after the quit request, and again after TERM. Still running = defer (exit 2). |
| `REMOVE_USER_COPIES` | `CFG_REMOVE_USER_COPIES="1"` | Remove older `~/Applications/zoom.us.app` copies that are not running, once the machine-wide copy is verified current. `0` = report them (exit 2). |
| `PKG_URL` | `CFG_PKG_URL="https://zoom.us/client/latest/ZoomInstallerIT.pkg"` | The "latest" URL the version and package come from. |
| `DOWNLOAD_TIMEOUT` / `INSTALL_TIMEOUT` | `900` / `900` | Wall-clock limits in seconds for the download and the installer. |

## update-wireshark.sh
Updates Wireshark for macOS to the latest release of its branch (Tenable plugin 349570 "Wireshark 4.6.x < 4.6.9", csmb-059, and later advisories of the same shape). **No pinned version:** the target comes from Wireshark's own Sparkle update feed, `https://www.wireshark.org/update/0/Wireshark/<installed>/macOS/<arm64|x86-64>/en-US/stable.xml`, which lists the newest release of each supported branch with its DMG URL, size, SHA-256 and minimum macOS. A copy stays on its branch (4.4 → 4.4.19 on Intel); a branch no longer in the feed moves to the newest release this macOS can run. Updates `/Applications/Wireshark.app` and per-user `~/Applications/Wireshark.app` copies; other copies Spotlight finds are reported (exit 2), not changed. Exits 0 without downloading when everything is current. A copy with Wireshark, dumpcap or tshark running from it is deferred (Wireshark asks before quitting, and an unsaved capture would be lost). The DMG must match the feed's size and SHA-256, mount read-only, hold `Wireshark.app` at the target version, pass `codesign --verify --deep --strict`, and be signed with a Developer ID Application certificate for Wireshark's team ID `7Z6EMTD2C6`. Each copy is replaced by copying the new app beside it and swapping, keeping the old owner; the old app is deleted only once the new one is in place. ChmodBPF and the "Add Wireshark to the system path" packages are left alone. Reads **environment variables**, with an in-script `CONFIG` block for Mosyle. Exit `0` = current or not installed, `2` = deferred / dry run / copy left old, `1` = feed, download, checksum, DMG or signature check failed (nothing changed).

| Environment variable | CONFIG default | Description |
|----------------------|----------------|-------------|
| `DRY_RUN` | `CFG_DRY_RUN="0"` | Set `1` to report the target and the copies that would be replaced; change nothing (exit 2). |
| `FORCE_CLOSE` | `CFG_FORCE_CLOSE="0"` | Set `1` to stop Wireshark / dumpcap / tshark running from an old copy (TERM, then KILL) and update it. Unsaved captures are lost. |
| `QUIT_TIMEOUT` | `CFG_QUIT_TIMEOUT="20"` | Seconds to wait after TERM before KILL when `FORCE_CLOSE=1`. |
| `UPDATE_USER_COPIES` | `CFG_UPDATE_USER_COPIES="1"` | Update older `~/Applications/Wireshark.app` copies in place. `0` = report them (exit 2). |
| `FEED_BASE` | `CFG_FEED_BASE="https://www.wireshark.org/update/0/Wireshark"` | Base of the update feed URL. |
| `DOWNLOAD_TIMEOUT` / `COPY_TIMEOUT` | `900` / `600` | Wall-clock limits in seconds for the download and for copying the app into place. |

## update-mongodb-compass.sh
Updates MongoDB Compass for macOS to the latest stable release (Tenable plugin 359480 "MongoDB Compass 1.44.0 < 1.49.12 Code Injection", CVE-2026-96750, csmb-033, and later advisories of the same shape). **No pinned version:** the target is the newest stable standard-edition DMG for this Mac's CPU (arm64 or x64) in MongoDB's download feed, `https://info-mongodb-com.s3.amazonaws.com/com-download-center/compass.json` (1.53.4 on 2026-12-03). Beta, Readonly and Isolated entries are ignored. Updates `/Applications/MongoDB Compass.app` and per-user `~/Applications/MongoDB Compass.app` copies. Other copies Spotlight finds, including the Readonly and Isolated editions, are reported (exit 2) and not changed. Exits 0 without downloading when everything is current. A copy with Compass or one of its helpers running is deferred, because quitting drops the user's open connections and shell sessions. The feed publishes no checksum, so the DMG is trusted through its contents: it must mount read-only and hold `MongoDB Compass.app` with bundle ID `com.mongodb.compass` at the target version. The app must also pass `codesign --verify --deep --strict` and be signed with a Developer ID Application certificate for MongoDB's team ID `4XWMY46275`. The feed's "macOS 11.0+" label is out of date: 1.53.4 needs macOS 13.0. So the app's own `LSMinimumSystemVersion` decides whether this Mac can run it, and an older macOS gets exit 2 with nothing changed. Each copy is replaced by copying the new app beside it and swapping, keeping the old owner; the old app is deleted only once the new one is in place. Reads **environment variables**, with an in-script `CONFIG` block for Mosyle. Exit `0` = current or not installed, `2` = deferred / dry run / macOS too old / copy left old, `1` = feed, download, DMG or signature check failed (nothing changed).

| Environment variable | CONFIG default | Description |
|----------------------|----------------|-------------|
| `DRY_RUN` | `CFG_DRY_RUN="0"` | Set `1` to report the target and the copies that would be replaced; change nothing (exit 2). |
| `FORCE_CLOSE` | `CFG_FORCE_CLOSE="0"` | Set `1` to stop Compass and its helpers running from an old copy (TERM, then KILL) and update it. Open connections are dropped. |
| `QUIT_TIMEOUT` | `CFG_QUIT_TIMEOUT="20"` | Seconds to wait after TERM before KILL when `FORCE_CLOSE=1`. |
| `UPDATE_USER_COPIES` | `CFG_UPDATE_USER_COPIES="1"` | Update older `~/Applications/MongoDB Compass.app` copies in place. `0` = report them (exit 2). |
| `FEED_URL` | `CFG_FEED_URL="https://info-mongodb-com.s3.amazonaws.com/com-download-center/compass.json"` | MongoDB's download feed. |
| `DOWNLOAD_TIMEOUT` / `COPY_TIMEOUT` | `900` / `600` | Wall-clock limits in seconds for the download and for copying the app into place. |

## update-docker-desktop.sh
Fixes Docker Desktop for Mac below a fixed version (Tenable plugin 374216 "Docker Desktop < 4.97.0 Multiple Vulnerabilities", CVE-2026-99999 and CVE-2026-114409, csmb-073, and later advisories of the same shape: raise `MIN_VERSION`). Tenable flags every `Docker.app` it finds, including the copy Docker's in-app updater stages in `~/Library/Application Support/com.docker.install/in_progress` and leaves behind when an update does not finish. That staging copy (4.80.0) was csmb-073's only finding. The script removes such a staging folder when its app is below `MIN_VERSION` or older than the installed app, nothing runs from it, and nothing in it was written in the last `STAGING_IDLE_MINUTES` (otherwise an update is in progress, exit 2). A newer staging copy, meaning a pending update, is kept. `MIN_VERSION` is a floor, not the target. A copy at or above it is left alone, because Docker's latest-DMG URL names no version and its Sparkle appcast serves a 4.99.0 bridge release instead of the newest. A copy below it gets whatever `https://desktop.docker.com/mac/main/<arm64|amd64>/Docker.dmg` serves (4.102.0 build 247973 on 2026-12-08). The download must match that folder's `checksums.txt` and mount read-only. Its `Docker.app` must have bundle ID `com.docker.docker` and a version ≥ `MIN_VERSION`. It must also meet its own `LSMinimumSystemVersion` (14.0), pass `codesign --verify --deep --strict`, and be signed with a Developer ID Application certificate for Docker's team ID `9BNSXJN65R`. `/Applications/Docker.app` is installed with Docker's own installer, `Docker.app/Contents/MacOS/install --accept-license --user=<console user, else the app's owner>`, which also updates the privileged helper. Older `~/Applications/Docker.app` copies are swapped in place, keeping their owner. Other copies Spotlight finds are reported (exit 2) and not changed. While Docker Desktop runs from an old copy, that copy is deferred, because quitting stops every container. Reads **environment variables**, with an in-script `CONFIG` block for Mosyle. Exit `0` = nothing this script handles is below `MIN_VERSION`, `2` = deferred / staging copy busy / dry run / macOS too old / installer failed / copy left old, `1` = checksum, download, DMG or signature check failed (nothing installed).

| Environment variable | CONFIG default | Description |
|----------------------|----------------|-------------|
| `DRY_RUN` | `CFG_DRY_RUN="0"` | Set `1` to report what would be removed or updated; change nothing (exit 2). |
| `MIN_VERSION` | `CFG_MIN_VERSION="4.97.0"` | The finding's fixed version. Copies below it are updated; staging copies below it are removed. |
| `FORCE_CLOSE` | `CFG_FORCE_CLOSE="0"` | Set `1` to stop Docker Desktop running from an old copy (TERM, then KILL) and update it. Every running container stops. |
| `QUIT_TIMEOUT` | `CFG_QUIT_TIMEOUT="30"` | Seconds to wait after TERM before KILL when `FORCE_CLOSE=1`. |
| `REMOVE_STAGING` | `CFG_REMOVE_STAGING="1"` | Remove stale updater staging folders. `0` = report them (exit 2). |
| `STAGING_IDLE_MINUTES` | `CFG_STAGING_IDLE_MINUTES="60"` | A staging folder written to more recently than this is left alone (exit 2). |
| `UPDATE_USER_COPIES` | `CFG_UPDATE_USER_COPIES="1"` | Update older `~/Applications/Docker.app` copies in place. `0` = report them (exit 2). |
| `DOWNLOAD_BASE` | `CFG_DOWNLOAD_BASE="https://desktop.docker.com/mac/main"` | Base of the DMG and `checksums.txt` URLs. |
| `DOWNLOAD_TIMEOUT` / `INSTALL_TIMEOUT` | `1800` / `900` | Wall-clock limits in seconds for the download and for the install. |

## update-parallels-desktop.sh
Updates Parallels Desktop for Mac past a fixed version (Tenable plugin 347968 "Parallels Desktop < 27.0.0 Local Privilege Escalation", CVE-2026-90894, armb-09, and later advisories of the same shape: raise `MIN_VERSION`). **No pinned build:** the target comes from Parallels' per-major update feeds, `https://update.parallels.com/desktop/v<major>/parallels/parallels_updates.xml`, which name the newest build of each major and its DMG (27.1.0-58756 on 2026-11-23). The installed major and every major up to `MAJOR_LOOKAHEAD` past `MIN_VERSION`'s are read. A 404 means there is no such major, and a feed that serves another major's version is skipped (v21 serves 20.2.1). Any other feed failure stops the run with nothing changed. If the installed major has a build ≥ `MIN_VERSION`, the app is updated within that major. Otherwise it moves to the newest major. **License:** a perpetual key for an older major does not activate a newer one, while a subscription does. The license is logged before and after the install with keys masked, and a major change is noted in the summary. Exits 0 without downloading when the app is current. Defers (exit 2) while Parallels Desktop is open or a VM is running. With `FORCE_CLOSE=1` it suspends each running VM as its owner (`prlctl suspend`) and quits the app; it never kills a VM, so a VM that will not suspend defers the run. A build that is already fixed but has a newer release waits with exit 0 while in use. The DMG must end in a UDIF trailer and mount read-only. Its `Parallels Desktop.app` must be the feed's exact version and build, pass `codesign --verify --deep --strict`, and be signed with a Developer ID Application certificate for Parallels' team ID `4C6364ACXT`. Parallels hides the app on its DMG (`UF_HIDDEN` plus `com.apple.FinderInfo` on the bundle root, so only `Install.app` shows). `codesign --strict` rejects that as "resource fork, Finder information, or similar detritus not allowed", which happened on armb-09 with macOS 27.2. So the app is first copied off the DMG with `ditto --noqtn`, and only the bundle root is unhidden, exactly as inittool does after its own copy. The checks then run on that copy, and that copy is what gets installed. When only `--deep` fails, the app is still accepted if the top-level `codesign --verify --strict` passes and Gatekeeper (`spctl --assess --type execute`) reports a notarized Developer ID app from team `4C6364ACXT`, which is what macOS checks at launch. The `codesign` and `spctl` errors are copied into the main log. It must also run on this CPU: 27.x is Apple silicon only, so Intel Macs get exit 2 with "no fixed build runs here". Finally, `LSMinimumSystemVersion` must be met (macOS 14.0 for 27.x). The install uses Parallels' own `inittool install -t "/Applications/Parallels Desktop.app" -b <dmg app> -s`, which stops the services and Mac VMs, replaces the bundle, sets permissions, installs Rosetta on Apple silicon and starts the services. A clone of the old app is kept and is put back if inittool leaves no app behind. The version and build are re-read before success is claimed. Reads **environment variables**, with an in-script `CONFIG` block for Mosyle. Exit `0` = current or not installed, `2` = deferred / dry run / reboot required (inittool exit 11) / major upgrade not allowed / Intel or macOS too old / no fixed build published, `1` = feed, URL, download, DMG, signature or install failed.

| Environment variable | CONFIG default | Description |
|----------------------|----------------|-------------|
| `DRY_RUN` | `CFG_DRY_RUN="0"` | Set `1` to report the target and change nothing (exit 2). |
| `FORCE_CLOSE` | `CFG_FORCE_CLOSE="0"` | Set `1` to suspend running VMs as their owner and quit Parallels Desktop instead of deferring. VMs are never killed. |
| `QUIT_TIMEOUT` | `CFG_QUIT_TIMEOUT="60"` | Seconds to wait for the app to quit and the VM processes to end. The app is killed after this only when no VM is running. |
| `SUSPEND_TIMEOUT` | `CFG_SUSPEND_TIMEOUT="300"` | Seconds allowed for one `prlctl suspend`. |
| `MIN_VERSION` | `CFG_MIN_VERSION="27.0.0"` | The finding's fixed version: builds below it are vulnerable. A floor, not the target. |
| `ALLOW_MAJOR_UPGRADE` | `CFG_ALLOW_MAJOR_UPGRADE="1"` | Allow moving to a newer major when the installed major has no fixed build. `0` = report it (exit 2) and change nothing; use when the license is a perpetual key for the installed major. |
| `FEED_BASE` | `CFG_FEED_BASE="https://update.parallels.com/desktop"` | Base of the per-major feed URLs. |
| `MAJOR_LOOKAHEAD` | `CFG_MAJOR_LOOKAHEAD="6"` | Majors probed past max(installed major, `MIN_VERSION`'s major). |
| `DOWNLOAD_TIMEOUT` / `INSTALL_TIMEOUT` | `1800` / `1200` | Wall-clock limits in seconds for the download (about 160 MB) and for inittool. |

## remove-apple-pages.sh
Removes Apple Pages (`com.apple.iWork.Pages`) app bundles, e.g. Tenable plugin 298993 "Apple Pages < 15.1" (CVE-2025-46316). Finds copies the way Tenable does: Spotlight by bundle id (so renamed copies count) plus a walk of `/Applications` and `/Users` (Downloads, Desktop, Trash, nested folders; `~/Library` is skipped). Only bundles whose `CFBundleIdentifier` is exactly `com.apple.iWork.Pages` are touched; documents and the per-user container are never removed. Copies under `/Volumes` are reported, not deleted. Defers while Pages is running. Re-searches after removal before claiming success, and names the missing macOS permission when it gets "Operation not permitted" (App Management for the delete, Full Disk Access for the search). Reads **environment variables**, with an in-script `CONFIG` block for Mosyle. Exit `0` = nothing left to remove, `2` = running / not removed / not searchable / other volume / dry run with work, `1` = PlistBuddy missing.

| Environment variable | CONFIG default | Description |
|----------------------|----------------|-------------|
| `DRY_RUN` | `CFG_DRY_RUN="0"` | Set `1` to list what would be removed and change nothing (exit 2 when something would be removed). |
| `FORCE_CLOSE` | `CFG_FORCE_CLOSE="0"` | Set `1` to quit a running Pages first (graceful quit as the console user, then TERM, then KILL; unsaved work can be lost). |
| `KEEP_FROM_VERSION` | `CFG_KEEP_FROM_VERSION=""` | Empty = remove every Apple Pages copy. Set e.g. `15.1` to keep copies at or above that version and remove only older ones. |

## macos/superseded/*
Retained for reference/rollback; prefer the replacements noted in each header (the Ruby-gem scripts are superseded by `remediate-ruby-gem.sh`; `update-photoshop.sh` by `update-adobe-rum.sh`; `update-gstreamer.sh` by `update-homebrew.sh`).

- `superseded/ruby-netimap-cellar-cleanup.sh` — **No arguments** (thresholds are in-script constants).
- `superseded/ruby-netimap-update.sh` — **No arguments** (thresholds are in-script constants).
- `superseded/remediate-rexml.sh` — **No arguments** (self-escalates via `sudo`; fixed version is a constant).
- `superseded/cleanup-rexml-gemspec.sh` — **No arguments** (self-escalates via `sudo`; fixed version is a constant).
- `superseded/update-photoshop.sh` — reads **environment variables** `FORCE_CLOSE` (default `0`, quit a running Photoshop) and `NO_FALLBACK` (default `0`, keep the run Photoshop-only instead of retrying `RUM` unfiltered).
- `superseded/update-gstreamer.sh` — reads **environment variables** `DRY_RUN`, `FORCE_CLOSE`, `NO_INSTALL`, `BREW_TIMEOUT`, `BREW_USER` and `BREW_PREFIX`; see its `CONFIG` block.
