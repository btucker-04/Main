# Lessons catalog

Each entry gives the rule, then the evidence: the host or PR where it bit us. Search this file for the error text you are seeing.

## Verifying outcomes

- **The exit code says nothing about whether the work happened.**
  - A WiX bundle with registered dependents skips its uninstall and returns 0 (Update-DotNetRuntimes).
  - Adobe RUM can exit 0 with the app unchanged.
  - Re-read the version, ARP entry or folder.
- **A non-zero code is not always failure.** RUM exits with RC 2 and prints "No new updates are available" on Acrobat-only Macs. Accept it only when the output and the inventory both confirm nothing was offered (#58).
- **Diagnose by the actual code.** Keep a lookup table, e.g. 1605/1612/1618/1619/1620 for msiexec. Printing one canned explanation for every failure misled the operator on CSPC-004 (#21).
- **`Start-Process -PassThru` + `WaitForExit(ms)` leaves `ExitCode` blank in Windows PowerShell.**
  - Read `$null = $p.Handle` right after start, then call `WaitForExit()` again after the timed wait.
  - `[int]$null` is 0, so a blank code must become UNKNOWN (CSLT-057, #61).
- **Check what a staged payload actually contains.**
  - The WinGet bundle held 1.29.290, the version already installed, so 315 "successful" provisions would have changed nothing (#15).
  - Check the inner manifest version, an `MZ` header on downloads, and `setup.exe`'s major (SQL 2019 and 2022 Express share a file name).
- **Version eyeball trap:** 1.29.290 < 1.30.80. Compare with `[version]` or `sort -V`, never as strings or by eye.
- **`sort -V` puts `12.0` below `12.0.0`.** When one side may have fewer fields (macOS `sw_vers` against a feed's `minimumSystemVersion`), compare field by field with missing fields as 0 (`version_ge` in `update-wireshark.sh`).

## Stale state inside one run

- **Snapshot staleness.** Phase 2 judged "orphaned" against the Phase-0 snapshot and deleted the .NET 10 that Phase 1a had just installed. Its final report still said "advanced" (CSLT-020, #28). Re-read state after every mutation.
- **Used before assigned.** Phase 1d verified a removal against `$arpPaths`, which was only set later, so it always "passed" (#21).
- **Race between a lookup and its use.** A hive that was not loaded when checked was loaded by the time `reg load` ran. On failure, re-check `hivelist` before falling back (CSPRLT-68, #57).

## PowerShell / Endpoint Central (SYSTEM, 32-bit agent)

- **`$matches` is replaced by every successful `-match`,** including ones with no capture groups. Copy groups into locals immediately. `(x86)` checks turned the SDK major into 0 and built `aka.ms/dotnet/0.0/...` (CSPC-004, #38 and #52).
- **Native stderr becomes a terminating error under `$ErrorActionPreference='Stop'` + `2>&1` in PowerShell 5.1.**
  - Run `reg.exe` and similar under `Continue`, and return exit code and output as data.
  - Drop the bare `RemoteException` records (#56, #57).
- **The 32-bit agent sees `HKLM\SOFTWARE` as `WOW6432Node`.**
  - Relaunch through `Sysnative` into 64-bit PowerShell when 64-bit keys matter (#56).
  - Otherwise read both views: 32-bit SQL instances register only under WOW6432Node (#63).
  - The 32-bit Uninstall path is `HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`. A draft with an extra `Software` segment found nothing.
- **Per-user installs are invisible from HKLM.**
  - Walk every profile through HKU, loading unloaded `NTUSER.DAT` with `reg load`.
  - For locked hives, register an Active Setup component that applies the fix at the user's next sign-in (#56, #65).
- **SYSTEM's `%TEMP%` is `C:\Windows\Temp`.** Installers that fail early write their logs there, not under Program Files (CSPRLT-94, #66).
- **A mutex existing is not a mutex being owned.** `Global\_MSIExecute` exists whenever `msiexec /V` is alive. Probe with `WaitOne(0)` (CSLT-192, #40).
- **Dependency Files are extracted to `$PSScriptRoot`.** `$MyInvocation.MyCommand.Path` is wrong inside functions (#31).
- **Every download needs a staged-installer fallback.** Some hosts cannot reach the vendor at all: MIMAKI-UJF15 got `Unable to connect to the remote server` from aka.ms on every attempt. In that case:
  - Look for the vendor's versioned file name beside the script and in `C:\`.
  - Check its Authenticode signer.
  - Skip it when it is not newer than what is installed.
  - After the first download that never connects, skip the rest of the downloads.
  - List everything taken from staged files at the end of the log, since its patch level was not checked online (`Update-DotNetRuntimes.ps1` v3.15, `Update-NodeJS.ps1`).
- **Never pass paths or quoted values as EC arguments.** Use bare switches only.
- **Newer scripts contain no literal double-quote character.** Build it with `[char]34` and use single-quoted strings, because EC mangles quotes. Check with `rg -c '"' windows/<Script>.ps1`.
- **Invoke native exes by full path with `-NoNewWindow`.** Bare `msiexec.exe` fails under SYSTEM through ShellExecute.
- **Prefer raw .NET over modules that may be missing under SYSTEM.** `Test-NetConnection` can't report a TLS issuer anyway (#30).
- **When a script chains another, the EC package's main script must be the caller and the callee goes in Dependency Files.** The CSPRLT-94 package ran `Update-CitrixWorkspace.ps1` with `Remove-CitrixWorkspaceLegacy.ps1`'s switch. Say which file is the entry point in the header and in `docs/SCRIPT-ARGUMENTS.md`.

## bash / Mosyle (root, bash 3.2)

- **Never capture long tool output with `$(...)`.** A kill discards all of it (jriegel-mac, #34). Stream to `/var/log/composecure/<script>_<step>.log` and copy a filtered tail plus any `Error:` lines into the main log.
- **Measure time limits with `date +%s`, not by counting sleeps.**
  - Background timers stretch, and a 900s limit let a cask run 2304s.
  - Kill the whole tree: collect descendants with `pgrep -P` *before* killing, or killing only `sudo` leaves brew's children running.
  - Keep a whole-run budget so the job ends on its own terms and writes a SUMMARY (#67).
  - **Count awake time only.** A lid-closed Mac stretched a 60s retry wait to 2 hours and used up the budget (CSMB-011). Subtract the sleep that `sysctl kern.sleeptime` / `kern.waketime` show between polls, and hold `caffeinate -i -s -w $$` while the job runs.
  - **After each poll, check that the process is still alive before the limit check.** A CLT install that printed "Done." while the Mac slept was killed and reported failed (CSMB-036). Re-check the installed state (`pkgutil --pkg-info`) after any limit kill.
- **Mosyle shows only the first ~9 KB of stdout.** 56 of 99 weekly runs were cut mid-word, so the SUMMARY was lost; Mosyle's response time still matched the job's real end, so the job ran to completion. Print a digest to stdout with a byte budget and room saved for the SUMMARY, and keep the full output in the log file.
- **Probe the network before a network job.** Macs woken at 07:00 (dark wake) had no DNS. `softwareupdate --list` then printed "Can't connect to the Apple Software Update server" and exited 0, and the script reported that as "current". Treat that as "not checked", and wait or stop as OFFLINE instead of running brew against dead DNS.
- **A skipped step is not a failed step.** Return a distinct code (125) when a step was never started because of the time limit or budget, and list it as "not run".
- **brew refuses root.** Run it as the owner of `<prefix>/bin/brew` (`stat -f %Su`), not the console user. Run Intel `/usr/local` under `arch -x86_64`.
- **`brew cleanup` autoremoves by default.** Set `HOMEBREW_NO_AUTOREMOVE=1` unless autoremove was asked for; cleanup removed openssl@3 on CSMB-026.
- **Root-run tools leave root-owned files in user-owned trees,** e.g. `Gem::FilePermissionError` on rexml (ARMB-02, ARMB-09). Never run gem or brew as root, and chown the prefix's gem dirs back before installing.
- **Preflight on Macs:**
  - An unaccepted Xcode license makes every brew call fail (`xcodebuild -license check`).
  - Outdated Command Line Tools make brew rebuild for hours (`softwareupdate --list`).
- **Mosyle logs:** drop progress bars and brew's new/renamed/deleted catalogs. Keep the log ASCII only (`LC_ALL=C tr -cd '\11\12\40-\176'`, `HOMEBREW_NO_EMOJI=1`); Mosyle renders multi-byte characters as `????`.
- **Mosyle passes no environment variables.** Settings go in the `CFG_*` CONFIG block, with environment overrides for terminal use and tests.
- **Subshell scoping:**
  - `cmd | while read` runs in a subshell, so variables set inside are lost.
  - A recursive function clobbers its caller's loop variable; write it as `name() ( ... )`.
- **Empty arrays under `set -u` abort in bash 3.2:** `"${arr[@]}"` on an empty array raises "unbound variable". For an optional command prefix, use an unquoted scalar the way the brew scripts do (`ARCH_CMD=""` or `ARCH_CMD="arch -x86_64"`, then `$ARCH_CMD "$bin"`).
- **A background `sleep N; kill` watchdog stretches the same way a sleep-counting loop does.** Poll and compare `date +%s` instead.
- **bash 3.2:** no `mapfile`/`readarray`, associative arrays (`declare -A`) or case conversion (`${v,,}`). `local` works and a few scripts use it. Most scripts give function variables a unique prefix instead (`rs_`, `ga_`).
- **Kill only what is provably stale.** Age-gate it with `ps -o etime` (RUM, #35). Match the app's main binary, not helpers under its bundle.

## Domain rules (Tenable and vendors)

- **Tenable reads files on disk, not package-manager state.**
  - Old Cellar kegs and gemspecs, side-by-side .NET folders, SWID tags, and per-user copies all keep a finding open.
  - It sometimes reads ARP entries too, so orphaned registrations matter (#24).
- **Fixed versions are per release branch.** net-imap is fixed on 0.4, 0.5 and 0.6 separately. `gem install` alone only adds the newest branch (ARMB-02, #48).
- **Check the vendor's newest build before trusting a Tenable solution string.**
  - Plugin 371349 (last updated 2026-10-23) says "apply 8u511 b32 BPR" and flagged 8.0.511.33 on CSLT-136. Oracle shipped b33 on 2026-10-24; it fixes CVE-2026-114820, which affects b32, and plugin 372933 flags anything below b33.
  - Forcing the named build would have downgraded hosts and reopened a newer CVE. Keep the target a minimum, set it to the vendor's current security baseline, and treat an older plugin that flags a newer build as stale.
  - All builds of one Oracle JRE update share the folder and MSI product code, so replacing an older build of the same update needs `msiexec /x` first.
- **Default gems (`specifications/default`) and macOS system Ruby are never deleted.** Only a newer Ruby fixes them.
- **A dependency blocker must match on architecture.** An x64 app cannot use x86 .NET 8, so it does not block removing x86 .NET 8 (CSLT-057, #61).
- **End-of-support comes from a date table.** A major past its date is EOL automatically, and a major inside the warning window gets its successor staged (#53).
- **Split failure classes that look alike to the operator:** Nessus 409 duplicate identity vs connection failed vs empty response from TLS inspection. "Never connected" is not a regression (#30, #42).
- **Bundle placeholders** (`PackageFullName` containing `_~_`) have no manifest on disk until a user signs in (#14).
- **MSI 1714 + System Error 1612 means the installed product's cached .msi is gone.** No newer installer, repair or uninstall can get past it. Clear the registration first, after a `reg export` backup (`Update-VCRedist.ps1`). Bootstrappers hide it: Citrix reported only 101603, and the cause was in the Application log's MsiInstaller events (CSPRLT-94).
- **A Burn bundle's Add/Remove Programs entry can outlive its failed MSIs.** Read the version from the payload MSI (VC++: the Minimum Runtime), not the bundle. Before an install, wait for `Global\_MSIExecute` to be free; on 1618, log which installer processes are running and retry. Check vendor permalinks too: `aka.ms/vs/17` stopped at VC++ 14.44 when `aka.ms/vc14` moved to 14.50 (CSPRLT-94).
- **Hostname lookup tables go stale.** Use prefix patterns plus a short exception list (#9).
- **Trust a vendor feed's parsed version, not its URL or size fields.** Parallels' `v21` feed URL serves the 20.2.1 feed, and `<FileSize>` reads 305626.0 in every feed, unlike the real 162 MB DMG. Skip a feed whose major does not match its URL. Verify the DMG by its UDIF `koly` trailer, signature and bundle version instead of the size (`update-parallels-desktop.sh`).
- **A vendor app on its DMG may not pass `codesign --strict` as shipped.** Parallels hides `Parallels Desktop.app` on its DMG (`UF_HIDDEN` + `com.apple.FinderInfo`), and strict mode calls that "resource fork, Finder information, or similar detritus not allowed" (armb-09, v1 and v2). Copy the app off the DMG, clear only what the vendor's own installer clears (inittool's `chflags nohidden` and `xattr -d com.apple.FinderInfo` on the bundle root), and verify and install that copy. Always copy `codesign`'s error into the main log: v1 hid it in a side file and cost a round trip.
- **Check the CPU a vendor build supports before treating its version as the fix.** Parallels Desktop 27 is arm64 only (`file -b` on `prl_client_app`; `/usr/bin/lipo` is a Command Line Tools stub). An Intel Mac has no fixed build at all, which needs a human decision (exit 2), not a retry.
- **The MDM bridge's Store `UpdateScanMethod` blocks until the Store finishes its whole update pass.** It is not a "start" call: CSLT-171 sat in it for 2 h 51 min, and CSLT-090 for 7.5 min with nothing delivered. Run it in its own process, poll for the app meanwhile inside the run's budget, and leave the process running at the deadline. Log Store policy, the Store services and Store reachability first, so a host that never gets the update says why (`Update-WebpImageExtension.ps1`).
- **A Nessus .NET Core finding at the bare root path (`C:\Program Files\dotnet\`) is `dotnet.exe`'s file version, not a runtime.** `--list-runtimes` never shows it. CSLT-217 had 8.0.34 and 10.0.15 under `shared\`, yet eight plugins flagged the root at 8.0.27.36030 because the muxer never moved forward. Compare it with the newest `Microsoft.NETCore.App` on disk, and fix it by repairing the newest `.NET Host` (never delete it; every major runs through it) (`Update-DotNetRuntimes.ps1` v3.17).
- **Read "flagged" from the plugin title, then confirm it against a host Tenable still flags.** Plugin 123459 is "Untrusted ... Macro Execution Enabled". `VBAWarnings` 2 still lets a user run an unsigned macro from the Enable Content bar, and Tenable flagged it on CSXPS-001 (2026-11-23) after the script had logged `OK ... VBAWarnings = 2`. The script had assumed only 1 was flagged. When the log shows the script read the exact key Tenable names and left it, the rule is wrong, not the path (`Remediate-OfficeMacroSecurity.ps1`).
- **When a vendor .pkg fails "while running scripts", read its scripts.** Extract the xar to get `preinstall` / `postinstall`; they log to the vendor's own file. Zoom's IT pkg stages itself in `/Applications/.zoomusUpdateUseOnly` and exits 1 whenever `zoom.us` is open, meeting or not, so the app must be quit first (CSPRMB-15-A).
- **A per-user MSI (under `AppData\Local`) can only be upgraded in that user's context.** SYSTEM running the same MSI installs a second, per-machine copy and leaves the flagged one. Run it as the signed-in user through a one-time scheduled task, and register Active Setup for everyone else. MSRDC also self-updates only while it's closed, and only if the `AutomaticUpdates` policy isn't 0, so a per-user copy like csprxps-03's (1.2.7214) can stay behind; the script logs the policy (`Update-RemoteDesktopClient.ps1`).
- **A vendor's documented download link can be frozen on a vulnerable build.** Cisco's `WebexTeamsDesktop-Windows-Gold/Webex.msi` still serves 44.7.0.30285 (last modified 2024-07-25), which is exactly the version plugin 234620 flags on cslt-217. The current admin link is `WebexOfclDesktop-Win-64-Gold`. Read `ProductVersion` from the MSI (`msiinfo export <msi> Property`) before choosing a URL, and make the script refuse anything below the fix (`Update-WebexApp.ps1`).
- **Read a vendor MSI's LaunchCondition and CustomAction tables before designing per-user handling.** Webex's MSI kills every `Webex.exe` it can reach, with no condition. As SYSTEM that means every user's meeting. It also refuses a per-user install once a per-machine copy is registered in HKLM, so a stale per-user copy next to a machine copy has to be uninstalled, not upgraded (`Update-WebexApp.ps1`).
- **Read a product's version where the scanner reads it, and check each candidate file in the vendor's MSI first.** Webex 44.7 ships no `Webex.exe`, and its `CiscoCollabHost.exe` is a launcher stub versioned 1.0.0.2. Update-WebexApp v1 fell back to it and logged grobinson's copy on CSLT-217 as 1.0.0.2, while Tenable reported 44.7.0.30285. Tenable 164905 reads the installer registration (`DisplayVersion`). Windows Installer mirrors it for every user under `HKLM\…\Installer\UserData\<SID>\Products\*\InstallProperties`, so no hive load is needed (`Update-WebexApp.ps1`).
- **Check for the cached installer before downloading.** Update-WebexApp v1 kept the MSI in ProgramData but never looked at it, so each run spent 9.5 minutes downloading again (CSLT-217). Keep the cache at one stable name, which Active Setup's StubPath can point at, and reuse it while a HEAD request shows the same `Content-Length` and `Last-Modified`.
- **Exclude caches when inventorying by file name.** `~/.gem/specs/<source>/quick/Marshal.4.8/rexml-*.gemspec` is RubyGems' remote index cache, not an install. remediate-ruby-gem.sh counted ten of these as VULN on CSPRMB-14-A, then refused to remove "the only copy". Only paths a Ruby can load from are inventory.
- **Behind Zscaler, give Ruby, Python and curl a CA bundle exported from the System keychain** (`security find-certificate -a -p` on `System.keychain` plus `SystemRootCertificates.keychain`, passed as `SSL_CERT_FILE`). Their OpenSSL builds never read the keychain, so the MDM-pushed Zscaler root is invisible to them. The error to recognise is "You must add ... Zscaler Root CA to your local trusted store". Pass the bundle through `sudo -u` explicitly, because sudo drops the environment.
- **On recent macOS, root's `/usr/bin/gem install` targets the SIP-protected `Ruby.framework` gem dir.** Pass `--install-dir /Library/Ruby/Gems/<abi>` (CSPRMB-14-A: `Gem::FilePermissionError`).
- **Don't `brew upgrade` a formula that needs no change, and retry brew's lock errors.** "Another `brew update` process is already running" is transient: another brew, often the user's own auto-update, is running. On CSPRMB-14-A, fastlane 2.242.0 already vendored rexml 3.4.4, so its upgrade should never have run.

## Testing on the Linux VM

- **Shim the macOS and Windows tools in a temp dir on `PATH`:** `sudo`, `stat`, `dscl`, `sw_vers`, `visudo`, `xcode-select`, `pkgutil`, `softwareupdate` and `brew`. Point the script at the fixture with `BREW_PREFIXES`, `LOG_DIR` and similar overrides.
- **`chmod +x` every shim, including ones a single test adds later.** A non-executable shim silently falls through to the real command.
- **Simulate a Mac sleeping:** a `date` shim adds `state/clock_offset` to `+%s`, and a `sysctl` shim reports `kern.sleeptime` / `kern.waketime` from state files. A brew shim that writes all three during a step is a two-hour lid-closed nap. Shim `curl` too, or the network probe hits the real network.
- **`make_fixture` rebuilds every shim.** A test that needs a custom shim must create it after `make_fixture`, every time.
- **On Linux, `pgrep` matches only the first 15 characters of `comm`.** Full RemoteUpdateManager matching needs a Mac.
- **Hard-coded `C:\Logs` paths fail on Linux.** Dot-source the helpers, or rewrite the log path in a temp copy for smoke runs.
- **Assert on the fixture's call log** (`$S/calls`) for ordering, e.g. upgrade before cleanup, or the CLT install before brew update.
