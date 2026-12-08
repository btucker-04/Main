# Tests for update-docker-desktop.sh.
# Run: bash macos/tests/update-docker-desktop.test.sh
#
# Unit checks for the checksum parser, staging-copy rule, install user and
# signature check, then end-to-end runs against fake curl / shasum / hdiutil
# / codesign / Docker's install / ditto / defaults / pgrep / mdfind / stat:
#   csmb-073 shape (only a 4.80.0 updater staging copy, the installed app
#   current) -> staging removed, no download, 0; old app -> latest installed
#   with --user, verified, 0; current -> 0 with no download; running -> defer
#   2 (FORCE_CLOSE=1 stops it); recently written or busy staging copy -> 2
#   and kept; newer staging copy kept; checksum, bundle ID, team ID, DMG
#   below MIN_VERSION and macOS too old -> nothing installed; installer
#   failure -> 2; per-user copy replaced with its owner kept; Spotlight copy
#   reported -> 2; dry run -> 2.
set -u
here=$(cd "$(dirname "$0")" && pwd)
script=$(cd "$here/.." && pwd)/update-docker-desktop.sh

fail=0
check() {
  if [ "$2" != "$3" ]; then printf 'FAIL %s\n got:  %s\n want: %s\n' "$1" "$2" "$3"; fail=1; else echo "OK   $1"; fi
}
check_grep() {
  if grep -qE -- "$2" "$3"; then echo "OK   $1"; else echo "FAIL $1 (no /$2/ in $3)"; fail=1; fi
}
check_nogrep() {
  if grep -qE -- "$2" "$3"; then echo "FAIL $1 (/$2/ found in $3)"; fail=1; else echo "OK   $1"; fi
}

# https://desktop.docker.com/mac/main/arm64/checksums.txt on 2026-12-08
# (4.102.0, build 247973).
SUMS_REAL='c9a34fff8702323ded38d525421d4f3e95530413f7ce540f975d1713193f4567 *Docker.dmg'

# Docker.app's `codesign -dv --verbose=2` (signer and team as Docker's
# releases print them).
SIG_GOOD='Executable=/Volumes/Docker/Docker.app/Contents/MacOS/com.docker.backend
Identifier=com.docker.docker
Format=app bundle with Mach-O thin (arm64)
CodeDirectory v=20500 size=1234 flags=0x10000(runtime) hashes=27+7 location=embedded
Signature size=9000
Authority=Developer ID Application: Docker Inc (9BNSXJN65R)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
Timestamp=Dec 7, 2026 at 10:41:02 AM
Info.plist entries=30
TeamIdentifier=9BNSXJN65R
Runtime Version=15.0.0
Sealed Resources version=2 rules=13 files=910
Internal requirements count=1 size=212'

# ---------------------------------------------------------------- unit ----
(
  export DOCKER_UPDATE_SELFTEST=1
  # shellcheck source=/dev/null
  . "$script"
  ufail=0
  u() { if [ "$2" != "$3" ]; then printf 'FAIL %s\n got:  %s\n want: %s\n' "$1" "$2" "$3"; ufail=1; else echo "OK   $1"; fi; }
  y() { if "$@"; then echo y; else echo n; fi; }

  u 'real checksums.txt parsed' "$(echo "$SUMS_REAL" | checksum_for_dmg)" 'c9a34fff8702323ded38d525421d4f3e95530413f7ce540f975d1713193f4567'
  u 'uppercase SHA lowered' "$(echo 'ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789 *Docker.dmg' | checksum_for_dmg)" 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789'
  u 'proxy page -> nothing' "$(echo '<html>blocked</html>' | checksum_for_dmg; echo "rc=$?")" 'rc=1'
  u 'other file name -> nothing' "$(echo 'c9a34fff8702323ded38d525421d4f3e95530413f7ce540f975d1713193f4567 *Docker-x.dmg' | checksum_for_dmg)" ''

  u 'csmb-073: 4.80.0 staging below 4.97.0 is stale' "$(y staging_is_stale 4.80.0 '' 4.97.0)" 'y'
  u 'staging older than installed is stale' "$(y staging_is_stale 4.98.0 4.102.0 4.97.0)" 'y'
  u 'newer staging (pending update) kept' "$(y staging_is_stale 4.103.0 4.102.0 4.97.0)" 'n'
  u 'fixed staging, no installed app, kept' "$(y staging_is_stale 4.102.0 '' 4.97.0)" 'n'
  u 'staging without a version is stale' "$(y staging_is_stale '' 4.102.0 4.97.0)" 'y'
  u '4.100.1 meets 4.97.0' "$(y version_ge 4.100.1 4.97.0)" 'y'
  u '4.80.0 below 4.97.0' "$(y version_ge 4.80.0 4.97.0)" 'n'

  u 'console user wins' "$(install_user Developer root)" 'Developer'
  u 'loginwindow -> app owner' "$(install_user loginwindow jdoe)" 'jdoe'
  u 'root and root -> nobody' "$(install_user root root; echo "rc=$?")" 'rc=1'
  u 'service account skipped' "$(install_user _mbsetupuser '')" ''

  u 'Docker signature accepted' "$(echo "$SIG_GOOD" | y signature_is_docker)" 'y'
  u 'other team ID refused' "$(echo "$SIG_GOOD" | sed 's/9BNSXJN65R/ABCDE12345/g' | y signature_is_docker)" 'n'
  u 'team ID only on the Authority line refused' "$(echo "$SIG_GOOD" | sed 's/^TeamIdentifier=.*/TeamIdentifier=ABCDE12345/' | y signature_is_docker)" 'n'
  u 'helper bundle refused' "$(echo "$SIG_GOOD" | sed 's/^Identifier=.*/Identifier=com.electron.dockerdesktop/' | y signature_is_docker)" 'n'
  u 'ad-hoc signature refused' "$(printf 'Identifier=com.docker.docker\nSignature=adhoc\nTeamIdentifier=not set\n' | y signature_is_docker)" 'n'
  exit $ufail
) || fail=1

# ----------------------------------------------------------- end to end ----
fix=$(mktemp -d)
trap 'rm -rf "$fix"' EXIT

make_fixture() {
  rm -rf "$fix/run"; mkdir -p "$fix/run/shims" "$fix/run/state" "$fix/run/logs" "$fix/run/Applications" "$fix/run/Users"
  S="$fix/run/state"; A="$fix/run/Applications"; export S A
  : > "$S/calls"
  echo 'fake docker dmg' > "$S/dmg"
  sha256sum "$S/dmg" | awk '{ print $1 " *Docker.dmg" }' > "$S/checksums.txt"
  echo 4.102.0 > "$S/dmg_version"
  echo com.docker.docker > "$S/dmg_bundle"
  echo 14.0 > "$S/dmg_min"
  echo good > "$S/signature"
  echo 0 > "$S/install_rc"
  echo Developer > "$S/console"
  : > "$S/running"
  : > "$S/mdfind"
  : > "$S/running_during_download"
  printf '#!/bin/bash\n[ "$2" = hw.optional.arm64 ] && echo 1\n' > "$fix/run/shims/sysctl"
  cat > "$fix/run/shims/stat" <<EOF
#!/bin/bash
[ "\$1 \$2" = "-f %Su" ] && [ "\$3" = /dev/console ] && { cat "$S/console"; exit 0; }
[ "\$1 \$2" = "-f %Su:%Sg" ] && { o="\$3/.owner"; [ -f "\$o" ] && cat "\$o" || echo root:admin; exit 0; }
exec /usr/bin/stat "\$@"
EOF
  cat > "$fix/run/shims/chown" <<EOF
#!/bin/bash
echo "chown \$*" >> "$S/calls"
[ "\$1" = -R ] && echo "\$2" > "\$3/.owner"
exit 0
EOF
  cat > "$fix/run/shims/defaults" <<'EOF'
#!/bin/bash
[ "$1" = read ] || exit 1
sed -n "s/^$3=//p" "$2" | grep . || exit 1
EOF
  cat > "$fix/run/shims/curl" <<EOF
#!/bin/bash
echo "curl \$*" >> "$S/calls"
out=""; url=""
while [ \$# -gt 0 ]; do case "\$1" in -o) out="\$2"; shift ;; http*) url="\$1" ;; esac; shift; done
case "\$url" in
  */checksums.txt) [ -e "$S/sums_down" ] && exit 22; cp "$S/checksums.txt" "\$out" ;;
  */Docker.dmg) [ -s "$S/running_during_download" ] && cat "$S/running_during_download" >> "$S/running"
                cp "$S/dmg" "\$out"; [ -e "$S/tamper" ] && echo x >> "\$out" ;;
  *) exit 22 ;;
esac
exit 0
EOF
  cat > "$fix/run/shims/shasum" <<'EOF'
#!/bin/bash
[ "$1 $2" = "-a 256" ] || exit 1
exec sha256sum "$3"
EOF
  cat > "$fix/run/shims/hdiutil" <<EOF
#!/bin/bash
echo "hdiutil \$*" >> "$S/calls"
case "\$1" in
  attach)
    mp=""; while [ \$# -gt 0 ]; do [ "\$1" = -mountpoint ] && mp="\$2"; shift; done
    mkdir -p "\$mp/Docker.app/Contents/MacOS"
    printf 'CFBundleShortVersionString=%s\nCFBundleVersion=247973\nCFBundleIdentifier=%s\nLSMinimumSystemVersion=%s\n' \
      "\$(cat "$S/dmg_version")" "\$(cat "$S/dmg_bundle")" "\$(cat "$S/dmg_min")" > "\$mp/Docker.app/Contents/Info.plist"
    cat > "\$mp/Docker.app/Contents/MacOS/install" <<'INST'
#!/bin/bash
echo "install \$*" >> "\$S/calls"
rc=\$(cat "\$S/install_rc")
[ "\$rc" = 0 ] || { echo 'Error: installation failed' >&2; exit "\$rc"; }
here=\$(cd "\$(dirname "\$0")/../.." && pwd)
rm -rf "\$A/Docker.app"; cp -R "\$here" "\$A/Docker.app"
exit 0
INST
    chmod +x "\$mp/Docker.app/Contents/MacOS/install"
    echo "/dev/disk4s1  Apple_HFS  \$mp" ;;
  detach) rm -rf "\${@: -1}" ;;
esac
exit 0
EOF
  cat > "$fix/run/shims/codesign" <<EOF
#!/bin/bash
echo "codesign \$*" >> "$S/calls"
sig=\$(cat "$S/signature")
case "\$1" in
  --verify) [ "\$sig" = broken ] && { echo 'a sealed resource is missing or invalid' >&2; exit 1; }; exit 0 ;;
  -dv)
    if [ "\$sig" = other ]; then
      printf '%s\n' 'Identifier=com.docker.docker' 'Authority=Developer ID Application: Evil LLC (ABCDE12345)' 'TeamIdentifier=ABCDE12345' >&2
    else
      printf '%s\n' "$SIG_GOOD" >&2
    fi ;;
esac
exit 0
EOF
  cat > "$fix/run/shims/ditto" <<EOF
#!/bin/bash
echo "ditto \$*" >> "$S/calls"
cp -R "\$1" "\$2"
EOF
  cat > "$fix/run/shims/pgrep" <<EOF
#!/bin/bash
case "\$1" in
  -f) grep -qF "\$2" "$S/running" && echo 999999 ;;
  *) exec /usr/bin/pgrep "\$@" ;;
esac
EOF
  cat > "$fix/run/shims/mdfind" <<EOF
#!/bin/bash
cat "$S/mdfind"
EOF
  chmod +x "$fix/run/shims/"*
}
dd_app() {  # dir version [owner]
  mkdir -p "$1/Docker.app/Contents/MacOS"
  printf 'CFBundleShortVersionString=%s\nCFBundleIdentifier=com.docker.docker\n' "$2" > "$1/Docker.app/Contents/Info.plist"
  echo old > "$1/Docker.app/Contents/MacOS/com.docker.backend"
  [ -n "${3:-}" ] && echo "$3" > "$1/Docker.app/.owner"
  return 0
}
# Updater staging copy, aged two hours unless $3 = fresh.
staging() {  # user version [fresh]
  sd="$fix/run/Users/$1/Library/Application Support/com.docker.install/in_progress"
  dd_app "$sd" "$2"
  [ "${3:-}" = fresh ] || find "$sd" -exec touch -d '2 hours ago' {} +
}
SD="$fix/run/Users/Developer/Library/Application Support/com.docker.install/in_progress"
ver_of() { sed -n 's/^CFBundleShortVersionString=//p' "$1/Contents/Info.plist" 2>/dev/null; }
kill() {
  case " $* " in
    *" 999999"*)
      echo "kill $*" >> "$S/calls"
      [ -e "$S/term_ignored" ] || : > "$S/running"
      return 0 ;;
  esac
  builtin kill "$@"
}
export -f kill
run_script() {
  PATH="$fix/run/shims:$PATH" APP_DIR="$A" USERS_DIR="$fix/run/Users" LOG_DIR="$fix/run/logs" \
    WORK_DIR="$fix/run/work" QUIT_TIMEOUT=2 OS_VERSION=27.2.1 \
    "$@" bash "$script" >/dev/null 2>&1
}
L="$fix/run/logs/docker_desktop_update.log"

# csmb-073 (2026-12-08): only the 4.80.0 staging copy is flagged; the
# installed app is assumed current (Tenable did not flag it).
make_fixture; dd_app "$A" 4.102.0; staging Developer 4.80.0
run_script env; rc=$?
check 'csmb-073: staging removed -> 0' "$rc" '0'
check 'csmb-073: in_progress gone' "$([ -e "$SD" ] && echo present || echo gone)" 'gone'
check 'csmb-073: com.docker.install kept' "$([ -d "$(dirname "$SD")" ] && echo kept || echo gone)" 'kept'
check_grep 'csmb-073: removal logged' 'REMOVED  .*com.docker.install/in_progress \(Docker.app 4.80.0; leftover from an unfinished update\)' "$L"
check_nogrep 'csmb-073: no download' '^curl' "$S/calls"
check 'csmb-073: app untouched' "$(ver_of "$A/Docker.app")" '4.102.0'

# The same staging copy with no installed app: removed, nothing installed.
make_fixture; staging Developer 4.80.0
run_script env; rc=$?
check 'staging only -> removed, 0' "$rc" '0'
check_nogrep 'staging only: nothing installed' '^curl' "$S/calls"
check 'staging only: no app created' "$([ -e "$A/Docker.app" ] && echo present || echo absent)" 'absent'

make_fixture; dd_app "$A" 4.102.0; staging Developer 4.80.0 fresh
run_script env; rc=$?
check 'recently written staging -> 2' "$rc" '2'
check 'recently written staging kept' "$([ -e "$SD" ] && echo kept || echo gone)" 'kept'

make_fixture; dd_app "$A" 4.102.0; staging Developer 4.80.0; echo "$SD/Docker.app/Contents/MacOS/com.docker.backend" > "$S/running"
run_script env; rc=$?
check 'running staging copy -> 2' "$rc" '2'
check 'running staging copy kept' "$([ -e "$SD" ] && echo kept || echo gone)" 'kept'

make_fixture; dd_app "$A" 4.102.0; staging Developer 4.103.0
run_script env; rc=$?
check 'newer staging (pending update) -> 0' "$rc" '0'
check 'newer staging kept' "$([ -e "$SD" ] && echo kept || echo gone)" 'kept'

make_fixture; dd_app "$A" 4.102.0; staging Developer 4.80.0
run_script env REMOVE_STAGING=0; rc=$?
check 'REMOVE_STAGING=0 -> 2' "$rc" '2'
check 'REMOVE_STAGING=0 kept' "$([ -e "$SD" ] && echo kept || echo gone)" 'kept'

# Old installed app.
make_fixture; dd_app "$A" 4.80.0 Developer:staff
run_script env; rc=$?
check 'old app -> installed and verified, 0' "$rc" '0'
check 'old app reads 4.102.0' "$(ver_of "$A/Docker.app")" '4.102.0'
check_grep 'arm64 checksums read' 'curl .*https://desktop.docker.com/mac/main/arm64/checksums.txt' "$S/calls"
check_grep 'arm64 latest DMG' 'curl .*https://desktop.docker.com/mac/main/arm64/Docker.dmg' "$S/calls"
check_grep 'SHA logged' 'SHA-256 matches checksums.txt' "$L"
check_grep 'mounted read-only, hidden' '^hdiutil attach -nobrowse -readonly -noautoopen -mountpoint ' "$S/calls"
check_grep 'deep strict verify' '^codesign --verify --deep --strict .*/mnt/Docker.app$' "$S/calls"
check_grep 'signer logged' 'Signature: Developer ID Application: Docker Inc \(9BNSXJN65R\)' "$L"
check_grep "Docker's installer with the console user" '^install --accept-license --user=Developer$' "$S/calls"
check_grep 'verified line' 'Docker.app  4.102.0  OK' "$L"
check_grep 'DMG detached' '^hdiutil detach -force ' "$S/calls"
check 'work dir cleaned up' "$([ -e "$fix/run/work" ] && echo present || echo gone)" 'gone'

make_fixture; dd_app "$A" 4.80.0 jdoe:staff; echo loginwindow > "$S/console"
run_script env; rc=$?
check 'nobody logged in -> app owner as --user' "$(grep -c '^install --accept-license --user=jdoe$' "$S/calls")" '1'

make_fixture; dd_app "$A" 4.80.0; echo root > "$S/console"
run_script env; rc=$?
check 'no user known -> no --user, 0' "$rc/$(grep -c '^install --accept-license$' "$S/calls")" '0/1'

make_fixture; dd_app "$A" 4.80.0
sed -i 's/^\[ "\$2" = hw.optional.arm64 \] && echo 1$/exit 1/' "$fix/run/shims/sysctl"
run_script env; rc=$?
check 'Intel -> 0' "$rc" '0'
check_grep 'amd64 DMG on Intel' 'curl .*/mac/main/amd64/Docker.dmg' "$S/calls"

make_fixture; dd_app "$A" 4.97.0
run_script env; rc=$?
check 'at MIN_VERSION -> 0' "$rc" '0'
check_nogrep 'at MIN_VERSION: no download' '^curl' "$S/calls"

make_fixture
run_script env; rc=$?
check 'not installed -> 0' "$rc" '0'
check_grep 'not installed says so' 'RESULT: Docker Desktop is not installed' "$L"

make_fixture; dd_app "$A" 4.80.0; echo "$A/Docker.app/Contents/MacOS/com.docker.backend" > "$S/running"
run_script env; rc=$?
check 'running -> defer 2' "$rc" '2'
check_nogrep 'running: no download' 'curl .*Docker\.dmg' "$S/calls"
check_grep 'running: reason in the summary' '  - .*Docker.app 4.80.0 is in use \(pid 999999\); re-run when Docker Desktop is quit' "$L"
check 'running: app untouched' "$(ver_of "$A/Docker.app")" '4.80.0'

make_fixture; dd_app "$A" 4.80.0; echo "$A/Docker.app/Contents/MacOS/Docker Desktop.app/Contents/MacOS/Docker Desktop" > "$S/running"
run_script env FORCE_CLOSE=1; rc=$?
check 'FORCE_CLOSE=1 stops it and installs -> 0' "$rc" '0'
check_grep 'FORCE_CLOSE=1 sent TERM' '^kill 999999$' "$S/calls"
check 'FORCE_CLOSE=1 app reads 4.102.0' "$(ver_of "$A/Docker.app")" '4.102.0'

make_fixture; dd_app "$A" 4.80.0; echo "$A/Docker.app/Contents/MacOS/com.docker.backend" > "$S/running"; touch "$S/term_ignored"
run_script env FORCE_CLOSE=1; rc=$?
check 'will not stop -> 2' "$rc" '2'
check_nogrep 'will not stop: installer not run' '^install ' "$S/calls"

make_fixture; dd_app "$A" 4.80.0; echo "$A/Docker.app/Contents/MacOS/com.docker.backend" > "$S/running_during_download"
run_script env; rc=$?
check 'opened during download -> 2' "$rc" '2'
check_nogrep 'opened during download: installer not run' '^install ' "$S/calls"

make_fixture; dd_app "$A" 4.80.0; touch "$S/tamper"
run_script env; rc=$?
check 'SHA mismatch -> 1' "$rc" '1'
check_grep 'SHA mismatch named' 'does not match checksums.txt' "$L"
check_nogrep 'SHA mismatch: not mounted' '^hdiutil attach' "$S/calls"

make_fixture; dd_app "$A" 4.80.0; touch "$S/sums_down"
run_script env; rc=$?
check 'checksums.txt down -> 1' "$rc" '1'
check_nogrep 'checksums.txt down: no DMG download' 'curl .*Docker\.dmg' "$S/calls"

make_fixture; dd_app "$A" 4.80.0; echo '<html>blocked</html>' > "$S/checksums.txt"
run_script env; rc=$?
check 'proxy page for checksums -> 1' "$rc" '1'

make_fixture; dd_app "$A" 4.80.0; echo com.electron.dockerdesktop > "$S/dmg_bundle"
run_script env; rc=$?
check 'DMG holds another bundle -> 1' "$rc" '1'
check_nogrep 'other bundle: installer not run' '^install ' "$S/calls"
check_grep 'other bundle: still detached' '^hdiutil detach -force ' "$S/calls"

make_fixture; dd_app "$A" 4.80.0; echo 4.96.0 > "$S/dmg_version"
run_script env; rc=$?
check 'DMG below MIN_VERSION -> 1' "$rc" '1'
check_grep 'below floor named' "Docker's latest DMG is 4.96.0, below MIN_VERSION 4.97.0" "$L"

make_fixture; dd_app "$A" 4.80.0
run_script env OS_VERSION=13.7.8; rc=$?
check 'macOS 13 below the app minimum -> 2' "$rc" '2'
check_grep 'minimum named' 'Docker Desktop 4.102.0 needs macOS 14.0 or later; this Mac runs 13.7.8' "$L"
check_nogrep 'old macOS: installer not run' '^install ' "$S/calls"

make_fixture; dd_app "$A" 4.80.0; echo other > "$S/signature"
run_script env; rc=$?
check 'other team ID -> 1' "$rc" '1'
check_grep 'other signer logged' 'Developer ID Application: Evil LLC \(ABCDE12345\)' "$L"
check_nogrep 'other team ID: installer not run' '^install ' "$S/calls"

make_fixture; dd_app "$A" 4.80.0; echo broken > "$S/signature"
run_script env; rc=$?
check 'signature does not verify -> 1' "$rc" '1'
check_nogrep 'broken signature: installer not run' '^install ' "$S/calls"

make_fixture; dd_app "$A" 4.80.0; echo 1 > "$S/install_rc"
run_script env; rc=$?
check 'installer fails -> 2' "$rc" '2'
check_grep 'installer exit named' "Docker's installer exited 1" "$L"
check_grep 'installer output copied' 'Error: installation failed' "$L"
check_grep 'not fixed reported' 'Docker.app is 4.80.0 after the update, not >= 4.97.0' "$L"

make_fixture; dd_app "$A" 4.80.0; staging Developer 4.80.0
run_script env DRY_RUN=1; rc=$?
check 'dry run -> 2' "$rc" '2'
check_nogrep 'dry run: no download' '^curl' "$S/calls"
check 'dry run: staging kept' "$([ -e "$SD" ] && echo kept || echo gone)" 'kept'
check_grep 'dry run says what it would do' '\[DRY_RUN\] would update .*Docker.app \(4.80.0\) to the latest' "$L"

U="$fix/run/Users/jdoe/Applications"
make_fixture; dd_app "$A" 4.102.0; dd_app "$U" 4.80.0 jdoe:staff
run_script env; rc=$?
check 'old per-user copy -> 0' "$rc" '0'
check 'per-user copy reads 4.102.0' "$(ver_of "$U/Docker.app")" '4.102.0'
check_grep 'per-user owner kept' "^chown -R jdoe:staff $U/Docker.app.new." "$S/calls"
check_nogrep 'per-user: installer not run' '^install ' "$S/calls"

D="$fix/run/Downloads"
make_fixture; dd_app "$A" 4.102.0; mkdir -p "$D"; dd_app "$D" 4.80.0
printf '%s\n' "$D/Docker.app" "$A/Docker.app" "$SD/Docker.app" > "$S/mdfind"
run_script env; rc=$?
check 'old copy elsewhere -> 2' "$rc" '2'
check_grep 'Spotlight copy in the summary' '  - .*Downloads/Docker.app is 4.80.0 \(< 4.97.0\) and is not in a location this script handles' "$L"
check 'Spotlight copy left alone' "$(ver_of "$D/Docker.app")" '4.80.0'

cat "$L" > /tmp/last.log
if [ "$fail" -ne 0 ]; then echo "tests failed"; exit 1; fi
echo "All tests passed"
exit 0
