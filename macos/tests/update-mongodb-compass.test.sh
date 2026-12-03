# Tests for update-mongodb-compass.sh.
# Run: bash macos/tests/update-mongodb-compass.test.sh
#
# Unit checks for the feed parser and signature check against MongoDB's real
# feed (fixtures/mongodb-compass-feed-2026-12-03.json, verbatim) and the
# 1.53.4 signature, then end-to-end runs against fake curl / hdiutil /
# codesign / ditto / defaults / pgrep / mdfind:
#   csmb-033 shape (1.49.6 < 1.49.12) replaced and verified -> 0; current ->
#   0 with no download; running -> defer 2 (FORCE_CLOSE=1 stops it); DMG
#   version, bundle ID and team ID mismatches -> 1 with nothing changed;
#   macOS below LSMinimumSystemVersion -> 2 with nothing changed; per-user
#   copy updated with its owner kept; Readonly edition elsewhere reported ->
#   2; dry run -> 2; feed down -> 1.
set -u
here=$(cd "$(dirname "$0")" && pwd)
script=$(cd "$here/.." && pwd)/update-mongodb-compass.sh
FEED_FILE="$here/fixtures/mongodb-compass-feed-2026-12-03.json"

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

# Compass 1.53.4's `codesign -dv --verbose=2` (signer and team from the
# release binary; other fields as macOS prints them).
SIG_GOOD='Executable=/Volumes/MongoDB Compass/MongoDB Compass.app/Contents/MacOS/MongoDB Compass
Identifier=com.mongodb.compass
Format=app bundle with Mach-O thin (arm64)
CodeDirectory v=20500 size=1234 flags=0x10000(runtime) hashes=27+7 location=embedded
Signature size=9035
Authority=Developer ID Application: MongoDB, Inc. (4XWMY46275)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
Timestamp=Nov 18, 2026 at 10:12:44 AM
Info.plist entries=30
TeamIdentifier=4XWMY46275
Runtime Version=15.0.0
Sealed Resources version=2 rules=13 files=410
Internal requirements count=1 size=212'

# ---------------------------------------------------------------- unit ----
(
  export COMPASS_UPDATE_SELFTEST=1
  # shellcheck source=/dev/null
  . "$script"
  ufail=0
  u() { if [ "$2" != "$3" ]; then printf 'FAIL %s\n got:  %s\n want: %s\n' "$1" "$2" "$3"; ufail=1; else echo "OK   $1"; fi; }
  y() { if "$@"; then echo y; else echo n; fi; }

  u 'arm64: only the stable standard DMG' "$(feed_dmgs arm64 < "$FEED_FILE")" \
    '1.53.4|https://downloads.mongodb.com/compass/mongodb-compass-1.53.4-darwin-arm64.dmg'
  u 'x64: only the stable standard DMG' "$(feed_dmgs x64 < "$FEED_FILE")" \
    '1.53.4|https://downloads.mongodb.com/compass/mongodb-compass-1.53.4-darwin-x64.dmg'
  u 'Readonly, Isolated and beta links skipped' "$(grep -o 'readonly-1.53.4-darwin-arm64\|beta.1-darwin-arm64\|isolated-1.53.4-darwin-arm64' "$FEED_FILE" | sort -u | wc -l | tr -d ' ')/$(feed_dmgs arm64 < "$FEED_FILE" | grep -c 'readonly\|isolated\|beta')" '3/0'
  u 'Windows and Linux links skipped' "$(feed_dmgs arm64 < "$FEED_FILE" | grep -c 'win32\|deb\|rpm')" '0'
  u 'newest of several' "$(printf '1.49.12|a\n1.53.4|b\n1.9.0|c\n' | newest_item)" '1.53.4|b'
  u 'no items -> nothing' "$(printf '' | newest_item; echo "rc=$?")" 'rc=1'
  u 'csmb-033: 1.49.6 below 1.49.12' "$(y version_ge 1.49.6 1.49.12)" 'n'
  u '1.49.12 meets 1.49.12' "$(y version_ge 1.49.12 1.49.12)" 'y'
  u '1.53.4 above 1.49.12' "$(y version_ge 1.53.4 1.49.12)" 'y'
  u 'macOS 13 meets 13.0' "$(y version_ge 13 13.0)" 'y'
  u 'macOS 12.7.6 below 13.0' "$(y version_ge 12.7.6 13.0)" 'n'
  u 'beta is not a version' "$(y is_version 1.53.4-beta.1)" 'n'

  u 'MongoDB signature accepted' "$(echo "$SIG_GOOD" | y signature_is_mongodb)" 'y'
  u 'other team ID refused' "$(echo "$SIG_GOOD" | sed 's/4XWMY46275/ABCDE12345/g' | y signature_is_mongodb)" 'n'
  u 'team ID only on the Authority line refused' "$(echo "$SIG_GOOD" | sed 's/^TeamIdentifier=.*/TeamIdentifier=ABCDE12345/' | y signature_is_mongodb)" 'n'
  u 'other bundle refused' "$(echo "$SIG_GOOD" | sed 's/^Identifier=.*/Identifier=com.mongodb.compass.readonly/' | y signature_is_mongodb)" 'n'
  u 'ad-hoc signature refused' "$(printf 'Identifier=com.mongodb.compass\nSignature=adhoc\nTeamIdentifier=not set\n' | y signature_is_mongodb)" 'n'
  u 'Apple Development cert refused' "$(echo "$SIG_GOOD" | sed 's/Developer ID Application:/Apple Development:/' | y signature_is_mongodb)" 'n'
  exit $ufail
) || fail=1

# ----------------------------------------------------------- end to end ----
fix=$(mktemp -d)
trap 'rm -rf "$fix"' EXIT
APPN="MongoDB Compass.app"

make_fixture() {
  rm -rf "$fix/run"; mkdir -p "$fix/run/shims" "$fix/run/state" "$fix/run/logs" "$fix/run/Applications" "$fix/run/Users"
  S="$fix/run/state"; A="$fix/run/Applications"; export S
  : > "$S/calls"
  echo 'fake compass dmg' > "$S/dmg"
  echo 1.53.4 > "$S/dmg_version"
  echo com.mongodb.compass > "$S/dmg_bundle"
  echo 13.0 > "$S/dmg_min"
  echo good > "$S/signature"
  : > "$S/running"
  : > "$S/mdfind"
  : > "$S/running_during_download"
  cp "$FEED_FILE" "$S/feed.json"
  printf '#!/bin/bash\n[ "$2" = hw.optional.arm64 ] && echo 1\n' > "$fix/run/shims/sysctl"
  cat > "$fix/run/shims/stat" <<EOF
#!/bin/bash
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
  *compass.json) [ -e "$S/feed_down" ] && exit 22; cp "$S/feed.json" "\$out" ;;
  *.dmg) [ -s "$S/running_during_download" ] && cat "$S/running_during_download" >> "$S/running"
         cp "$S/dmg" "\$out" ;;
  *) exit 22 ;;
esac
exit 0
EOF
  cat > "$fix/run/shims/hdiutil" <<EOF
#!/bin/bash
echo "hdiutil \$*" >> "$S/calls"
case "\$1" in
  attach)
    mp=""; while [ \$# -gt 0 ]; do [ "\$1" = -mountpoint ] && mp="\$2"; shift; done
    mkdir -p "\$mp/$APPN/Contents/MacOS"
    printf 'CFBundleShortVersionString=%s\nCFBundleIdentifier=%s\nLSMinimumSystemVersion=%s\n' \
      "\$(cat "$S/dmg_version")" "\$(cat "$S/dmg_bundle")" "\$(cat "$S/dmg_min")" > "\$mp/$APPN/Contents/Info.plist"
    echo bin > "\$mp/$APPN/Contents/MacOS/MongoDB Compass"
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
      printf '%s\n' 'Identifier=com.mongodb.compass' 'Authority=Developer ID Application: Evil LLC (ABCDE12345)' 'TeamIdentifier=ABCDE12345' >&2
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
mc_app() {  # dir version [owner] [bundle id]
  mkdir -p "$1/$APPN/Contents/MacOS"
  printf 'CFBundleShortVersionString=%s\nCFBundleIdentifier=%s\n' "$2" "${4:-com.mongodb.compass}" > "$1/$APPN/Contents/Info.plist"
  echo old > "$1/$APPN/Contents/MacOS/MongoDB Compass"
  [ -n "${3:-}" ] && echo "$3" > "$1/$APPN/.owner"
  return 0
}
ver_of() { sed -n 's/^CFBundleShortVersionString=//p' "$1/Contents/Info.plist" 2>/dev/null; }
# `kill` is a builtin, so a PATH shim is never used: an exported function is.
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
    WORK_DIR="$fix/run/work" QUIT_TIMEOUT=2 OS_VERSION=15.7.2 \
    "$@" bash "$script" >/dev/null 2>&1
}
L="$fix/run/logs/mongodb_compass_update.log"

# csmb-033 (2026-12-02): Compass 1.49.6 in /Applications on Apple silicon.
make_fixture; mc_app "$A" 1.49.6
run_script env; rc=$?
check 'csmb-033: 1.49.6 replaced and verified -> 0' "$rc" '0'
check 'csmb-033: app reads 1.53.4' "$(ver_of "$A/$APPN")" '1.53.4'
check_grep 'arm64 DMG from the feed' 'curl .*https://downloads.mongodb.com/compass/mongodb-compass-1.53.4-darwin-arm64.dmg' "$S/calls"
check_grep 'mounted read-only, hidden' '^hdiutil attach -nobrowse -readonly -noautoopen -mountpoint ' "$S/calls"
check_grep 'deep strict verify' "^codesign --verify --deep --strict .*/mnt/$APPN\$" "$S/calls"
check_grep 'signer logged' 'Signature: Developer ID Application: MongoDB, Inc. \(4XWMY46275\)' "$L"
check_grep 'verified line' "$APPN  1.53.4  OK" "$L"
check_grep 'owner restored' "^chown -R root:admin $A/$APPN.new." "$S/calls"
check 'no temp copies left' "$(find "$A" -maxdepth 1 -name "$APPN.*" | wc -l | tr -d ' ')" '0'
check_grep 'DMG detached' '^hdiutil detach -force ' "$S/calls"
check 'work dir cleaned up' "$([ -e "$fix/run/work" ] && echo present || echo gone)" 'gone'

make_fixture; mc_app "$A" 1.53.4
run_script env; rc=$?
check 'current -> 0' "$rc" '0'
check_nogrep 'current: no DMG download' 'curl .*\.dmg' "$S/calls"
check_grep 'current says so' 'RESULT: MongoDB Compass is current \(1.53.4\)' "$L"

make_fixture
run_script env; rc=$?
check 'not installed -> 0' "$rc" '0'
check_nogrep 'not installed: no feed read' '^curl' "$S/calls"

make_fixture; mc_app "$A" 1.49.6
sed -i 's/^\[ "\$2" = hw.optional.arm64 \] && echo 1$/exit 1/' "$fix/run/shims/sysctl"
run_script env; rc=$?
check 'Intel -> 0' "$rc" '0'
check_grep 'x64 DMG on Intel' 'curl .*mongodb-compass-1.53.4-darwin-x64.dmg' "$S/calls"

make_fixture; mc_app "$A" 1.49.6
run_script env OS_VERSION=12.7.6; rc=$?
check 'macOS 12 below the app minimum -> 2' "$rc" '2'
check_grep 'minimum named' 'Compass 1.53.4 needs macOS 13.0 or later; this Mac runs 12.7.6' "$L"
check_nogrep 'old macOS: no copy' '^ditto' "$S/calls"
check 'old macOS: app untouched' "$(ver_of "$A/$APPN")" '1.49.6'

make_fixture; mc_app "$A" 1.49.6; echo "$A/$APPN/Contents/MacOS/MongoDB Compass" > "$S/running"
run_script env; rc=$?
check 'running -> defer 2' "$rc" '2'
check_nogrep 'running: no DMG download' 'curl .*\.dmg' "$S/calls"
check_nogrep 'running: not killed' '^kill' "$S/calls"
check_grep 'running: reason in the summary' "  - .*$APPN 1.49.6 is in use \\(pid 999999\\); re-run when Compass is closed" "$L"
check 'running: app untouched' "$(ver_of "$A/$APPN")" '1.49.6'

make_fixture; mc_app "$A" 1.49.6
echo "$A/$APPN/Contents/Frameworks/MongoDB Compass Helper (Renderer).app/Contents/MacOS/MongoDB Compass Helper (Renderer)" > "$S/running"
run_script env FORCE_CLOSE=1; rc=$?
check 'FORCE_CLOSE=1 stops a helper and updates -> 0' "$rc" '0'
check_grep 'FORCE_CLOSE=1 sent TERM' '^kill 999999$' "$S/calls"
check 'FORCE_CLOSE=1 app reads 1.53.4' "$(ver_of "$A/$APPN")" '1.53.4'

make_fixture; mc_app "$A" 1.49.6; echo "$A/$APPN/Contents/MacOS/MongoDB Compass" > "$S/running"; touch "$S/term_ignored"
run_script env FORCE_CLOSE=1; rc=$?
check 'will not stop -> 2' "$rc" '2'
check_grep 'will not stop: KILL tried' '^kill -9 999999$' "$S/calls"
check 'will not stop: app untouched' "$(ver_of "$A/$APPN")" '1.49.6'

make_fixture; mc_app "$A" 1.49.6; echo "$A/$APPN/Contents/MacOS/MongoDB Compass" > "$S/running_during_download"
run_script env; rc=$?
check 'opened during download -> 2' "$rc" '2'
check_nogrep 'opened during download: no copy' '^ditto' "$S/calls"
check 'opened during download: app untouched' "$(ver_of "$A/$APPN")" '1.49.6'

make_fixture; mc_app "$A" 1.49.6; echo 1.53.3 > "$S/dmg_version"
run_script env; rc=$?
check 'DMG holds another version -> 1' "$rc" '1'
check_grep 'DMG version named' "the DMG's $APPN is com.mongodb.compass 1.53.3, not com.mongodb.compass 1.53.4" "$L"
check_nogrep 'wrong DMG: no copy' '^ditto' "$S/calls"
check_grep 'wrong DMG: still detached' '^hdiutil detach -force ' "$S/calls"

make_fixture; mc_app "$A" 1.49.6; echo com.mongodb.compass.readonly > "$S/dmg_bundle"
run_script env; rc=$?
check 'DMG holds another edition -> 1' "$rc" '1'
check_nogrep 'other edition: no copy' '^ditto' "$S/calls"

make_fixture; mc_app "$A" 1.49.6; echo other > "$S/signature"
run_script env; rc=$?
check 'other team ID -> 1' "$rc" '1'
check_grep 'other signer logged' 'Developer ID Application: Evil LLC \(ABCDE12345\)' "$L"
check_nogrep 'other team ID: no copy' '^ditto' "$S/calls"

make_fixture; mc_app "$A" 1.49.6; echo broken > "$S/signature"
run_script env; rc=$?
check 'signature does not verify -> 1' "$rc" '1'
check_nogrep 'broken signature: no copy' '^ditto' "$S/calls"

make_fixture; mc_app "$A" 1.49.6; touch "$S/feed_down"
run_script env; rc=$?
check 'feed down -> 1' "$rc" '1'
check_grep 'feed problem named' 'could not read the download feed' "$L"

make_fixture; mc_app "$A" 1.49.6; echo '<html>blocked</html>' > "$S/feed.json"
run_script env; rc=$?
check 'proxy page instead of the feed -> 1' "$rc" '1'
check_nogrep 'proxy page: no DMG download' 'curl .*\.dmg' "$S/calls"

make_fixture; mc_app "$A" 1.49.6
run_script env DRY_RUN=1; rc=$?
check 'dry run -> 2' "$rc" '2'
check_nogrep 'dry run: no DMG download' 'curl .*\.dmg' "$S/calls"
check_grep 'dry run says what it would do' "\\[DRY_RUN\\] would replace .*$APPN \\(1.49.6\\) with 1.53.4" "$L"

# Machine copy current, per-user copy old: user copy replaced, owner kept.
U="$fix/run/Users/jdoe/Applications"
make_fixture; mc_app "$A" 1.53.4; mc_app "$U" 1.49.6 jdoe:staff
run_script env; rc=$?
check 'old per-user copy -> 0' "$rc" '0'
check 'per-user copy reads 1.53.4' "$(ver_of "$U/$APPN")" '1.53.4'
check_grep 'per-user owner kept' "^chown -R jdoe:staff $U/$APPN.new." "$S/calls"
check 'machine copy not re-copied' "$(grep -c "^ditto .* $A/" "$S/calls")" '0'

make_fixture; mc_app "$A" 1.53.4; mc_app "$U" 1.49.6 jdoe:staff
run_script env UPDATE_USER_COPIES=0; rc=$?
check 'UPDATE_USER_COPIES=0 reports -> 2' "$rc" '2'
check 'UPDATE_USER_COPIES=0 leaves it' "$(ver_of "$U/$APPN")" '1.49.6'

D="$fix/run/Downloads"
make_fixture; mc_app "$A" 1.53.4; mkdir -p "$D"; mc_app "$D" 1.49.6 '' com.mongodb.compass.readonly
echo "$D/$APPN" > "$S/mdfind"; echo "$A/$APPN" >> "$S/mdfind"
run_script env; rc=$?
check 'old Readonly edition elsewhere -> 2' "$rc" '2'
check_grep 'edition reported' "Downloads/$APPN  1.49.6  \\(com.mongodb.compass.readonly edition; reported only\\)" "$L"
check_grep 'edition in the summary' "  - .*Downloads/$APPN is 1.49.6 \\(< 1.53.4\\) and is not in /Applications" "$L"
check 'edition left alone' "$(ver_of "$D/$APPN")" '1.49.6'

# Only a Spotlight copy: still reads the feed and reports it.
make_fixture; mkdir -p "$D"; mc_app "$D" 1.49.6; echo "$D/$APPN" > "$S/mdfind"
run_script env; rc=$?
check 'only a Spotlight copy -> 2' "$rc" '2'
check_nogrep 'Spotlight only: no DMG download' 'curl .*\.dmg' "$S/calls"

make_fixture; mc_app "$A" 1.49.6
printf '#!/bin/bash\necho "ditto $*" >> "%s/calls"\nexit 1\n' "$S" > "$fix/run/shims/ditto"
run_script env; rc=$?
check 'copy failure -> 2' "$rc" '2'
check 'copy failure: old app kept' "$(ver_of "$A/$APPN")" '1.49.6'
check 'copy failure: no temp copy left' "$(find "$A" -maxdepth 1 -name "$APPN.*" | wc -l | tr -d ' ')" '0'

if [ "$fail" -ne 0 ]; then echo "tests failed"; exit 1; fi
echo "All tests passed"
exit 0
