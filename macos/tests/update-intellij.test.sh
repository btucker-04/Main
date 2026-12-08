# Tests for update-intellij.sh.
# Run: bash macos/tests/update-intellij.test.sh
#
# Unit checks for the releases-API parser and signature check against
# JetBrains' real answers (fixtures/intellij-releases-*-2026-12-08.json,
# verbatim), then end-to-end runs against fake curl / shasum / hdiutil /
# codesign / ditto / defaults / pgrep / mdfind / df / osascript:
#   csmb-060 shape (2026.2.0.1 < 2026.2.3) -> newest 2026.2.x, verified, 0;
#   v3's pinned-2026.1.1 no-op no longer possible; line with no fixed
#   release -> newest line (or reported with ALLOW_NEW_LINE=0); running ->
#   quit then updated (FORCE_CLOSE=0 defers 2); fixed but running -> left,
#   0; size, SHA, bundle, version and team mismatches -> 1 with nothing
#   changed; low disk -> 1; per-user copy updated with its owner kept;
#   CE, Toolbox symlink and Spotlight copies reported -> 2; dry run -> 2;
#   API down -> 1; failed copy keeps the old app.
set -u
here=$(cd "$(dirname "$0")" && pwd)
script=$(cd "$here/.." && pwd)/update-intellij.sh
LINE_JSON="$here/fixtures/intellij-releases-2026.2-latest-2026-12-08.json"
NEWEST_JSON="$here/fixtures/intellij-releases-latest-2026-12-08.json"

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

# 2026.2.6's `codesign -dv --verbose=2` (signer and team from the release
# binary; other fields as macOS prints them).
SIG_GOOD='Executable=/Volumes/IntelliJ IDEA/IntelliJ IDEA.app/Contents/MacOS/idea
Identifier=com.jetbrains.intellij
Format=app bundle with Mach-O thin (arm64)
CodeDirectory v=20500 size=1234 flags=0x10000(runtime) hashes=27+7 location=embedded
Signature size=9000
Authority=Developer ID Application: JetBrains s.r.o. (2ZEFAR8TH3)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
Timestamp=Dec 2, 2026 at 5:12:00 AM
Info.plist entries=40
TeamIdentifier=2ZEFAR8TH3
Runtime Version=15.0.0
Sealed Resources version=2 rules=13 files=12000
Internal requirements count=1 size=220'

# ---------------------------------------------------------------- unit ----
(
  export INTELLIJ_UPDATE_SELFTEST=1
  # shellcheck source=/dev/null
  . "$script"
  ufail=0
  u() { if [ "$2" != "$3" ]; then printf 'FAIL %s\n got:  %s\n want: %s\n' "$1" "$2" "$3"; ufail=1; else echo "OK   $1"; fi; }
  y() { if "$@"; then echo y; else echo n; fi; }

  u '2026.2 line, Apple silicon' "$(api_release macM1 < "$LINE_JSON")" \
    '2026.2.6|https://download.jetbrains.com/idea/idea-2026.2.6-aarch64.dmg|1534378493|https://download.jetbrains.com/idea/idea-2026.2.6-aarch64.dmg.sha256'
  u '2026.2 line, Intel' "$(api_release mac < "$LINE_JSON")" \
    '2026.2.6|https://download.jetbrains.com/idea/idea-2026.2.6.dmg|1592925457|https://download.jetbrains.com/idea/idea-2026.2.6.dmg.sha256'
  u 'newest of all' "$(api_release macM1 < "$NEWEST_JSON" | cut -d'|' -f1-2)" \
    '2026.3.1|https://download.jetbrains.com/idea/idea-2026.3.1-aarch64.dmg'
  u 'unknown line -> nothing' "$(echo '{"IIU":[]}' | api_release macM1; echo "rc=$?")" 'rc=1'
  u 'proxy page -> nothing' "$(echo '<html>blocked</html>' | api_release macM1; echo "rc=$?")" 'rc=1'
  u 'real .sha256 parsed' "$(echo 'aac3cdc6d8441b94052473fee37a9679242a36f49f60fdce6cceaa3e7ad46e33 *idea-2026.2.3-aarch64.dmg' | sha_from_file)" \
    'aac3cdc6d8441b94052473fee37a9679242a36f49f60fdce6cceaa3e7ad46e33'
  u 'csmb-060 line' "$(release_line 2026.2.0.1)" '2026.2'
  u 'csmb-060: 2026.2.0.1 below 2026.2.3' "$(y version_ge 2026.2.0.1 2026.2.3)" 'n'
  u 'v3 bug: 2026.2.0.1 is above its pinned 2026.1.1' "$(y version_ge 2026.2.0.1 2026.1.1)" 'y'
  u '2026.2.0.1 above 2026.2' "$(y version_ge 2026.2.0.1 2026.2)" 'y'
  u '2026.2.6 meets 2026.2.3' "$(y version_ge 2026.2.6 2026.2.3)" 'y'

  u 'JetBrains signature accepted' "$(echo "$SIG_GOOD" | y signature_is_jetbrains)" 'y'
  u 'other team ID refused' "$(echo "$SIG_GOOD" | sed 's/2ZEFAR8TH3/ABCDE12345/g' | y signature_is_jetbrains)" 'n'
  u 'team ID only on the Authority line refused' "$(echo "$SIG_GOOD" | sed 's/^TeamIdentifier=.*/TeamIdentifier=ABCDE12345/' | y signature_is_jetbrains)" 'n'
  u 'CE bundle refused' "$(echo "$SIG_GOOD" | sed 's/^Identifier=.*/Identifier=com.jetbrains.intellij.ce/' | y signature_is_jetbrains)" 'n'
  u 'ad-hoc signature refused' "$(printf 'Identifier=com.jetbrains.intellij\nSignature=adhoc\nTeamIdentifier=not set\n' | y signature_is_jetbrains)" 'n'
  exit $ufail
) || fail=1

# ----------------------------------------------------------- end to end ----
fix=$(mktemp -d)
trap 'rm -rf "$fix"' EXIT
APPN="IntelliJ IDEA.app"

make_fixture() {
  rm -rf "$fix/run"; mkdir -p "$fix/run/shims" "$fix/run/state" "$fix/run/logs" "$fix/run/Applications" "$fix/run/Users"
  S="$fix/run/state"; A="$fix/run/Applications"; export S
  : > "$S/calls"
  echo 'fake idea dmg' > "$S/dmg"
  dlen=$(wc -c < "$S/dmg" | tr -d ' ')
  sed -e "s/\"size\":1534378493/\"size\":$dlen/" -e "s/\"size\":1592925457/\"size\":$dlen/" "$LINE_JSON" > "$S/line.json"
  sed -e "s/\"size\":1644731406/\"size\":$dlen/" "$NEWEST_JSON" > "$S/newest.json"
  sha256sum "$S/dmg" | awk '{ print $1 " *idea.dmg" }' > "$S/sha256"
  : > "$S/dmg_version"
  echo com.jetbrains.intellij > "$S/dmg_bundle"
  echo good > "$S/signature"
  echo 99999999 > "$S/df_free"
  echo jdoe > "$S/console"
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
  cat > "$fix/run/shims/df" <<EOF
#!/bin/bash
echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'
echo "/dev/disk3s5 999999999 1 \$(cat "$S/df_free") 1% /"
EOF
  cat > "$fix/run/shims/curl" <<EOF
#!/bin/bash
echo "curl \$*" >> "$S/calls"
out=""; url=""
while [ \$# -gt 0 ]; do case "\$1" in -o) out="\$2"; shift ;; http*) url="\$1" ;; esac; shift; done
case "\$url" in
  *products/releases*) [ -e "$S/api_down" ] && exit 22
     case "\$url" in
       *majorVersion=2026.2) cp "$S/line.json" "\$out" ;;
       *majorVersion=*) echo '{"IIU":[]}' > "\$out" ;;
       *) cp "$S/newest.json" "\$out" ;;
     esac ;;
  *.dmg.sha256) cp "$S/sha256" "\$out" ;;
  *.dmg) [ -s "$S/running_during_download" ] && cat "$S/running_during_download" >> "$S/running"
         cp "$S/dmg" "\$out"; [ -e "$S/tamper" ] && echo x >> "\$out"
         case "\$url" in *2026.3.1*) echo 2026.3.1 ;; *) echo 2026.2.6 ;; esac > "$S/dmg_served" ;;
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
    v=\$(cat "$S/dmg_version"); [ -n "\$v" ] || v=\$(cat "$S/dmg_served")
    mkdir -p "\$mp/$APPN/Contents/MacOS"
    printf 'CFBundleShortVersionString=%s\nCFBundleIdentifier=%s\nLSMinimumSystemVersion=10.13\n' \
      "\$v" "\$(cat "$S/dmg_bundle")" > "\$mp/$APPN/Contents/Info.plist"
    echo bin > "\$mp/$APPN/Contents/MacOS/idea"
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
      printf '%s\n' 'Identifier=com.jetbrains.intellij' 'Authority=Developer ID Application: Evil LLC (ABCDE12345)' 'TeamIdentifier=ABCDE12345' >&2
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
  printf '#!/bin/bash\necho 501\n' > "$fix/run/shims/id"
  # launchctl asuser <uid> sudo -u <user> osascript -e '...quit'
  cat > "$fix/run/shims/launchctl" <<EOF
#!/bin/bash
echo "launchctl \$*" >> "$S/calls"
[ -e "$S/quit_works" ] && : > "$S/running"
exit 0
EOF
  chmod +x "$fix/run/shims/"*
}
ij_app() {  # dir version [owner] [name]
  n="${4:-$APPN}"
  mkdir -p "$1/$n/Contents/MacOS"
  printf 'CFBundleShortVersionString=%s\nCFBundleIdentifier=com.jetbrains.intellij\n' "$2" > "$1/$n/Contents/Info.plist"
  echo old > "$1/$n/Contents/MacOS/idea"
  [ -n "${3:-}" ] && echo "$3" > "$1/$n/.owner"
  return 0
}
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
L="$fix/run/logs/intellij_update.log"

# csmb-060 (2026-12-08): 2026.2.0.1 in /Applications on Apple silicon.
# v3 logged "Already at or above 2026.1.1" here and exited 0.
make_fixture; ij_app "$A" 2026.2.0.1 jdoe:staff
run_script env; rc=$?
check 'csmb-060: 2026.2.0.1 updated and verified -> 0' "$rc" '0'
check 'csmb-060: app reads 2026.2.6' "$(ver_of "$A/$APPN")" '2026.2.6'
check_grep 'csmb-060: line asked of the API' 'curl .*products/releases\?code=IIU&type=release&latest=true&majorVersion=2026.2' "$S/calls"
check_grep 'csmb-060: newest 2026.2.x DMG' 'curl .*https://download.jetbrains.com/idea/idea-2026.2.6-aarch64.dmg$' "$S/calls"
check_grep 'csmb-060: SHA from JetBrains' 'curl .*idea-2026.2.6-aarch64.dmg.sha256' "$S/calls"
check_grep 'size and SHA logged' 'size and SHA-256 match JetBrains' "$L"
check_grep 'mounted read-only, hidden' '^hdiutil attach -nobrowse -readonly -noautoopen -mountpoint ' "$S/calls"
check_grep 'deep strict verify' "^codesign --verify --deep --strict .*/mnt/$APPN\$" "$S/calls"
check_grep 'signer logged' 'Signature: Developer ID Application: JetBrains s.r.o. \(2ZEFAR8TH3\)' "$L"
check_grep 'owner kept' "^chown -R jdoe:staff $A/$APPN.new." "$S/calls"
check_grep 'verified line' "$APPN  2026.2.6  OK" "$L"
check_nogrep 'did not jump to 2026.3' 'idea-2026.3' "$S/calls"
check 'no temp copies left' "$(find "$A" -maxdepth 1 -name "$APPN.*" | wc -l | tr -d ' ')" '0'
check 'work dir cleaned up' "$([ -e "$fix/run/work" ] && echo present || echo gone)" 'gone'

make_fixture; ij_app "$A" 2026.2.6
run_script env; rc=$?
check 'newest on its line -> 0' "$rc" '0'
check_nogrep 'newest: no DMG download' 'curl .*\.dmg$' "$S/calls"

make_fixture
run_script env; rc=$?
check 'not installed -> 0' "$rc" '0'
check_nogrep 'not installed: no API call' '^curl' "$S/calls"

# A line JetBrains no longer answers for (or with nothing >= MIN_VERSION).
make_fixture; ij_app "$A" 2025.1.4
run_script env; rc=$?
check 'old line -> newest line, 0' "$rc" '0'
check 'old line reads 2026.3.1' "$(ver_of "$A/$APPN")" '2026.3.1'
check_grep 'new line explained' 'moving to the newest line, 2026.3.1 \(a perpetual fallback license may not cover it\)' "$L"

make_fixture; ij_app "$A" 2025.1.4
run_script env ALLOW_NEW_LINE=0; rc=$?
check 'old line, ALLOW_NEW_LINE=0 -> 2' "$rc" '2'
check 'ALLOW_NEW_LINE=0 leaves it' "$(ver_of "$A/$APPN")" '2025.1.4'
check_grep 'ALLOW_NEW_LINE=0 named' 'has no release >= 2026.2.3 on its line; ALLOW_NEW_LINE=0' "$L"

make_fixture; ij_app "$A" 2026.2.0.1
sed -i 's/^\[ "\$2" = hw.optional.arm64 \] && echo 1$/exit 1/' "$fix/run/shims/sysctl"
run_script env; rc=$?
check 'Intel -> 0' "$rc" '0'
check_grep 'Intel DMG' 'curl .*idea-2026.2.6.dmg$' "$S/calls"

# Running: quit request as the console user works.
make_fixture; ij_app "$A" 2026.2.0.1; echo "$A/$APPN/Contents/MacOS/idea" > "$S/running"; touch "$S/quit_works"
run_script env; rc=$?
check 'running, quit works -> 0' "$rc" '0'
check_grep 'quit asked as the console user' "^launchctl asuser 501 sudo -u jdoe osascript -e tell application \"$A/$APPN\" to quit" "$S/calls"
check_nogrep 'quit works: no TERM' '^kill' "$S/calls"
check 'quit works: app reads 2026.2.6' "$(ver_of "$A/$APPN")" '2026.2.6'

make_fixture; ij_app "$A" 2026.2.0.1; echo "$A/$APPN/Contents/MacOS/idea" > "$S/running"
run_script env; rc=$?
check 'running, quit ignored -> TERM -> 0' "$rc" '0'
check_grep 'TERM sent' '^kill 999999$' "$S/calls"
check_nogrep 'no KILL needed' '^kill -9' "$S/calls"

make_fixture; ij_app "$A" 2026.2.0.1; echo "$A/$APPN/Contents/MacOS/idea" > "$S/running"; touch "$S/term_ignored"
run_script env; rc=$?
check 'will not stop -> 2' "$rc" '2'
check_grep 'KILL tried' '^kill -9 999999$' "$S/calls"
check 'will not stop: app untouched' "$(ver_of "$A/$APPN")" '2026.2.0.1'

make_fixture; ij_app "$A" 2026.2.0.1; echo "$A/$APPN/Contents/MacOS/idea" > "$S/running"
run_script env FORCE_CLOSE=0; rc=$?
check 'FORCE_CLOSE=0 running -> defer 2' "$rc" '2'
check_nogrep 'FORCE_CLOSE=0: no DMG download' 'curl .*\.dmg$' "$S/calls"
check_grep 'FORCE_CLOSE=0: reason in the summary' "  - .*$APPN 2026.2.0.1 is in use \\(pid 999999\\)" "$L"

make_fixture; ij_app "$A" 2026.2.3; echo "$A/$APPN/Contents/MacOS/idea" > "$S/running"
run_script env; rc=$?
check 'fixed but running -> left alone, 0' "$rc" '0'
check_nogrep 'fixed but running: not quit' '^(kill|launchctl)' "$S/calls"
check 'fixed but running: untouched' "$(ver_of "$A/$APPN")" '2026.2.3'

make_fixture; ij_app "$A" 2026.2.3
run_script env; rc=$?
check 'fixed, closed, newer patch -> updated, 0' "$rc/$(ver_of "$A/$APPN")" '0/2026.2.6'

make_fixture; ij_app "$A" 2026.2.0.1; echo "$A/$APPN/Contents/MacOS/idea" > "$S/running_during_download"
run_script env FORCE_CLOSE=0; rc=$?
check 'opened during download, FORCE_CLOSE=0 -> 2' "$rc" '2'
check_nogrep 'opened during download: no copy' '^ditto' "$S/calls"

make_fixture; ij_app "$A" 2026.2.0.1; touch "$S/tamper"
run_script env; rc=$?
check 'size mismatch -> 1' "$rc" '1'
check_grep 'size mismatch named' 'the API says [0-9]+ \(proxy block page or truncated\)' "$L"
check_nogrep 'size mismatch: not mounted' '^hdiutil attach' "$S/calls"
check 'size mismatch: app untouched' "$(ver_of "$A/$APPN")" '2026.2.0.1'

make_fixture; ij_app "$A" 2026.2.0.1; echo '0000000000000000000000000000000000000000000000000000000000000000 *idea.dmg' > "$S/sha256"
run_script env; rc=$?
check 'SHA mismatch -> 1' "$rc" '1'
check_nogrep 'SHA mismatch: not mounted' '^hdiutil attach' "$S/calls"

make_fixture; ij_app "$A" 2026.2.0.1; echo 2026.2.5 > "$S/dmg_version"
run_script env; rc=$?
check 'DMG holds another version -> 1' "$rc" '1'
check_grep 'DMG version named' "the DMG's $APPN is com.jetbrains.intellij 2026.2.5, not com.jetbrains.intellij 2026.2.6" "$L"
check_nogrep 'wrong DMG: no copy' '^ditto' "$S/calls"
check_grep 'wrong DMG: still detached' '^hdiutil detach -force ' "$S/calls"

make_fixture; ij_app "$A" 2026.2.0.1; echo other > "$S/signature"
run_script env; rc=$?
check 'other team ID -> 1' "$rc" '1'
check_grep 'other signer logged' 'Developer ID Application: Evil LLC \(ABCDE12345\)' "$L"
check_nogrep 'other team ID: no copy' '^ditto' "$S/calls"

make_fixture; ij_app "$A" 2026.2.0.1; echo broken > "$S/signature"
run_script env; rc=$?
check 'signature does not verify -> 1' "$rc" '1'

make_fixture; ij_app "$A" 2026.2.0.1; echo 0 > "$S/df_free"
run_script env; rc=$?
check 'low disk -> 1' "$rc" '1'
check_grep 'low disk named' 'not enough free disk for 2026.2.6' "$L"
check_nogrep 'low disk: no DMG download' 'curl .*\.dmg$' "$S/calls"

make_fixture; ij_app "$A" 2026.2.0.1; touch "$S/api_down"
run_script env; rc=$?
check 'API down -> 1' "$rc" '1'
check_grep 'API problem named' 'could not read the JetBrains releases API' "$L"

make_fixture; ij_app "$A" 2026.2.0.1
run_script env DRY_RUN=1; rc=$?
check 'dry run -> 2' "$rc" '2'
check_nogrep 'dry run: no DMG download' 'curl .*\.dmg$' "$S/calls"
check_grep 'dry run says what it would do' "\\[DRY_RUN\\] would replace .*$APPN \\(2026.2.0.1\\) with 2026.2.6" "$L"

U="$fix/run/Users/jdoe/Applications"
make_fixture; ij_app "$A" 2026.2.6; ij_app "$U" 2026.2.0.1 jdoe:staff
run_script env; rc=$?
check 'old per-user copy -> 0' "$rc" '0'
check 'per-user copy reads 2026.2.6' "$(ver_of "$U/$APPN")" '2026.2.6'
check_grep 'per-user owner kept' "^chown -R jdoe:staff $U/$APPN.new." "$S/calls"
check 'machine copy not re-copied' "$(grep -c "^ditto .* $A/" "$S/calls")" '0'

make_fixture; ij_app "$A" 2026.2.0.1; ij_app "$U" 2026.2.0.1 jdoe:staff
run_script env; rc=$?
check 'two copies, one download -> 0' "$rc/$(grep -c 'curl .*\.dmg$' "$S/calls")" '0/1'

make_fixture; mkdir -p "$fix/run/Toolbox"; ij_app "$fix/run/Toolbox" 2026.2.0.1; mkdir -p "$U"; ln -s "$fix/run/Toolbox/$APPN" "$U/$APPN"
run_script env; rc=$?
check 'Toolbox symlink -> reported, 2' "$rc" '2'
check_grep 'Toolbox named' 'is a symlink \(2026.2.0.1\); update it in JetBrains Toolbox' "$L"
check 'Toolbox copy untouched' "$(ver_of "$fix/run/Toolbox/$APPN")" '2026.2.0.1'

make_fixture; ij_app "$A" 2024.3.5 '' 'IntelliJ IDEA CE.app'
run_script env; rc=$?
check 'CE only -> reported, 2' "$rc" '2'
check_grep 'CE named' 'the Community line ended at 2025.3' "$L"
check_nogrep 'CE: no download' '^curl' "$S/calls"

D="$fix/run/Downloads"
make_fixture; ij_app "$A" 2026.2.6; mkdir -p "$D"; ij_app "$D" 2026.2.0.1
printf '%s\n' "$D/$APPN" "$A/$APPN" > "$S/mdfind"
run_script env; rc=$?
check 'old copy elsewhere -> 2' "$rc" '2'
check_grep 'Spotlight copy in the summary' "  - .*Downloads/$APPN is 2026.2.0.1 \\(< 2026.2.3\\) and is not in /Applications" "$L"

make_fixture; ij_app "$A" 2026.2.0.1
printf '#!/bin/bash\necho "ditto $*" >> "%s/calls"\nexit 1\n' "$S" > "$fix/run/shims/ditto"
run_script env; rc=$?
check 'copy failure -> 2' "$rc" '2'
check 'copy failure: old app kept' "$(ver_of "$A/$APPN")" '2026.2.0.1'
check 'copy failure: no temp copy left' "$(find "$A" -maxdepth 1 -name "$APPN.*" | wc -l | tr -d ' ')" '0'

if [ "$fail" -ne 0 ]; then echo "tests failed"; exit 1; fi
echo "All tests passed"
exit 0
