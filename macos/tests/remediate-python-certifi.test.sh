# Tests for remediate-python-certifi.sh.
# Run: bash macos/tests/remediate-python-certifi.test.sh
#
# Unit checks for the pip.conf editors, the subject/CN parser, the dist-info
# classifier (versions from the 2026-12-15 SentinelOne findings: Apple CLT
# pip 21.2.4 on Python 3.9, CSMB-060 venv pip 26.0 on 3.14, CSMB-067 uv
# Python 3.12 pip 26.0.1, fixed pip 26.2.2 / certifi 2026.11.20), then
# end-to-end runs against a fake `security` keychain export (real
# certificates made with openssl), a fake Apple python3 and a fake disk:
#   Apple pip only -> 0, bundle without emSign / AAA, Zscaler kept, existing
#   pip.conf keys kept, old cert replaced and backed up; uv pip 26.0.1 -> 2;
#   old standalone certifi -> 2; per-user cert override -> 2; no Zscaler ->
#   2; tiny keychain -> 1 with nothing written; dry run -> 2 with nothing
#   written; undo -> cert line and bundle removed, other keys kept.
set -u
here=$(cd "$(dirname "$0")" && pwd)
script=$(cd "$here/.." && pwd)/remediate-python-certifi.sh
OPENSSL=$(command -v openssl) || { echo "SKIP: openssl not found"; exit 0; }

fail=0
check() {
  if [ "$2" != "$3" ]; then printf 'FAIL %s\n got:  %s\n want: %s\n' "$1" "$2" "$3"; fail=1; else echo "OK   $1"; fi
}
check_grep() {
  if grep -qE -- "$2" "$3"; then echo "OK   $1"; else echo "FAIL $1 (no /$2/ in $3)"; fail=1; fi
}
check_nogrep() {
  if grep -qE -- "$2" "$3" 2>/dev/null; then echo "FAIL $1 (/$2/ found in $3)"; fail=1; else echo "OK   $1"; fi
}

fix=$(mktemp -d)
trap 'rm -rf "$fix"' EXIT

mkcert() {  # $1 = CN, appends a self-signed cert to $2
  "$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
    -subj "/C=US/O=Test/CN=$1" -keyout /dev/null -out "$fix/one.pem" >/dev/null 2>&1 &&
    cat "$fix/one.pem" >> "$2"
}
: > "$fix/keychain-full.pem"
mkcert 'emSign ECC Root CA - G3' "$fix/keychain-full.pem"
mkcert 'AAA Certificate Services' "$fix/keychain-full.pem"
mkcert 'emSign Root CA - G1' "$fix/keychain-full.pem"
mkcert 'Zscaler Root CA' "$fix/keychain-full.pem"
i=1; while [ $i -le 52 ]; do mkcert "Test Public Root $i" "$fix/keychain-full.pem"; i=$((i + 1)); done
check 'fixture: 56 certificates' "$(grep -c 'BEGIN CERTIFICATE' "$fix/keychain-full.pem")" '56'

# ---------------------------------------------------------------- unit ----
(
  export CERTIFI_REMEDIATE_SELFTEST=1 OPENSSL_BIN="$OPENSSL"
  # shellcheck source=/dev/null
  . "$script"
  ufail=0
  u() { if [ "$2" != "$3" ]; then printf 'FAIL %s\n got:  %s\n want: %s\n' "$1" "$2" "$3"; ufail=1; else echo "OK   $1"; fi; }
  B='/Library/Application Support/CompoSecure/pip-ca-bundle.pem'

  u 'empty pip.conf gets a [global] cert' "$(printf '' | set_pip_cert "$B")" "[global]
cert = $B"
  u 'other keys and sections kept, old cert replaced' \
    "$(printf '[global]\nindex-url = https://pypi.example/simple\ncert = /old.pem\n\n[install]\nuser = false\n' | set_pip_cert "$B")" \
    "[global]
cert = $B
index-url = https://pypi.example/simple

[install]
user = false"
  u 'cert in another section left alone' "$(printf '[install]\ncert = /x.pem\n' | set_pip_cert "$B")" "[install]
cert = /x.pem
[global]
cert = $B"
  u 'cert: form and whitespace replaced' "$(printf '[global]\n  cert:/a.pem\n' | set_pip_cert "$B")" "[global]
cert = $B"
  u 'set twice is unchanged' "$(printf '[global]\ntimeout = 60\n' | set_pip_cert "$B" | set_pip_cert "$B")" "[global]
cert = $B
timeout = 60"
  u 'read [global] cert' "$(printf '[install]\ncert = /x\n[global]\ncert = %s  \n' "$B" | pip_conf_cert)" "$B"
  u 'no cert -> nothing' "$(printf '[global]\ntimeout = 60\n' | pip_conf_cert)" ''
  u 'undo removes only our cert' "$(printf '[global]\ncert = %s\ntimeout = 60\n' "$B" | unset_pip_cert "$B")" "[global]
timeout = 60"
  u 'undo keeps a cert someone else set' "$(printf '[global]\ncert = /corp.pem\n' | unset_pip_cert "$B")" "[global]
cert = /corp.pem"

  u 'LibreSSL subject line' "$(echo 'subject= /C=IN/O=eMudhra Technologies Limited/OU=emSign PKI/CN=emSign ECC Root CA - G3' | cn_of_subject)" 'emSign ECC Root CA - G3'
  u 'OpenSSL 3 subject line' "$(echo 'subject=C = IN, OU = emSign PKI, O = eMudhra Technologies Limited, CN = emSign ECC Root CA - G3' | cn_of_subject)" 'emSign ECC Root CA - G3'
  u 'CN followed by more fields' "$(echo 'subject= /CN=AAA Certificate Services/emailAddress=x@y' | cn_of_subject)" 'AAA Certificate Services'

  u 'filter drops both distrusted roots' "$(filter_bundle 'emSign ECC Root CA - G3;AAA Certificate Services' < "$fix/keychain-full.pem" 2>/dev/null | grep -c 'BEGIN CERTIFICATE')" '54'
  u 'filter reports what it removed' "$(filter_bundle 'emSign ECC Root CA - G3;AAA Certificate Services' < "$fix/keychain-full.pem" 2>&1 >/dev/null | tr '\n' '|')" 'emSign ECC Root CA - G3|AAA Certificate Services|'
  u 'unaffected emSign root kept' "$(filter_bundle 'emSign ECC Root CA - G3' < "$fix/keychain-full.pem" 2>/dev/null > "$fix/f.pem"; distrusted_in "$fix/f.pem" 'emSign Root CA - G1')" 'emSign Root CA - G1'
  u 'empty distrust list keeps everything' "$(filter_bundle '' < "$fix/keychain-full.pem" 2>/dev/null | grep -c 'BEGIN CERTIFICATE')" '56'

  CLT='/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/site-packages'
  XC='/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/site-packages'
  u 'CLT pip fields' "$(dist_info_fields "$CLT/pip-21.2.4.dist-info")" 'pip|21.2.4|3.9|1'
  u 'Xcode pip is Apple' "$(dist_info_fields "$XC/pip-21.2.4.dist-info")" 'pip|21.2.4|3.9|1'
  u 'Apple CLT pip 21.2.4 -> apple' "$(classify_dist 'pip|21.2.4|3.9|1')" 'apple'
  u 'CSMB-060 venv pip 26.0 on 3.14 -> upgrade' "$(classify_dist "$(dist_info_fields /Users/u/tmp/venv/lib/python3.14/site-packages/pip-26.0.dist-info)")" 'upgrade-pip'
  u 'CSMB-067 uv pip 26.0.1 on 3.12 -> upgrade' "$(classify_dist "$(dist_info_fields /Users/u/.local/share/uv/python/cpython-3.12.8-macos-aarch64-none/lib/python3.12/site-packages/pip-26.0.1.dist-info)")" 'upgrade-pip'
  u 'pip 26.2.2 -> fixed' "$(classify_dist 'pip|26.2.2|3.12|0')" 'fixed'
  u 'pip 26.3 -> fixed' "$(classify_dist 'pip|26.3|3.13|0')" 'fixed'
  u 'pip 23.3.1 (no truststore) -> covered' "$(classify_dist 'pip|23.3.1|3.11|0')" 'covered'
  u 'pip 26.0.1 on python.org 3.9 -> covered' "$(classify_dist 'pip|26.0.1|3.9|0')" 'covered'
  u 'certifi 2026.11.20 -> fixed' "$(classify_dist 'certifi|2026.11.20|3.14|0')" 'fixed'
  u 'certifi 2026.10.18 (removed all emSign) -> upgrade' "$(classify_dist 'certifi|2026.10.18|3.12|0')" 'upgrade-certifi'
  u 'certifi 2026.7.22 -> upgrade' "$(classify_dist 'certifi|2026.7.22|3.12|0')" 'upgrade-certifi'
  u 'unreadable version -> unknown' "$(classify_dist 'pip|21.2.4.dev0|3.9|0')" 'unknown'
  mkdir -p "$fix/u/env/bin" "$fix/u/brew/bin" "$fix/u/brew/opt/python@3.11"
  : > "$fix/u/env/bin/python3.12"; chmod +x "$fix/u/env/bin/python3.12"
  : > "$fix/u/brew/bin/python3.12"; chmod +x "$fix/u/brew/bin/python3.12"
  u 'env python: versioned interpreter' "$(env_python "$fix/u/env" 3.12)" "$fix/u/env/bin/python3.12"
  u 'env python: no version -> python3' "$(env_python "$fix/u/env" '')" "$fix/u/env/bin/python3"
  export BREW_PREFIXES="/nowhere $fix/u/brew"
  u 'brew site-packages without its Python -> orphan' "$(brew_orphan "$fix/u/brew/lib/python3.13/site-packages/pip-25.0.dist-info" 3.13 && echo y || echo n)" 'y'
  u 'brew site-packages with bin/python3.12 -> live' "$(brew_orphan "$fix/u/brew/lib/python3.12/site-packages/pip-25.0.dist-info" 3.12 && echo y || echo n)" 'n'
  u 'brew site-packages with opt/python@3.11 -> live' "$(brew_orphan "$fix/u/brew/lib/python3.11/site-packages/pip-25.0.dist-info" 3.11 && echo y || echo n)" 'n'
  u 'Cellar path is never an orphan' "$(brew_orphan "$fix/u/brew/Cellar/python@3.13/3.13.1/lib/python3.13/site-packages/pip-25.0.dist-info" 3.13 && echo y || echo n)" 'n'
  u 'venv is never an orphan' "$(brew_orphan "/Users/u/myenv/lib/python3.13/site-packages/pip-25.0.dist-info" 3.13 && echo y || echo n)" 'n'
  mkdir -p "$fix/s/pip-24.0.dist-info" "$fix/s/pip-26.2.2.dist-info" "$fix/s/pip" "$fix/s/certifi-2024.2.2.dist-info" "$fix/s/certifi"
  printf '__version__ = "26.2.2"\n' > "$fix/s/pip/__init__.py"
  printf "__version__ = '2024.2.2'\n" > "$fix/s/certifi/__init__.py"
  u 'module version, double quotes' "$(module_version "$fix/s" pip)" '26.2.2'
  u 'module version, single quotes' "$(module_version "$fix/s" certifi)" '2024.2.2'
  u 'module version, no package' "$(module_version "$fix/s" nope)" ''
  u 'old pip record next to the live one -> stale' "$(stale_dist "$fix/s/pip-24.0.dist-info" pip 24.0 && echo y || echo n)" 'y'
  u 'live pip record -> not stale' "$(stale_dist "$fix/s/pip-26.2.2.dist-info" pip 26.2.2 && echo y || echo n)" 'n'
  u 'lone old certifi matching its code -> not stale' "$(stale_dist "$fix/s/certifi-2024.2.2.dist-info" certifi 2024.2.2 && echo y || echo n)" 'n'
  rm -f "$fix/s/pip/__init__.py"
  u 'unreadable code version -> not stale' "$(stale_dist "$fix/s/pip-24.0.dist-info" pip 24.0 && echo y || echo n)" 'n'
  u 'user site 3.9 fields' "$(dist_info_fields /Users/janderson/Library/Python/3.9/lib/python/site-packages/pip-25.2.dist-info)" 'pip|25.2|3.9|0'
  u 'CSMB-047 user-site pip 25.2 on 3.9 -> covered' "$(classify_dist 'pip|25.2|3.9|0')" 'covered'
  u 'CSMB-047 user-site pip 25.2 on 3.11 -> upgrade' "$(classify_dist "$(dist_info_fields /Users/janderson/Library/Python/3.11/lib/python/site-packages/pip-25.2.dist-info)")" 'upgrade-pip'
  u 'free-threaded python3.15t fields' "$(dist_info_fields /opt/homebrew/lib/python3.15t/site-packages/certifi-2026.11.20.dist-info)" 'certifi|2026.11.20|3.15|0'
  mkdir -p "$fix/t/brew/bin" "$fix/t/pyorg/Versions/3.12/bin" "$fix/t/clt/Versions/3.9"
  : > "$fix/t/brew/bin/python3.11"; : > "$fix/t/pyorg/Versions/3.12/bin/python3.12"
  chmod +x "$fix/t/brew/bin/python3.11" "$fix/t/pyorg/Versions/3.12/bin/python3.12"
  (
    export BREW_PREFIXES="$fix/t/brew" PYORG_FRAMEWORK="$fix/t/pyorg" APPLE_PY_FRAMEWORKS="/nowhere $fix/t/clt"
    u 'user site 3.9 -> Apple python3' "$(user_site_target /Users/ddecamp/Library/Python/3.9/lib/python/site-packages/certifi-2026.4.22.dist-info 3.9)" 'ddecamp|/usr/bin/python3|'
    u 'user site 3.11 -> Homebrew python, PEP 668 flag' "$(user_site_target /Users/janderson/Library/Python/3.11/lib/python/site-packages/pip-25.2.dist-info 3.11)" "janderson|$fix/t/brew/bin/python3.11| --break-system-packages"
    u 'user site 3.12 -> python.org framework' "$(user_site_target /Users/Shared/x/Library/Python/3.12/lib/python/site-packages/pip-25.2.dist-info 3.12)" "x|$fix/t/pyorg/Versions/3.12/bin/python3.12|"
    u 'user site 3.8, no interpreter -> python3.8' "$(user_site_target /Users/u/Library/Python/3.8/lib/python/site-packages/pip-25.2.dist-info 3.8)" 'u|python3.8|'
    exit $ufail
  ) || ufail=1
  u 'env root' "$(env_root /Users/u/proj/.venv/lib/python3.12/site-packages/pip-26.0.dist-info)" '/Users/u/proj/.venv'
  exit $ufail
) || fail=1

# ----------------------------------------------------------- end to end ----
CLTSP='Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/site-packages'

make_fixture() {
  rm -rf "$fix/run"; R="$fix/run"
  mkdir -p "$R/shims" "$R/logs" "$R/conf" "$R/Users/ddecamp" "$R/$CLTSP/pip-21.2.4.dist-info"
  cp "$fix/keychain-full.pem" "$R/keychain.pem"
  : > "$R/System.keychain"
  cat > "$R/shims/security" <<EOF
#!/bin/bash
[ "\$1 \$2 \$3" = "find-certificate -a -p" ] && cat "$R/keychain.pem"
exit 0
EOF
  # Apple python3: answers `-m pip config list` from the site pip.conf.
  cat > "$R/shims/python3" <<EOF
#!/bin/bash
[ "\$*" = "-m pip config list" ] || exit 1
c=\$(sed -n 's/^cert = //p' "$R/conf/pip.conf" 2>/dev/null | head -n 1)
[ -n "\$c" ] && echo "global.cert='\$c'"
exit 0
EOF
  chmod +x "$R/shims/security" "$R/shims/python3"
}

nbak() { set -- "$R"/conf/pip.conf.bak.*; if [ -e "$1" ]; then echo $#; else echo 0; fi; }

run() {
  LOG_DIR="$R/logs" USERS_DIR="$R/Users" SCAN_ROOTS="$R/Users $R/Library" \
  KEYCHAINS="$R/System.keychain" SECURITY_BIN="$R/shims/security" OPENSSL_BIN="$OPENSSL" \
  PYTHON_CANDIDATES="$R/shims/python3" PIP_CONF="$R/conf/pip.conf" BUNDLE="$R/conf/ca/pip-ca-bundle.pem" \
  "$@" bash "$script" > "$R/out.txt" 2>&1
  echo $?
}

# Apple pip only, existing pip.conf with another cert and index-url.
make_fixture
printf '[global]\nindex-url = https://pypi.example/simple\ncert = /etc/old.pem\n' > "$R/conf/pip.conf"
check 'Apple pip only -> 0' "$(run env)" '0'
check_grep 'site cert points at the bundle' "^cert = $R/conf/ca/pip-ca-bundle.pem\$" "$R/conf/pip.conf"
check_grep 'index-url kept' '^index-url = https://pypi.example/simple$' "$R/conf/pip.conf"
check_nogrep 'old cert gone' '/etc/old.pem' "$R/conf/pip.conf"
check 'old pip.conf backed up' "$(nbak)" '1'
check 'bundle has 54 certificates' "$(grep -c 'BEGIN CERTIFICATE' "$R/conf/ca/pip-ca-bundle.pem")" '54'
check 'bundle has no distrusted root' "$("$OPENSSL" crl2pkcs7 -nocrl -certfile "$R/conf/ca/pip-ca-bundle.pem" | "$OPENSSL" pkcs7 -print_certs -noout | grep -c 'emSign ECC Root CA - G3\|AAA Certificate Services')" '0'
check_grep 'Zscaler kept' 'Zscaler root present' "$R/out.txt"
check_grep 'pip config verified through Apple python3' "pip config list: global.cert=" "$R/out.txt"
check_grep 'Apple pip reported as apple' 'apple +pip 21.2.4 .*CommandLineTools' "$R/out.txt"
check_grep 'RESULT ok' 'RESULT: every pip on this Mac now verifies' "$R/out.txt"
check 'bundle mode 644' "$(stat -c %a "$R/conf/ca/pip-ca-bundle.pem" 2>/dev/null || stat -f %Lp "$R/conf/ca/pip-ca-bundle.pem")" '644'
check 'second run -> 0, no new backup' "$(sleep 1; run env)/$(nbak)" '0/1'

# CSMB-067: uv-managed Python 3.12 with pip 26.0.1, and a fixed venv.
make_fixture
mkdir -p "$R/Users/ddecamp/.local/share/uv/python/cpython-3.12.8-macos-aarch64-none/lib/python3.12/site-packages/pip-26.0.1.dist-info" \
         "$R/Users/ddecamp/proj/.venv/lib/python3.12/site-packages/pip-26.2.2.dist-info" \
         "$R/Users/ddecamp/proj/.venv/lib/python3.12/site-packages/certifi-2026.11.20.dist-info"
check 'uv pip 26.0.1 -> 2' "$(run env)" '2'
check_grep 'upgrade command for the uv Python' 'UPGRADE +pip 26.0.1 .*cpython-3.12.8.* -m pip install --upgrade' "$R/out.txt"
check_grep 'fixed venv reported ok' 'ok +pip 26.2.2 .*proj/.venv' "$R/out.txt"
check_grep 'site cert still written' '^cert = ' "$R/conf/pip.conf"

# Old standalone certifi.
make_fixture
mkdir -p "$R/Users/ddecamp/app/venv/lib/python3.11/site-packages/certifi-2026.7.22.dist-info"
check 'certifi 2026.7.22 -> 2' "$(run env)" '2'
check_grep 'certifi upgrade named with its Python' 'certifi 2026.7.22 \(Python 3.11\) in .*app/venv/lib/python3.11/site-packages needs 2026.10.19' "$R/out.txt"

# CSMB-010: two pip 25.0 copies in Homebrew's lib/pythonX.Y -- one whose
# Python is still installed, one left behind by an uninstalled python@3.13.
make_fixture
mkdir -p "$R/opt/homebrew/bin" "$R/opt/homebrew/lib/python3.12/site-packages/pip-25.0.dist-info" \
         "$R/opt/homebrew/lib/python3.13/site-packages/pip-25.0.dist-info" \
         "$R/opt/homebrew/Cellar/python@3.12/3.12.16/lib/python3.12/site-packages/pip-26.2.2.dist-info"
: > "$R/opt/homebrew/bin/python3.12"; chmod +x "$R/opt/homebrew/bin/python3.12"
check 'Homebrew stale pips -> 2' "$(run env SCAN_ROOTS="$R/Users $R/Library $R/opt" BREW_PREFIXES="$R/opt/homebrew")" '2'
check_grep 'live Homebrew Python: upgrade with its interpreter' "UPGRADE +pip 25.0 +\(Python 3.12\) +$R/opt/homebrew/lib/python3.12/site-packages -> run $R/opt/homebrew/bin/python3.12 -m pip install --upgrade --break-system-packages 'pip>=26.2.2'" "$R/out.txt"
check_grep 'uninstalled Homebrew Python: orphan' "ORPHAN +pip 25.0 +\(Python 3.13\) .*rm -rf '$R/opt/homebrew/lib/python3.13'" "$R/out.txt"
check_nogrep 'orphan not listed as an upgrade' 'UPGRADE.*python3.13' "$R/out.txt"
check_grep 'Cellar pip ok with version' "ok +pip 26.2.2 +\(Python 3.12\) +$R/opt/homebrew/Cellar" "$R/out.txt"

# Caches are not environments.
make_fixture
mkdir -p "$R/Users/ddecamp/Library/Caches/pip/x/lib/python3.12/site-packages/pip-26.0.dist-info"
check 'pip under Library/Caches ignored -> 0' "$(run env)" '0'

# Per-user override.
make_fixture
mkdir -p "$R/Users/ddecamp/.config/pip"
printf '[global]\ncert = /Users/ddecamp/my.pem\n' > "$R/Users/ddecamp/.config/pip/pip.conf"
check 'per-user cert override -> 2' "$(run env)" '2'
check_grep 'override named' 'OVERRIDE .*ddecamp/.config/pip/pip.conf sets cert' "$R/out.txt"

# No Zscaler root in the keychain.
make_fixture
: > "$R/keychain.pem"
i=1; while [ $i -le 60 ]; do mkcert "Filler Root $i" "$R/keychain.pem"; i=$((i + 1)); done
check 'no Zscaler -> 2' "$(run env)" '2'
check_grep 'Zscaler warning' 'no Zscaler certificate' "$R/out.txt"

# Tiny keychain export.
make_fixture
: > "$R/keychain.pem"; mkcert 'Zscaler Root CA' "$R/keychain.pem"
check 'tiny keychain -> 1' "$(run env)" '1'
check 'nothing written' "$(ls "$R/conf")" ''

# Dry run.
make_fixture
check 'dry run -> 2' "$(run env DRY_RUN=1)" '2'
check 'dry run wrote nothing' "$(ls "$R/conf")" ''
check_grep 'dry run shows the config' '\[DRY_RUN\] Would write' "$R/out.txt"

# Undo.
make_fixture
printf '[global]\ntimeout = 60\n' > "$R/conf/pip.conf"
run env > /dev/null
check 'undo -> 0' "$(run env UNDO=1)" '0'
check_nogrep 'undo removed our cert' '^cert = ' "$R/conf/pip.conf"
check_grep 'undo kept timeout' '^timeout = 60$' "$R/conf/pip.conf"
check 'undo removed the bundle' "$([ -e "$R/conf/ca/pip-ca-bundle.pem" ] && echo present || echo gone)" 'gone'

# CSMB-017: Homebrew python3.13 site-packages holds pip-24.3.1.dist-info
# left behind next to the live pip 26.2.2, and python3.12 a covered pip 24.0
# record next to 26.2.2; a real old certifi stays an UPGRADE.
make_fixture
H="$R/opt/homebrew"
mkdir -p "$H/bin" "$H/lib/python3.13/site-packages/pip-24.3.1.dist-info" "$H/lib/python3.13/site-packages/pip-26.2.2.dist-info" \
         "$H/lib/python3.13/site-packages/pip" "$H/lib/python3.12/site-packages/pip-24.0.dist-info" \
         "$H/lib/python3.12/site-packages/pip-26.2.2.dist-info" "$H/lib/python3.12/site-packages/pip" \
         "$H/lib/python3.12/site-packages/certifi-2024.2.2.dist-info" "$H/lib/python3.12/site-packages/certifi"
printf '__version__ = "26.2.2"\n' > "$H/lib/python3.13/site-packages/pip/__init__.py"
printf '__version__ = "26.2.2"\n' > "$H/lib/python3.12/site-packages/pip/__init__.py"
printf '__version__ = "2024.02.02"\n' > "$H/lib/python3.12/site-packages/certifi/__init__.py"
: > "$H/bin/python3.12"; : > "$H/bin/python3.13"; chmod +x "$H/bin/python3.12" "$H/bin/python3.13"
check 'stale records -> 2' "$(run env SCAN_ROOTS="$R/Users $R/Library $R/opt" BREW_PREFIXES="$H")" '2'
check_grep 'pip 24.3.1 record is STALE' "STALE +pip 24.3.1 +\(Python 3.13\) .*installed pip is 26.2.2. Remove it: rm -rf '$H/lib/python3.13/site-packages/pip-24.3.1.dist-info'" "$R/out.txt"
check_grep 'covered pip 24.0 record is STALE' "STALE +pip 24.0 +\(Python 3.12\)" "$R/out.txt"
check_nogrep 'stale pip not an UPGRADE' 'UPGRADE +pip' "$R/out.txt"
check_grep 'old certifi without a sibling record stays UPGRADE' "UPGRADE +certifi 2024.2.2 +\(Python 3.12\)" "$R/out.txt"
check_grep 'stale record in RESULT' 'pip 24.3.1 record in .* is a leftover \(installed: 26.2.2\)' "$R/out.txt"

# CSMB-047 / CSMB-020: pip install --user packages in ~/Library/Python/X.Y.
make_fixture
mkdir -p "$R/Users/janderson/Library/Python/3.9/lib/python/site-packages/pip-25.2.dist-info" \
         "$R/Users/janderson/Library/Python/3.9/lib/python/site-packages/certifi-2026.4.22.dist-info" \
         "$R/Users/janderson/Library/Python/3.11/lib/python/site-packages/certifi-2025.7.14.dist-info" \
         "$R/brew/bin"
: > "$R/brew/bin/python3.11"; chmod +x "$R/brew/bin/python3.11"
check 'user sites -> 2' "$(run env BREW_PREFIXES="$R/brew" PYORG_FRAMEWORK=/nowhere APPLE_PY_FRAMEWORKS="$R/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework")" '2'
check_grep 'user-site pip on 3.9 is covered' 'covered +pip 25.2 +\(Python 3.9\) .*janderson/Library/Python/3.9' "$R/out.txt"
check_grep 'user-site certifi on 3.9: Apple python3 --user as janderson' "UPGRADE +certifi 2026.4.22 +\(Python 3.9\) .* -> as janderson run /usr/bin/python3 -m pip install --user --upgrade 'certifi>=2026.10.19'" "$R/out.txt"
check_grep 'user-site certifi on 3.11: Homebrew python3.11 --user with PEP 668 flag' "UPGRADE +certifi 2025.7.14 +\(Python 3.11\) .* -> as janderson run $R/brew/bin/python3.11 -m pip install --user --upgrade --break-system-packages" "$R/out.txt"
check_nogrep 'no unknown Python version' 'Python \?' "$R/out.txt"

if [ "$fail" != 0 ]; then echo; echo 'Some tests FAILED'; exit 1; fi
echo; echo 'All tests passed'
