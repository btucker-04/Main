# End-to-end runs of remediate-ruby-gem.sh against a staged macOS system Ruby.
# Run: bash macos/tests/remediate-ruby-gem.e2e.test.sh
#
# ARMB-02 (2026-11-05), plugin 210049:
#   /Library/Ruby/Gems/2.6.0/specifications/rexml-3.2.5.gemspec
# The stock paste ran net-imap only, and a rexml run would only have reported
# the system copy. Stubs: curl (rubygems.org), /usr/bin/gem, /usr/bin/ruby.
set -u
here=$(cd "$(dirname "$0")" && pwd)
script=$(cd "$here/.." && pwd)/remediate-ruby-gem.sh

fail=0
check() {
  name=$1; got=$2; want=$3
  if [ "$got" != "$want" ]; then
    echo "FAIL $name: got '$got' want '$want'"
    fail=1
  else
    echo "OK   $name"
  fi
}
has() { grep -qF -- "$2" "$1" && echo yes || echo no; }

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT

# t = one scenario's sandbox. Stubs read FAKE_* from the environment.
stage() {
  t="$root/$1"
  sys="$t/Library/Ruby/Gems/2.6.0"
  mkdir -p "$sys/specifications/default" "$sys/gems" "$t/bin" "$t/json" "$t/log"
  cat > "$t/bin/curl" <<'EOF'
#!/bin/bash
[ "${FAKE_OFFLINE:-0}" = 1 ] && exit 6
for a in "$@"; do url=$a; done
g=$(basename "$url" .json)
[ -f "$FAKE_JSON/$g.json" ] || exit 22
cat "$FAKE_JSON/$g.json"
EOF
  cat > "$t/bin/gem" <<'EOF'
#!/bin/bash
echo "gem $*" >> "$FAKE_CALLS"
[ "$1" = install ] || exit 0
if [ "${FAKE_GEM_FAIL:-0}" = 1 ]; then
  echo "ERROR:  Could not find a valid gem '$2' (>= 0) in any repository"; exit 2
fi
v=$(cat "$FAKE_JSON/$2.latest")
: > "$FAKE_SYS/specifications/$2-$v.gemspec"
mkdir -p "$FAKE_SYS/gems/$2-$v"
echo "Successfully installed $2-$v"
EOF
  printf '#!/bin/bash\nprintf 2.6.0\n' > "$t/bin/ruby"
  chmod +x "$t/bin/curl" "$t/bin/gem" "$t/bin/ruby"
  printf '[{"authors":"x","metadata":{},"number":"3.4.4","summary":"s","platform":"ruby","ruby_version":">= 2.5.0","prerelease":false},{"authors":"x","metadata":{},"number":"3.3.9","summary":"s","platform":"ruby","prerelease":false}]' > "$t/json/rexml.json"
  echo 3.4.4 > "$t/json/rexml.latest"
}
run() {
  # remaining args: positional args for the script
  PATH="$t/bin:$PATH" FAKE_JSON="$t/json" FAKE_SYS="$sys" FAKE_CALLS="$t/gem.calls" \
    SYS_RUBY_ROOT="$t/Library/Ruby" SYS_GEM_BIN="$t/bin/gem" SYS_RUBY_BIN="$t/bin/ruby" \
    LOG_DIR="$t/log" bash "$script" "$@" > "$t/out" 2>&1
  echo $?
}

# 1. ARMB-02 as reported: latest rexml installed into system Ruby, 3.2.5 removed.
stage armb02
: > "$sys/specifications/rexml-3.2.5.gemspec"; mkdir -p "$sys/gems/rexml-3.2.5"
rc=$(GEMS=rexml run)
check 'ARMB-02 rexml: exit 0' "$rc" 0
check 'ARMB-02: resolved latest from rubygems.org' "$(has "$t/out" 'THRESHOLDS=3.4.4')" yes
check 'ARMB-02: installed with the system gem' "$(has "$t/gem.calls" 'gem install rexml --no-document')" yes
check 'ARMB-02: 3.2.5 spec removed' "$([ -f "$sys/specifications/rexml-3.2.5.gemspec" ] && echo present || echo gone)" gone
check 'ARMB-02: 3.2.5 payload removed' "$([ -d "$sys/gems/rexml-3.2.5" ] && echo present || echo gone)" gone
check 'ARMB-02: 3.4.4 kept' "$([ -f "$sys/specifications/rexml-3.4.4.gemspec" ] && echo present || echo gone)" present
check 'ARMB-02: overall line' "$(has "$t/out" 'OVERALL: exit 0  (per gem: rexml=0;')" yes

# 2. Install fails: never remove the only copy; needs a decision.
stage installfail
: > "$sys/specifications/rexml-3.2.5.gemspec"
rc=$(GEMS=rexml FAKE_GEM_FAIL=1 run)
check 'failed system install: exit 2' "$rc" 2
check 'failed system install: 3.2.5 kept' "$([ -f "$sys/specifications/rexml-3.2.5.gemspec" ] && echo present || echo gone)" present
check 'failed system install: gem error is in the log' "$(has "$t/out" 'Could not find a valid gem')" yes

# 3. rubygems.org unreachable: say so, change nothing.
stage offline
: > "$sys/specifications/rexml-3.2.5.gemspec"
rc=$(GEMS=rexml FAKE_OFFLINE=1 run)
check 'offline: exit 1' "$rc" 1
check 'offline: names the cause' "$(has "$t/out" 'could not read rexml releases from rubygems.org')" yes
check 'offline: nothing installed' "$([ -f "$t/gem.calls" ] && echo called || echo none)" none

# 4. SYSTEM_RUBY=0: report only.
stage nosys
: > "$sys/specifications/rexml-3.2.5.gemspec"
rc=$(GEMS=rexml SYSTEM_RUBY=0 run)
check 'SYSTEM_RUBY=0: exit 2' "$rc" 2
check 'SYSTEM_RUBY=0: no install' "$([ -f "$t/gem.calls" ] && echo called || echo none)" none

# 5. Only an outdated DEFAULT gem: latest mode reports it, a fixed floor flags it.
stage defaultonly
: > "$sys/specifications/default/rexml-3.1.9.gemspec"
rc=$(GEMS=rexml run)
check 'default gem, latest: exit 0' "$rc" 0
check 'default gem, latest: listed OUTDATED' "$(has "$t/out" 'OUTDATED          3.1.9')" yes
check 'default gem never deleted' "$([ -f "$sys/specifications/default/rexml-3.1.9.gemspec" ] && echo present || echo gone)" present
rc=$(run rexml 3.4.2 265895)
check 'default gem, fixed floor (positional): exit 2' "$rc" 2
check 'positional args still set THRESHOLDS' "$(has "$t/out" 'THRESHOLDS=3.4.2   PLUGIN=265895')" yes

# 6. Several gems: worst result wins (webrick has no release data -> 1).
stage multi
: > "$sys/specifications/rexml-3.2.5.gemspec"
rc=$(GEMS="rexml webrick" run)
check 'multi: overall exit 1' "$rc" 1
check 'multi: rexml still fixed' "$([ -f "$sys/specifications/rexml-3.2.5.gemspec" ] && echo present || echo gone)" gone
check 'multi: per-gem summary' "$(has "$t/out" 'per gem: rexml=0 webrick=1;')" yes

# 7. ARMB-02 webrick (2026-11-05): the only outdated copy is a system default
#    gem. Nothing may be installed anywhere -- no install can replace it.
stage webrickdefault
: > "$sys/specifications/default/webrick-1.9.1.gemspec"
printf '[{"authors":"x","metadata":{},"number":"1.9.2","summary":"s","platform":"ruby","prerelease":false}]' > "$t/json/webrick.json"
rc=$(GEMS=webrick run)
check 'webrick default only: exit 0' "$rc" 0
check 'webrick default only: Homebrew install skipped' "$(has "$t/out" 'No outdated copy in the Homebrew Ruby tree')" yes
check 'webrick default only: no gem install at all' "$([ -f "$t/gem.calls" ] && echo called || echo none)" none
check 'webrick default only: listed OUTDATED' "$(has "$t/out" 'OUTDATED          1.9.1')" yes

# 8. CSPRMB-14-A (2026-12-02), GEM=rexml THRESHOLDS=3.4.4:
#    - ~/.gem/specs/rubygems.org%443/quick/Marshal.4.8/*.gemspec (RubyGems' remote
#      spec cache) logged as 10 VULN copies, then KEEP "the only copy";
#    - /usr/bin/gem install failed: Zscaler TLS interception, and
#      Gem::FilePermissionError on the SIP-protected Ruby.framework gem dir.
stage csprmb14
: > "$sys/specifications/rexml-3.2.5.gemspec"; mkdir -p "$sys/gems/rexml-3.2.5"
cache="$t/Users/bucker/.gem/specs/rubygems.org%443/quick/Marshal.4.8"
mkdir -p "$cache"
for v in 3.2.5 3.2.6 3.2.8 3.2.9 3.3.0 3.3.6 3.3.9 3.4.0 3.4.1 3.4.2 3.4.4; do : > "$cache/rexml-$v.gemspec"; done
mkdir -p "$t/kc"
: > "$t/kc/System.keychain"; : > "$t/kc/SystemRootCertificates.keychain"
cat > "$t/bin/security" <<'EOF'
#!/bin/bash
echo "security $*" >> "$FAKE_CALLS"
[ "$1" = find-certificate ] || exit 1
case "$4" in
  */System.keychain) printf -- '-----BEGIN CERTIFICATE-----\nZSCALER\n-----END CERTIFICATE-----\n' ;;
  *) printf -- '-----BEGIN CERTIFICATE-----\nPUBLICROOT\n-----END CERTIFICATE-----\n' ;;
esac
EOF
cat > "$t/bin/gem" <<'EOF'
#!/bin/bash
echo "gem $* SSL_CERT_FILE=${SSL_CERT_FILE:-}" >> "$FAKE_CALLS"
[ "$1" = install ] || exit 0
if [ -z "${SSL_CERT_FILE:-}" ] || ! grep -q ZSCALER "$SSL_CERT_FILE" 2>/dev/null; then
  echo "ERROR:  SSL verification error at depth 1: unable to get local issuer certificate (20)"
  echo "ERROR:  You must add /C=US/ST=California/O=Zscaler Inc./CN=Zscaler Root CA to your local trusted store"
  exit 2
fi
dir=""; prev=""
for a in "$@"; do [ "$prev" = --install-dir ] && dir=$a; prev=$a; done
if [ -z "$dir" ]; then
  echo "ERROR:  While executing gem ... (Gem::FilePermissionError)"
  echo "    You don't have write permissions for the /System/Library/Frameworks/Ruby.framework/Versions/2.6/usr/lib/ruby/gems/2.6.0 directory."
  exit 1
fi
v=$(cat "$FAKE_JSON/$2.latest")
mkdir -p "$dir/specifications" "$dir/gems/$2-$v"
: > "$dir/specifications/$2-$v.gemspec"
echo "Successfully installed $2-$v"
EOF
chmod +x "$t/bin/security" "$t/bin/gem"
run14() {
  USERS_ROOT="$t/Users" SECURITY_BIN="$t/bin/security" \
    CA_KEYCHAINS="$t/kc/System.keychain $t/kc/SystemRootCertificates.keychain" \
    GEM=rexml THRESHOLDS=3.4.4 run
}
rc=$(run14)
check 'CSPRMB-14-A: exit 0' "$rc" 0
check 'CSPRMB-14-A: spec cache is not inventory (one VULN)' "$(grep -c '  VULN ' "$t/out")" 1
check 'CSPRMB-14-A: spec cache counted and named' "$(has "$t/out" 'Skipped 11 RubyGems spec-cache entries')" yes
check 'CSPRMB-14-A: no KEEP "only copy" for cache entries' "$(has "$t/out" 'refusing to remove the only copy')" no
check 'CSPRMB-14-A: CA bundle from both System keychains' "$(has "$t/out" 'CA bundle for gem/curl: 2 certificates')" yes
check 'CSPRMB-14-A: gem got SSL_CERT_FILE' "$(grep -c 'gem install rexml .*SSL_CERT_FILE=/tmp/rubygem_ca_' "$t/gem.calls")" 1
check 'CSPRMB-14-A: gem installs into /Library/Ruby/Gems/2.6.0' "$(has "$t/gem.calls" "gem install rexml --no-document --install-dir $sys ")" yes
check 'CSPRMB-14-A: 3.4.4 installed beside 3.2.5' "$([ -f "$sys/specifications/rexml-3.4.4.gemspec" ] && echo present || echo gone)" present
check 'CSPRMB-14-A: vulnerable 3.2.5 removed' "$([ -f "$sys/specifications/rexml-3.2.5.gemspec" ] && echo present || echo gone)" gone
check 'CSPRMB-14-A: outdated cache entries purged' "$(ls "$cache" | tr '\n' ' ')" 'rexml-3.4.4.gemspec '
check 'CSPRMB-14-A: CA bundle removed afterwards' "$(ls /tmp/rubygem_ca_* 2>/dev/null | wc -l | tr -d ' ')" 0

# 8b. PURGE_SPEC_CACHE=0 leaves the cache; it still never counts as a copy.
stage csprmb14keep
: > "$sys/specifications/rexml-3.4.4.gemspec"
cache="$t/Users/bucker/.gem/specs/rubygems.org%443/quick/Marshal.4.8"
mkdir -p "$cache"; : > "$cache/rexml-3.2.5.gemspec"
rc=$(USERS_ROOT="$t/Users" SECURITY_BIN=/nonexistent GEM=rexml THRESHOLDS=3.4.4 PURGE_SPEC_CACHE=0 run)
check 'cache only, PURGE_SPEC_CACHE=0: exit 0' "$rc" 0
check 'cache only, PURGE_SPEC_CACHE=0: cache left' "$([ -f "$cache/rexml-3.2.5.gemspec" ] && echo present || echo gone)" present
check 'no keychain export: warned' "$(has "$t/out" 'could not export a CA bundle')" yes

# 8c. No CA bundle behind Zscaler: install fails, 3.2.5 kept, cause named.
stage csprmb14noca
: > "$sys/specifications/rexml-3.2.5.gemspec"
cp "$root/csprmb14/bin/gem" "$t/bin/gem"
rc=$(USERS_ROOT="$t/Users" SECURITY_BIN=/nonexistent GEM=rexml THRESHOLDS=3.4.4 run)
check 'Zscaler without CA bundle: exit 2' "$rc" 2
check 'Zscaler without CA bundle: 3.2.5 kept' "$([ -f "$sys/specifications/rexml-3.2.5.gemspec" ] && echo present || echo gone)" present
check 'Zscaler without CA bundle: cause named' "$(has "$t/out" 'TLS inspection rejected the fetch')" yes

if [ "$fail" -ne 0 ]; then
  echo "tests failed"
  exit 1
fi
echo "All tests passed"
exit 0
