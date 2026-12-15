#!/bin/bash
# =============================================================================
# remediate-python-certifi.sh  (v4)
# Remediates : CVE-2026-144304 (GHSA-6q48-6c7w-9gw2). certifi before 2026.10.18,
#              and every pip that vendors it (fixed in pip 26.2.2), trusts the
#              emSign ECC Root CA - G3 hierarchy, whose eMudhra intermediates
#              had their private keys compromised.
# Platform   : macOS (bash 3.2 compatible) | Deploy: Mosyle (runs as root)
#
# SentinelOne, 2026-12-15: on CSMB-010, -017, -020, -033, -047, -060, -067,
# -073 and CSPRMB-14-A, -21-A the flagged copy is Apple's Command Line Tools /
# Xcode Python 3.9, which bundles pip 21.2.4. It cannot be fixed in place:
#   * Apple signs those files; editing them breaks the Xcode / CLT seal.
#   * No fixed pip runs on Python 3.9 (pip 26.1 and later need 3.10; 26.0.1
#     still vendors the old certifi).
# So this script does not touch any Python. It:
#   1. Builds a CA bundle from the System keychains (the MDM-pushed Zscaler
#      root plus Apple's public roots) and drops the distrusted roots in
#      DISTRUST_CNS.
#   2. Points every pip on the Mac at that bundle with the site-wide config
#      /Library/Application Support/pip/pip.conf ([global] cert = ...). Other
#      settings in that file are kept. Before pip 24.2, and on any Python
#      below 3.10, cert REPLACES pip's vendored certifi, so Apple's pip 21.2.4
#      stops trusting emSign.
#   3. Re-reads the file and the bundle, and asks Apple's pip which cert it
#      will use (`python3 -m pip config list`).
#   4. Reports, without changing, what the config cannot cover:
#      * pip 24.2 .. 26.2.1 on Python 3.10+ (truststore mode, where cert only
#        adds CAs): upgrade pip in that environment to 26.2.2+.
#        CSMB-060 (venv, pip 26.0), CSMB-067 (uv Python 3.12, pip 26.0.1).
#      * a standalone certifi below 2026.10.19 (used by requests, httpx ...):
#        upgrade certifi in that environment.
#      * a per-user pip.conf whose own cert setting overrides the site one.
#      * a Homebrew <prefix>/lib/pythonX.Y/site-packages left behind after
#        python@X.Y was uninstalled (ORPHAN): nothing can run it, so the fix
#        is deleting the folder, not upgrading.
#      * a leftover pip-/certifi-*.dist-info next to a newer one in the same
#        site-packages (STALE): the installed code is the newer version, but
#        scanners read the old record and pip upgrades never remove it, so
#        the fix is deleting that .dist-info folder.
#   Each environment is logged with its Python version and site-packages
#   path, and UPGRADE lines name that environment's interpreter. For a
#   per-user site (~/Library/Python/X.Y, from pip install --user) that is the
#   Python X.Y that owns it, run as that user with --user.
#   Apple's pip 21.2.4 is still reported by scanners by version after this;
#   it needs a documented exception until Apple ships a fixed CLT / Xcode.
#
# CONFIG -- Mosyle passes no environment variables. Edit the block below
# before paste, or pass the same names from a terminal (DRY_RUN=1 ...).
# LOG_DIR, USERS_DIR, SCAN_ROOTS, KEYCHAINS, PYTHON_CANDIDATES, BREW_PREFIXES,
# PYORG_FRAMEWORK, APPLE_PY_FRAMEWORKS may be set for tests.
#
# Exit: 0 = pip config and bundle in place and verified; nothing else found
#       2 = in place, but an environment needs a pip / certifi upgrade, or a
#           per-user pip.conf overrides it -- see the RESULT line (or DRY_RUN)
#       1 = could not build the bundle or write the config
# =============================================================================

set -uo pipefail
HOME="${HOME:-/var/root}"
export HOME

# =============================================================================
CFG_DRY_RUN="0"
# Remove what this script installed (the cert line it wrote and the bundle).
CFG_UNDO="0"
CFG_PIP_CONF="/Library/Application Support/pip/pip.conf"
CFG_BUNDLE="/Library/Application Support/CompoSecure/pip-ca-bundle.pem"
# Root CN values left out of the bundle, separated by ";". emSign ECC Root
# CA - G3 is the root GHSA-6q48-6c7w-9gw2 names. AAA Certificate Services is
# also removed by public macOS CI images to block chains through the
# compromised intermediates; drop it from this list if an internal index
# still chains to it.
CFG_DISTRUST_CNS="emSign ECC Root CA - G3;AAA Certificate Services"
# Fixed versions (GHSA-6q48-6c7w-9gw2; certifi 2026.10.19 restores the
# unaffected emSign roots that 2026.10.18 removed).
CFG_FIXED_PIP="26.2.2"
CFG_FIXED_CERTIFI="2026.10.19"
# Seconds allowed for the environment scan and for the pip check.
CFG_SCAN_TIMEOUT="300"
CFG_PIP_TIMEOUT="60"
# =============================================================================
DRY_RUN="${DRY_RUN:-$CFG_DRY_RUN}"
UNDO="${UNDO:-$CFG_UNDO}"
PIP_CONF="${PIP_CONF:-$CFG_PIP_CONF}"
BUNDLE="${BUNDLE:-$CFG_BUNDLE}"
DISTRUST_CNS="${DISTRUST_CNS:-$CFG_DISTRUST_CNS}"
FIXED_PIP="${FIXED_PIP:-$CFG_FIXED_PIP}"
FIXED_CERTIFI="${FIXED_CERTIFI:-$CFG_FIXED_CERTIFI}"
SCAN_TIMEOUT="${SCAN_TIMEOUT:-$CFG_SCAN_TIMEOUT}"
PIP_TIMEOUT="${PIP_TIMEOUT:-$CFG_PIP_TIMEOUT}"

LOG_DIR="${LOG_DIR:-/var/log/composecure}"
LOG_FILE="$LOG_DIR/python_certifi_remediation.log"
STEP_LOG="$LOG_DIR/python_certifi_remediation_step.log"
USERS_DIR="${USERS_DIR:-/Users}"
SCAN_ROOTS="${SCAN_ROOTS:-/Users /opt /usr/local /Library/Frameworks /Library/Developer/CommandLineTools /Applications}"
KEYCHAINS="${KEYCHAINS:-/Library/Keychains/System.keychain /System/Library/Keychains/SystemRootCertificates.keychain}"
PYTHON_CANDIDATES="${PYTHON_CANDIDATES:-/Library/Developer/CommandLineTools/usr/bin/python3}"
SECURITY_BIN="${SECURITY_BIN:-/usr/bin/security}"
OPENSSL_BIN="${OPENSSL_BIN:-/usr/bin/openssl}"
BREW_PREFIXES="${BREW_PREFIXES:-/opt/homebrew /usr/local}"
PYORG_FRAMEWORK="${PYORG_FRAMEWORK:-/Library/Frameworks/Python.framework}"
APPLE_PY_FRAMEWORKS="${APPLE_PY_FRAMEWORKS:-/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework /Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework}"
# pip turned on truststore by default in 24.2 (Python 3.10+); from then on a
# cert setting adds CAs instead of replacing the vendored certifi.
TRUSTSTORE_PIP="24.2"

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"; }

is_version() { echo "$1" | grep -Eq '^[0-9]+(\.[0-9]+)*$'; }

# True when $1 >= $2, field by field; missing fields count as 0.
version_ge() {
    awk -v a="$1" -v b="$2" 'BEGIN {
        na = split(a, x, "."); nb = split(b, y, "."); n = (na > nb) ? na : nb
        for (i = 1; i <= n; i++) {
            if ((x[i] + 0) > (y[i] + 0)) exit 0
            if ((x[i] + 0) < (y[i] + 0)) exit 1
        }
        exit 0
    }'
}

# `openssl x509 -noout -subject` line on stdin -> the CN. Handles LibreSSL's
# "subject= /C=IN/O=.../CN=x" and OpenSSL 3's "subject=C = IN, ..., CN = x".
cn_of_subject() { sed -n 's/.*CN *= *\([^,/]*[^,/ ]\).*/\1/p'; }

# PEM bundle on stdin -> the same bundle without certificates whose subject
# CN is in $1 (";"-separated). Removed CNs go to stderr.
filter_bundle() {
    fb_tmp=$(mktemp -d "${TMPDIR:-/tmp}/pipca.XXXXXX") || return 1
    awk -v d="$fb_tmp" '
        /-----BEGIN CERTIFICATE-----/ { n++; f = sprintf("%s/%06d.pem", d, n); inb = 1 }
        inb { print > f }
        /-----END CERTIFICATE-----/ { inb = 0; close(f) }
    '
    for fb_f in "$fb_tmp"/*.pem; do
        [ -f "$fb_f" ] || continue
        fb_cn=$("$OPENSSL_BIN" x509 -noout -subject -in "$fb_f" 2>/dev/null | cn_of_subject)
        fb_drop=0
        fb_old_ifs=$IFS; IFS=';'
        for fb_d in $1; do
            [ -n "$fb_d" ] && [ "$fb_cn" = "$fb_d" ] && fb_drop=1
        done
        IFS=$fb_old_ifs
        if [ "$fb_drop" = 1 ]; then echo "$fb_cn" >&2; else cat "$fb_f"; fi
    done
    rm -rf "$fb_tmp"
}

# Certificates in the PEM file $1 whose CN is in $2 (";"-separated) -> one CN per line.
distrusted_in() { filter_bundle "$2" < "$1" 2>&1 >/dev/null; }

# pip.conf text on stdin, $1 = bundle path -> the same file with
# "cert = $1" as the only cert setting in [global]. Other sections and
# keys are kept; a missing [global] section is added.
set_pip_cert() {
    awk -v b="$1" '
        /^[[:space:]]*\[/ {
            ing = ($0 ~ /^[[:space:]]*\[global\][[:space:]]*$/)
            print
            if (ing && !done) { print "cert = " b; done = 1 }
            next
        }
        ing && /^[[:space:]]*cert[[:space:]]*[=:]/ { next }
        { print }
        END { if (!done) { print "[global]"; print "cert = " b } }
    '
}

# pip.conf text on stdin, $1 = bundle path -> the file without "cert = $1"
# lines (undo). Any other cert value is left alone.
unset_pip_cert() {
    awk -v b="$1" '
        /^[[:space:]]*\[/ { ing = ($0 ~ /^[[:space:]]*\[global\][[:space:]]*$/); print; next }
        ing && /^[[:space:]]*cert[[:space:]]*[=:]/ {
            v = $0; sub(/^[[:space:]]*cert[[:space:]]*[=:][[:space:]]*/, "", v); sub(/[[:space:]]+$/, "", v)
            if (v == b) next
        }
        { print }
    '
}

# pip.conf text on stdin -> the [global] cert value, or nothing.
pip_conf_cert() {
    awk '
        /^[[:space:]]*\[/ { ing = ($0 ~ /^[[:space:]]*\[global\][[:space:]]*$/); next }
        ing && /^[[:space:]]*cert[[:space:]]*[=:]/ {
            v = $0; sub(/^[[:space:]]*cert[[:space:]]*[=:][[:space:]]*/, "", v); sub(/[[:space:]]+$/, "", v); print v; exit
        }
    '
}

# A dist-info path, e.g. .../lib/python3.12/site-packages/pip-26.0.1.dist-info
# -> "name|version|pyver|apple", apple = 1 for the CLT / Xcode Python.
dist_info_fields() {
    di_base=${1##*/}; di_base=${di_base%.dist-info}
    di_name=${di_base%%-*}; di_ver=${di_base#*-}
    # lib/pythonX.Y or free-threaded lib/pythonX.Yt; else the per-user
    # site ~/Library/Python/X.Y/lib/python/site-packages (pip install --user).
    di_py=$(echo "$1" | sed -n 's#.*/lib/python\([0-9][0-9]*\.[0-9][0-9]*\)t\{0,1\}/.*#\1#p')
    [ -n "$di_py" ] ||
        di_py=$(echo "$1" | sed -n 's#.*/Library/Python/\([0-9][0-9]*\.[0-9][0-9]*\)/lib/python/site-packages/.*#\1#p')
    di_apple=0
    case "$1" in
        */CommandLineTools/*|*/Xcode*.app/Contents/Developer/*) di_apple=1 ;;
    esac
    echo "$di_name|$di_ver|$di_py|$di_apple"
}

# "name|version|pyver|apple" -> fixed | apple | covered | upgrade-pip |
# upgrade-certifi | unknown. "covered" means the site pip.conf replaces the
# vendored certifi for this pip.
classify_dist() {
    cd_old_ifs=$IFS; IFS='|'
    # shellcheck disable=SC2086
    set -- $1
    IFS=$cd_old_ifs
    cd_name=$1; cd_ver=$2; cd_py=${3:-}; cd_apple=${4:-0}
    is_version "$cd_ver" || { echo unknown; return 0; }
    case "$cd_name" in
        pip)
            if version_ge "$cd_ver" "$FIXED_PIP"; then echo fixed
            elif [ "$cd_apple" = 1 ]; then echo apple
            elif ! version_ge "$cd_ver" "$TRUSTSTORE_PIP"; then echo covered
            elif [ -n "$cd_py" ] && ! version_ge "$cd_py" 3.10; then echo covered
            else echo upgrade-pip
            fi ;;
        certifi)
            if version_ge "$cd_ver" "$FIXED_CERTIFI"; then echo fixed
            elif [ "$cd_apple" = 1 ]; then echo apple
            else echo upgrade-certifi
            fi ;;
        *) echo unknown ;;
    esac
}

# Environment root for a site-packages dist-info path.
env_root() { echo "$1" | sed 's#/lib/python[0-9.]*/site-packages/.*##'; }

# Interpreter for an environment root $1 and Python version $2.
env_python() {
    if [ -n "$2" ] && [ -x "$1/bin/python$2" ]; then echo "$1/bin/python$2"
    elif [ -x "$1/bin/python3" ] || [ -z "$2" ]; then echo "$1/bin/python3"
    else echo "$1/bin/python$2"
    fi
}

# Owner and interpreter for a per-user site dist-info $1
# (/Users/<u>/Library/Python/X.Y/lib/python/site-packages/...), Python $2
# -> "<u>|<python>|<extra pip flag>". The interpreter is the first Python
# X.Y found in $BREW_PREFIXES, the python.org framework, then Apple's
# CLT / Xcode Python (/usr/bin/python3) when it is X.Y. Homebrew Pythons
# refuse --user installs without --break-system-packages (PEP 668).
user_site_target() {
    us_u=$(echo "$1" | sed -n 's#^.*/\([^/][^/]*\)/Library/Python/[0-9.]*/lib/python/site-packages/.*#\1#p')
    for us_p in $BREW_PREFIXES; do
        if [ -x "$us_p/bin/python$2" ]; then
            echo "$us_u|$us_p/bin/python$2| --break-system-packages"; return 0
        fi
    done
    if [ -x "$PYORG_FRAMEWORK/Versions/$2/bin/python$2" ]; then
        echo "$us_u|$PYORG_FRAMEWORK/Versions/$2/bin/python$2|"; return 0
    fi
    for us_d in $APPLE_PY_FRAMEWORKS; do
        if [ -d "$us_d/Versions/$2" ]; then echo "$us_u|/usr/bin/python3|"; return 0; fi
    done
    echo "$us_u|python$2|"
}

# True when dist-info $1 (Python $2) sits in <prefix>/lib/pythonX.Y/site-packages
# for a prefix in $BREW_PREFIXES and nothing at that prefix can run Python X.Y
# any more (python@X.Y uninstalled; the folder is left behind).
brew_orphan() {
    [ -n "$2" ] || return 1
    for bo_p in $BREW_PREFIXES; do
        case "$1" in
            "$bo_p/lib/python$2/site-packages/"*)
                [ -x "$bo_p/bin/python$2" ] && return 1
                [ -e "$bo_p/opt/python@$2" ] && return 1
                return 0 ;;
        esac
    done
    return 1
}

# __version__ from <site-packages $1>/<package $2>/__init__.py, or nothing.
module_version() {
    [ -f "$1/$2/__init__.py" ] || return 0
    sed -n "s/^__version__ *= *[\"']\([^\"']*\)[\"'].*/\1/p" "$1/$2/__init__.py" | head -n 1
}

# True when dist-info $1 (package $2, version $3) is a leftover record: the
# code installed next to it reports a different version, and that version
# has its own dist-info in the same site-packages. Scanners read the
# leftover's METADATA; pip upgrades only touch the live record.
stale_dist() {
    sd_site=$(dirname "$1")
    sd_mv=$(module_version "$sd_site" "$2")
    [ -n "$sd_mv" ] && [ "$sd_mv" != "$3" ] && [ -d "$sd_site/$2-$sd_mv.dist-info" ]
}

descendants() (
    for d_child in $(pgrep -P "$1" 2>/dev/null); do
        descendants "$d_child"
        echo "$d_child"
    done
)

if [ "${CERTIFI_REMEDIATE_SELFTEST:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

mkdir -p "$LOG_DIR"
: > "$STEP_LOG"
cd /tmp || exit 1
ISSUES=""
add_issue() { ISSUES="${ISSUES}${ISSUES:+
}$1"; }

# Run "$@" with a wall-clock limit ($1 seconds); output to $STEP_LOG.
run_limited() {
    rl_limit="$1"; shift
    rl_start=$(date +%s)
    "$@" >>"$STEP_LOG" 2>&1 </dev/null &
    rl_pid=$!
    while kill -0 "$rl_pid" 2>/dev/null; do
        sleep 1
        if [ $(( $(date +%s) - rl_start )) -ge "$rl_limit" ]; then
            rl_pids="$(descendants "$rl_pid") $rl_pid"
            log "  TIME LIMIT (${rl_limit}s) reached -- stopping $(basename "$1")."
            # shellcheck disable=SC2086
            kill $rl_pids 2>/dev/null; sleep 5
            # shellcheck disable=SC2086
            kill -9 $rl_pids 2>/dev/null
            wait "$rl_pid" 2>/dev/null
            return 124
        fi
    done
    wait "$rl_pid"
}

# Writes $2 to $1 atomically (same directory), mode 644.
write_file() {
    wf_tmp="$1.tmp.$$"
    printf '%s\n' "$2" > "$wf_tmp" || return 1
    chmod 644 "$wf_tmp" && mv -f "$wf_tmp" "$1"
}

scan_dist_infos() {
    for sd_root in $SCAN_ROOTS; do
        [ -d "$sd_root" ] || continue
        find "$sd_root" -maxdepth 14 \
            \( -name .Trash -o -name Caches -o -name node_modules -o -name .git -o -name Containers \) -prune -o \
            -type d \( -name 'pip-*.dist-info' -o -name 'certifi-*.dist-info' \) -path '*/site-packages/*' -print 2>/dev/null
    done
}

log "===== remediate-python-certifi.sh START ====="
log "Host: $(scutil --get ComputerName 2>/dev/null || hostname)  DRY_RUN=$DRY_RUN  UNDO=$UNDO"
log "Bundle: $BUNDLE"
log "pip config: $PIP_CONF"

# ------------------------------------------------------------------ undo ----
if [ "$UNDO" = "1" ]; then
    if [ -f "$PIP_CONF" ]; then
        uc_new=$(unset_pip_cert "$BUNDLE" < "$PIP_CONF")
        if [ "$DRY_RUN" = "1" ]; then
            log "[DRY_RUN] Would remove cert = $BUNDLE from $PIP_CONF."
        else
            write_file "$PIP_CONF" "$uc_new" || { log "RESULT: could not rewrite $PIP_CONF."; exit 1; }
            log "Removed cert = $BUNDLE from $PIP_CONF."
        fi
    fi
    if [ "$DRY_RUN" != "1" ]; then rm -f "$BUNDLE"; fi
    log "RESULT: undo done. pip uses its own certifi again."
    log "===== END ====="
    exit 0
fi

# ---------------------------------------------------------- 1. bundle ----
log "[1/4] Building the CA bundle from the System keychains..."
WORK=$(mktemp -d "${TMPDIR:-/tmp}/pipca_run.XXXXXX") || exit 1
trap 'rm -rf "$WORK"' EXIT
: > "$WORK/all.pem"
if [ ! -x "$SECURITY_BIN" ]; then
    log "RESULT: $SECURITY_BIN not found; cannot export the keychains."
    exit 1
fi
for kc in $KEYCHAINS; do
    if [ -f "$kc" ]; then
        "$SECURITY_BIN" find-certificate -a -p "$kc" >> "$WORK/all.pem" 2>/dev/null || true
        log "  $kc: $(grep -c 'BEGIN CERTIFICATE' "$WORK/all.pem") certificates so far"
    else
        log "  $kc: not present"
    fi
done
filter_bundle "$DISTRUST_CNS" < "$WORK/all.pem" > "$WORK/bundle.pem" 2> "$WORK/removed.txt"
n_all=$(grep -c 'BEGIN CERTIFICATE' "$WORK/all.pem")
n_kept=$(grep -c 'BEGIN CERTIFICATE' "$WORK/bundle.pem")
while IFS= read -r rm_cn; do [ -n "$rm_cn" ] && log "  Removed: $rm_cn"; done < "$WORK/removed.txt"
log "  Kept $n_kept of $n_all certificates."
if [ "$n_kept" -lt 50 ]; then
    log "RESULT: only $n_kept certificates came out of the keychains; refusing to point pip at a bundle that small."
    exit 1
fi
if grep -q . "$WORK/removed.txt"; then :; else
    log "  None of the distrusted roots were in the keychains."
fi
zs=$("$OPENSSL_BIN" crl2pkcs7 -nocrl -certfile "$WORK/bundle.pem" 2>/dev/null |
     "$OPENSSL_BIN" pkcs7 -print_certs -noout 2>/dev/null | grep -ci 'zscaler')
if [ "${zs:-0}" -gt 0 ]; then
    log "  Zscaler root present ($zs subject/issuer lines), so pip keeps working behind TLS inspection."
else
    log "  WARNING: no Zscaler certificate in the System keychain. pip will fail behind Zscaler TLS inspection."
    add_issue "No Zscaler root in the System keychain; pip through Zscaler will fail with the new bundle"
fi

# ---------------------------------------------------------- 2. config ----
log "[2/4] Site-wide pip config..."
old_conf=""
[ -f "$PIP_CONF" ] && old_conf=$(cat "$PIP_CONF")
old_cert=$(printf '%s\n' "$old_conf" | pip_conf_cert)
if [ -n "$old_cert" ] && [ "$old_cert" != "$BUNDLE" ]; then
    log "  Replacing the existing [global] cert = $old_cert"
fi
new_conf=$(printf '%s\n' "$old_conf" | sed '/./,$!d' | set_pip_cert "$BUNDLE")
if [ "$DRY_RUN" = "1" ]; then
    log "[DRY_RUN] Would write $BUNDLE ($n_kept certificates) and set [global] cert in $PIP_CONF:"
    printf '%s\n' "$new_conf" | while IFS= read -r l; do log "    | $l"; done
else
    mkdir -p "$(dirname "$BUNDLE")" "$(dirname "$PIP_CONF")"
    cp "$WORK/bundle.pem" "$BUNDLE.tmp.$$" && chmod 644 "$BUNDLE.tmp.$$" && mv -f "$BUNDLE.tmp.$$" "$BUNDLE" ||
        { log "RESULT: could not write $BUNDLE."; exit 1; }
    if [ -n "$old_conf" ] && [ "$old_conf" != "$new_conf" ]; then
        cp -p "$PIP_CONF" "$PIP_CONF.bak.$(date +%Y%m%d%H%M%S)" 2>/dev/null
    fi
    write_file "$PIP_CONF" "$new_conf" || { log "RESULT: could not write $PIP_CONF."; exit 1; }
    log "  Wrote $BUNDLE and set [global] cert in $PIP_CONF."
fi

# ---------------------------------------------------------- 3. verify ----
log "[3/4] Verifying..."
VERIFIED=1
if [ "$DRY_RUN" != "1" ]; then
    now_cert=$(pip_conf_cert < "$PIP_CONF")
    if [ "$now_cert" != "$BUNDLE" ]; then
        log "  $PIP_CONF reads cert = '${now_cert}', not $BUNDLE."
        VERIFIED=0
    fi
    left=$(distrusted_in "$BUNDLE" "$DISTRUST_CNS")
    if [ -n "$left" ]; then
        log "  The bundle still contains: $left"
        VERIFIED=0
    fi
    [ "$(grep -c 'BEGIN CERTIFICATE' "$BUNDLE")" = "$n_kept" ] || { log "  $BUNDLE does not hold the $n_kept certificates written."; VERIFIED=0; }
    checked_pip=0
    checked_pip_list=""
    pys="$PYTHON_CANDIDATES"
    xdev=$(xcode-select -p 2>/dev/null)
    [ -n "$xdev" ] && pys="$pys $xdev/usr/bin/python3"
    for py in $pys; do
        [ -x "$py" ] || continue
        case " $checked_pip_list " in *" $py "*) continue ;; esac
        checked_pip_list="$checked_pip_list $py"
        : > "$STEP_LOG"
        if run_limited "$PIP_TIMEOUT" "$py" -m pip config list; then
            if grep -qF "global.cert='$BUNDLE'" "$STEP_LOG"; then
                log "  $py -m pip config list: global.cert='$BUNDLE'"
                checked_pip=1
            else
                log "  $py -m pip does not report global.cert='$BUNDLE':"
                while IFS= read -r l; do log "    | $l"; done < "$STEP_LOG"
                VERIFIED=0
            fi
        else
            log "  $py -m pip config list failed or timed out:"
            while IFS= read -r l; do log "    | $l"; done < "$STEP_LOG"
        fi
    done
    [ "$checked_pip" = 1 ] || log "  No Apple CLT / Xcode python3 answered; checked the config file and bundle only."
fi
[ "$VERIFIED" = 1 ] || add_issue "pip config or bundle did not verify -- see [3/4]"

# ------------------------------------------------------------ 4. scan ----
log "[4/4] Python environments (reported, not changed)..."
for ud in "$USERS_DIR"/*; do
    [ -d "$ud" ] || continue
    for uc in "$ud/.config/pip/pip.conf" "$ud/Library/Application Support/pip/pip.conf" "$ud/.pip/pip.conf"; do
        [ -f "$uc" ] || continue
        ucv=$(pip_conf_cert < "$uc")
        if [ -n "$ucv" ] && [ "$ucv" != "$BUNDLE" ]; then
            log "  OVERRIDE  $uc sets cert = $ucv (wins over the site config for $(basename "$ud"))"
            add_issue "$uc overrides the site cert"
        fi
    done
done
: > "$STEP_LOG"
run_limited "$SCAN_TIMEOUT" scan_dist_infos
scan_rc=$?
[ "$scan_rc" = 124 ] && add_issue "Environment scan hit its ${SCAN_TIMEOUT}s limit; the list below is partial"
n_apple=0
sort -u "$STEP_LOG" > "$WORK/dists.txt"
while IFS= read -r dist; do
    [ -n "$dist" ] || continue
    case "$dist" in */*.dist-info) ;; *) continue ;; esac
    fields=$(dist_info_fields "$dist")
    verdict=$(classify_dist "$fields")
    name=${fields%%|*}; rest=${fields#*|}; ver=${rest%%|*}; rest=${rest#*|}; pyver=${rest%%|*}
    envd=$(env_root "$dist")
    sitep=$(dirname "$dist")
    pyl="Python ${pyver:-?}"
    case "$verdict" in
        upgrade-pip|upgrade-certifi)
            if brew_orphan "$dist" "$pyver"; then verdict=orphan; fi ;;
    esac
    case "$verdict" in
        upgrade-pip|upgrade-certifi|covered)
            if stale_dist "$dist" "$name" "$ver"; then verdict=stale; fi ;;
    esac
    case "$verdict" in
        upgrade-pip)     want="pip>=$FIXED_PIP" ;;
        upgrade-certifi) want="certifi>=$FIXED_CERTIFI" ;;
        *)               want="" ;;
    esac
    case "$verdict" in
        fixed)   log "  ok        $name $ver  ($pyl)  $sitep" ;;
        covered) log "  covered   $name $ver  ($pyl)  $sitep (the site cert replaces its certifi)" ;;
        apple)   log "  apple     $name $ver  ($pyl)  $sitep (Apple-signed; covered by the site cert, still reported by scanners)"
                 n_apple=$((n_apple + 1)) ;;
        orphan)  log "  ORPHAN    $name $ver  ($pyl)  $sitep -- no Python $pyver is installed at $envd; nothing can load it. Remove the folder: rm -rf '$(dirname "$sitep")'"
                 add_issue "$name $ver in $sitep is left over from an uninstalled Python $pyver; delete $(dirname "$sitep")" ;;
        stale)   live=$(module_version "$sitep" "$name")
                 log "  STALE     $name $ver  ($pyl)  $sitep -- leftover record; the installed $name is $live. Remove it: rm -rf '$dist'"
                 add_issue "$name $ver record in $sitep is a leftover (installed: $live); delete $dist" ;;
        upgrade-pip|upgrade-certifi)
                 case "$dist" in
                     */Library/Python/*/lib/python/site-packages/*)
                         ust=$(user_site_target "$dist" "$pyver")
                         usu=${ust%%|*}; rest=${ust#*|}; envpy=${rest%%|*}; extra=${rest#*|}
                         log "  UPGRADE   $name $ver  ($pyl)  $sitep -> as $usu run $envpy -m pip install --user --upgrade$extra '$want'" ;;
                     *)
                         envpy=$(env_python "$envd" "$pyver")
                         extra=""
                         for bp in $BREW_PREFIXES; do [ "$envd" = "$bp" ] && extra=" --break-system-packages"; done
                         log "  UPGRADE   $name $ver  ($pyl)  $sitep -> run $envpy -m pip install --upgrade$extra '$want'" ;;
                 esac
                 if [ "$verdict" = upgrade-pip ]; then
                     add_issue "pip $ver ($pyl) in $sitep needs $FIXED_PIP+ (the site cert does not replace its certifi)"
                 else
                     add_issue "certifi $ver ($pyl) in $sitep needs $FIXED_CERTIFI+"
                 fi ;;
        *)       log "  ?         $dist (version not readable)" ;;
    esac
done < "$WORK/dists.txt"

log "------------------------------------------------------------"
if [ "$DRY_RUN" = "1" ]; then
    log "RESULT: dry run -- nothing was changed."
    [ -n "$ISSUES" ] && printf '%s\n' "$ISSUES" | while IFS= read -r l; do log "  - $l"; done
    log "===== END ====="
    exit 2
fi
if [ -n "$ISSUES" ]; then
    log "RESULT: site pip config set, but needs attention:"
    printf '%s\n' "$ISSUES" | while IFS= read -r l; do log "  - $l"; done
    [ "$VERIFIED" = 1 ] || { log "===== END ====="; exit 1; }
    log "===== END ====="
    exit 2
fi
log "RESULT: every pip on this Mac now verifies against $BUNDLE (no emSign)."
[ "$n_apple" -gt 0 ] && log "  Apple's CLT / Xcode pip ($n_apple dist-info) is still reported by version until Apple ships a fix."
log "===== END ====="
exit 0
