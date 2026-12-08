#!/bin/bash
# =============================================================================
# update-intellij.sh  (v4)
# Remediates : JetBrains IntelliJ IDEA below a fixed version (plugin 362589
#              "IntelliJ IDEA < 2026.2.3 Remote Code Execution",
#              CVE-2026-100256, csmb-060 2026-12-08: 2026.2.0.1; earlier
#              plugin 312365, CVE-2026-41882, fixed in 2026.1.1), and later
#              IntelliJ advisories of the same shape.
# Platform   : macOS (bash 3.2 compatible) | Deploy: Mosyle (runs as root)
#
# No pinned version. Each copy moves to the newest release of its own
# release line (2026.2.0.1 -> the newest 2026.2.x), read at run time from
#   https://data.services.jetbrains.com/products/releases?code=IIU&type=release&latest=true&majorVersion=<line>
# Staying on the line keeps a perpetual fallback license valid; those cover
# only versions released before a date. If that line has no release >=
# MIN_VERSION (the finding's fixed version), the copy moves to the newest
# release of all (ALLOW_NEW_LINE=1) or is reported (0).
#
# Since 2025.3 Community and Ultimate ship as one product, "IntelliJ IDEA"
# (product code IU, idea-<version>.dmg). The Community-only line ended at
# 2025.3, so an "IntelliJ IDEA CE.app" is reported, not replaced.
#
# Steps:
#   1. Inventory /Applications/IntelliJ IDEA.app and ~/Applications copies.
#      Toolbox symlinks, CE copies and other Spotlight hits are reported.
#   2. Target per copy from the releases API; nothing below it -> exit 0.
#   3. Quit a running IDE (FORCE_CLOSE=1, the v3 behaviour): ask it to quit
#      as the console user, then TERM (IntelliJ saves and exits on TERM),
#      then KILL. FORCE_CLOSE=0 defers that copy with exit 2.
#   4. Download the DMG, check its size and SHA-256 against the API, mount
#      it read-only, and check the app's bundle ID, version, signature
#      (Developer ID, JetBrains s.r.o., team 2ZEFAR8TH3) and
#      LSMinimumSystemVersion.
#   5. Replace: copy beside the old app, keep its owner, swap; the old app is
#      put back if the swap fails.
#   6. Re-read every version.
#
# v4 (csmb-060, 2026-12-08): v3 pinned TARGET_VERSION=2026.1.1, so on
#   2026.2.0.1 it logged "Already at or above 2026.1.1" and exited 0 while
#   plugin 362589 stayed open. Its idea{IU,IC}-<ver> DMG names and CE
#   download no longer match what JetBrains ships. It also removed the old
#   app before moving the new one in, killed the IDE 5 s after the quit
#   request, and had no checksum, CONFIG block or exit-2 states.
#
# CONFIG -- Mosyle passes no environment variables. Edit the block below
# before paste, or pass the same names from a terminal (DRY_RUN=1 ...).
# APP_DIR, USERS_DIR, LOG_DIR, WORK_DIR, OS_VERSION and FEED_ARCH may be set
# for tests.
#
# Exit: 0 = every IntelliJ IDEA copy handled is current (or none installed)
#       2 = deferred (IDE running, FORCE_CLOSE=0), no fixed release on the
#           line and ALLOW_NEW_LINE=0, not verified, or a copy outside the
#           handled locations is still old -- see the RESULT line
#       1 = could not run (API, download, checksum, DMG or signature)
# =============================================================================

set -uo pipefail
HOME="${HOME:-/var/root}"
export HOME

# =============================================================================
CFG_DRY_RUN="0"
# The finding's fixed version. A copy whose release line has nothing at or
# above it moves to the newest line (ALLOW_NEW_LINE=1) or is reported.
CFG_MIN_VERSION="2026.2.3"
CFG_ALLOW_NEW_LINE="1"
# Quit a running IDE to update it (v3 default). Unsaved work is normally
# saved by IntelliJ on quit; a modal dialog can still lose it. 0 = defer.
CFG_FORCE_CLOSE="1"
# Seconds to wait after the quit request, and again after TERM.
CFG_QUIT_TIMEOUT="45"
# Also update older ~/Applications/IntelliJ IDEA.app copies in place.
CFG_UPDATE_USER_COPIES="1"
CFG_API_URL="https://data.services.jetbrains.com/products/releases?code=IIU&type=release&latest=true"
CFG_DOWNLOAD_TIMEOUT="2400"
CFG_COPY_TIMEOUT="900"
# =============================================================================
DRY_RUN="${DRY_RUN:-$CFG_DRY_RUN}"
MIN_VERSION="${MIN_VERSION:-$CFG_MIN_VERSION}"
ALLOW_NEW_LINE="${ALLOW_NEW_LINE:-$CFG_ALLOW_NEW_LINE}"
FORCE_CLOSE="${FORCE_CLOSE:-$CFG_FORCE_CLOSE}"
QUIT_TIMEOUT="${QUIT_TIMEOUT:-$CFG_QUIT_TIMEOUT}"
UPDATE_USER_COPIES="${UPDATE_USER_COPIES:-$CFG_UPDATE_USER_COPIES}"
API_URL="${API_URL:-$CFG_API_URL}"
DOWNLOAD_TIMEOUT="${DOWNLOAD_TIMEOUT:-$CFG_DOWNLOAD_TIMEOUT}"
COPY_TIMEOUT="${COPY_TIMEOUT:-$CFG_COPY_TIMEOUT}"

APP_DIR="${APP_DIR:-/Applications}"
USERS_DIR="${USERS_DIR:-/Users}"
LOG_DIR="${LOG_DIR:-/var/log/composecure}"
LOG_FILE="$LOG_DIR/intellij_update.log"
WORK_DIR="${WORK_DIR:-/var/tmp/intellij_update_$$}"
APP_NAME="IntelliJ IDEA.app"
JB_TEAM_ID="2ZEFAR8TH3"
JB_BUNDLE_ID="com.jetbrains.intellij"

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"; }

is_version() { echo "$1" | grep -Eq '^[0-9]+\.[0-9]+(\.[0-9]+)*$'; }

# True when $1 >= $2, field by field; missing fields count as 0, so
# 2026.2 equals 2026.2.0 and 2026.2.0.1 is above both.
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

# 2026.2.0.1 -> 2026.2 (the API's majorVersion).
release_line() { echo "$1" | cut -d. -f1-2; }

# One-release API answer (latest=true) on stdin, $1 = mac|macM1 ->
# "version|link|size|checksumLink", or nothing.
api_release() {
    ar_json=$(cat)
    ar_ver=$(printf '%s' "$ar_json" | grep -oE '"version":"[^"]*"' | head -n 1 | cut -d'"' -f4)
    ar_dl=$(printf '%s' "$ar_json" | grep -oE "\"$1\":\\{[^}]*\\}" | head -n 1)
    ar_link=$(printf '%s' "$ar_dl" | grep -oE '"link":"[^"]*"' | cut -d'"' -f4)
    ar_size=$(printf '%s' "$ar_dl" | grep -oE '"size":[0-9]+' | cut -d: -f2)
    ar_sum=$(printf '%s' "$ar_dl" | grep -oE '"checksumLink":"[^"]*"' | cut -d'"' -f4)
    is_version "$ar_ver" || return 1
    case "$ar_link" in https://download.jetbrains.com/*.dmg) ;; *) return 1 ;; esac
    echo "$ar_ver|$ar_link|$ar_size|$ar_sum"
}

# <file>.dmg.sha256 on stdin ("<sha256> *idea-...dmg") -> lowercase SHA-256.
sha_from_file() { awk '{ print tolower($1); exit }' | grep -E '^[0-9a-f]{64}$'; }

# `codesign -dv --verbose=2` output on stdin -> 0 when it is JetBrains'
# Developer ID Application signature on the IntelliJ IDEA bundle.
signature_is_jetbrains() {
    sj_out=$(cat)
    echo "$sj_out" | grep -q "^Identifier=$JB_BUNDLE_ID\$" || return 1
    echo "$sj_out" | grep -q "^TeamIdentifier=$JB_TEAM_ID\$" || return 1
    echo "$sj_out" | grep -qE "^Authority=Developer ID Application: .+ \\($JB_TEAM_ID\\)\$" || return 1
}

feed_arch() {
    if [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = "1" ]; then echo macM1; else echo mac; fi
}

descendants() (
    for d_child in $(pgrep -P "$1" 2>/dev/null); do
        descendants "$d_child"
        echo "$d_child"
    done
)

if [ "${INTELLIJ_UPDATE_SELFTEST:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

mkdir -p "$LOG_DIR"
cd /tmp || exit 1
ISSUES=""
add_issue() { ISSUES="${ISSUES}${ISSUES:+
}$1"; }
MOUNTED=""
cleanup() {
    [ -n "$MOUNTED" ] && hdiutil detach -force "$MOUNTED" >/dev/null 2>&1
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

plist_value() {
    pv_plist="$1/Contents/Info.plist"
    [ -f "$pv_plist" ] || return 0
    defaults read "$pv_plist" "$2" 2>/dev/null
    return 0
}

app_version() {
    av_v=$(plist_value "$1" CFBundleShortVersionString)
    is_version "$av_v" && echo "$av_v"
    return 0
}

owner_of() { stat -f '%Su:%Sg' "$1" 2>/dev/null; }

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

# The IDE and anything it launched from its bundle (fsnotifier, the JBR).
copy_pids() { pgrep -f "$1/Contents/" 2>/dev/null | tr '\n' ' ' | sed 's/ $//'; }

wait_gone() {
    wg_end=$(( $(date +%s) + QUIT_TIMEOUT ))
    while [ -n "$(copy_pids "$1")" ] && [ "$(date +%s)" -lt "$wg_end" ]; do sleep 1; done
    [ -z "$(copy_pids "$1")" ]
}

stop_copy() {
    sc_pids=$(copy_pids "$1")
    [ -n "$sc_pids" ] || return 0
    log "  Quitting the IDE running from $1 (pid $sc_pids) -- FORCE_CLOSE=1."
    sc_user=$(stat -f %Su /dev/console 2>/dev/null)
    case "$sc_user" in
        ""|root|loginwindow|_*) ;;
        *)
            sc_uid=$(id -u "$sc_user" 2>/dev/null)
            [ -n "$sc_uid" ] && launchctl asuser "$sc_uid" sudo -u "$sc_user" \
                osascript -e "tell application \"$1\" to quit" >/dev/null 2>&1
            wait_gone "$1" && { log "  Quit."; return 0; } ;;
    esac
    sc_pids=$(copy_pids "$1")
    log "  Sending TERM (pid $sc_pids)."
    # shellcheck disable=SC2086
    kill $sc_pids 2>/dev/null
    wait_gone "$1" && { log "  Stopped."; return 0; }
    sc_pids=$(copy_pids "$1")
    log "  Still running after TERM; sending KILL (pid $sc_pids)."
    # shellcheck disable=SC2086
    kill -9 $sc_pids 2>/dev/null
    sleep 2
    [ -z "$(copy_pids "$1")" ]
}

# Swap $1 for $SRC_APP. 0 = new app in place.
replace_app() {
    ra_dst="$1"; ra_new="$ra_dst.new.$$"; ra_old="$ra_dst.old.$$"
    ra_owner=$(owner_of "$ra_dst")
    rm -rf "$ra_new"
    STEP_LOG="$LOG_DIR/intellij_update_copy.log"
    if ! run_limited "$COPY_TIMEOUT" ditto "$SRC_APP" "$ra_new"; then
        rm -rf "$ra_new"
        add_issue "could not copy the new app to $ra_new (disk full?) -- $STEP_LOG"
        return 1
    fi
    [ -n "$ra_owner" ] && chown -R "$ra_owner" "$ra_new"
    ra_ver=$(app_version "$ra_new")
    if [ "$ra_ver" != "$T_VER" ]; then
        rm -rf "$ra_new"
        add_issue "the copied app at $ra_new reads ${ra_ver:-no version}, not $T_VER; $ra_dst left as it was"
        return 1
    fi
    if ! mv "$ra_dst" "$ra_old"; then
        rm -rf "$ra_new"; add_issue "could not move $ra_dst aside; left as it was"; return 1
    fi
    if ! mv "$ra_new" "$ra_dst"; then
        mv "$ra_old" "$ra_dst"; rm -rf "$ra_new"
        add_issue "could not move the new app into $ra_dst; the old one was put back"; return 1
    fi
    rm -rf "$ra_old"
    log "  Replaced $ra_dst (owner ${ra_owner:-unchanged})."
}

finish() {
    log ""
    log "================ SUMMARY ================"
    if [ -n "$ISSUES" ]; then
        log "Problems:"
        printf '%s\n' "$ISSUES" | while IFS= read -r l; do log "  - $l"; done
    fi
    log "RESULT: $2"
    log "===== END ====="
    exit "$1"
}
summary_exit() {
    if [ -n "$ISSUES" ]; then finish 2 "$1; the items above still need attention."; fi
    finish 0 "$1."
}

# Releases API for one line ($1, empty = newest of all) -> api_release line.
fetch_release() {
    fr_url="$API_URL"
    [ -n "$1" ] && fr_url="$fr_url&majorVersion=$1"
    fr_out="$WORK_DIR/releases_${1:-latest}.json"
    STEP_LOG="$LOG_DIR/intellij_update_api.log"
    run_limited 60 curl -fsSL --retry 2 -o "$fr_out" "$fr_url" || return 2
    api_release "$FEED_ARCH" < "$fr_out"
}

OS_VERSION="${OS_VERSION:-$(sw_vers -productVersion 2>/dev/null)}"
FEED_ARCH="${FEED_ARCH:-$(feed_arch)}"
log "===== update-intellij.sh (v4) START ====="
log "Host: $(hostname -s 2>/dev/null || hostname)   macOS ${OS_VERSION:-?}   download $FEED_ARCH"
log "DryRun=$DRY_RUN  MinVersion=$MIN_VERSION  AllowNewLine=$ALLOW_NEW_LINE  ForceClose=$FORCE_CLOSE  UpdateUserCopies=$UPDATE_USER_COPIES"
if ! is_version "$MIN_VERSION"; then
    finish 1 "MIN_VERSION '$MIN_VERSION' is not a version."
fi

log ""
log "[1] Installed copies"
COPIES=""
note_copy() {  # path kind
    if [ -L "$1" ]; then
        log "  $1 -> $(readlink "$1")  (symlink, likely JetBrains Toolbox; reported only)"
        nc_v=$(app_version "$1")
        if [ -z "$nc_v" ] || ! version_ge "$nc_v" "$MIN_VERSION"; then
            add_issue "$1 is a symlink (${nc_v:-version unreadable}); update it in JetBrains Toolbox"
        fi
        return 0
    fi
    nc_v=$(app_version "$1")
    log "  $1  ${nc_v:-version unreadable}"
    COPIES="$COPIES
$1|$nc_v|$2"
}
[ -e "$APP_DIR/$APP_NAME" ] && note_copy "$APP_DIR/$APP_NAME" main
for ua in "$USERS_DIR"/*/Applications/"$APP_NAME"; do
    [ -e "$ua" ] && note_copy "$ua" user
done
OTHERS=""
for ce in "$APP_DIR/IntelliJ IDEA CE.app" "$USERS_DIR"/*/Applications/"IntelliJ IDEA CE.app"; do
    [ -d "$ce" ] || continue
    cv=$(app_version "$ce")
    log "  $ce  ${cv:-version unreadable}  (Community Edition; reported only)"
    if [ -z "$cv" ] || ! version_ge "$cv" "$MIN_VERSION"; then
        add_issue "$ce is ${cv:-unreadable}; the Community line ended at 2025.3 -- install IntelliJ IDEA (free tier) and delete it"
    fi
done
if command -v mdfind >/dev/null 2>&1; then
    STEP_LOG="$LOG_DIR/intellij_update_mdfind.log"; : > "$STEP_LOG"
    run_limited 60 mdfind "kMDItemCFBundleIdentifier == '$JB_BUNDLE_ID'"
    while IFS= read -r op; do
        [ -d "$op" ] || continue
        case "$op" in
            "$APP_DIR/$APP_NAME"|"$APP_DIR/$APP_NAME".*|"$USERS_DIR"/*/Applications/"$APP_NAME"|/Volumes/*) continue ;;
        esac
        ov=$(app_version "$op")
        log "  $op  ${ov:-version unreadable}  (found by Spotlight; reported only)"
        OTHERS="$OTHERS
$op|$ov"
    done < "$STEP_LOG"
fi
while IFS='|' read -r op ov; do
    [ -n "$op" ] || continue
    if [ -z "$ov" ] || ! version_ge "$ov" "$MIN_VERSION"; then
        add_issue "$op is ${ov:-unreadable} (< $MIN_VERSION) and is not in /Applications or ~/Applications; update or delete it by hand"
    fi
done <<EOF
$OTHERS
EOF
if [ -z "$COPIES" ]; then
    [ -n "$ISSUES" ] && finish 2 "no IntelliJ IDEA copy this script updates; the items above still need attention."
    finish 0 "IntelliJ IDEA is not installed in /Applications or ~/Applications. Nothing to do."
fi

log ""
log "[2] Target per copy"
mkdir -p "$WORK_DIR"
NEWEST=""
TODO=""
while IFS='|' read -r cp cv ck; do
    [ -n "$cp" ] || continue
    if [ "$ck" = "user" ] && [ "$UPDATE_USER_COPIES" != "1" ]; then
        if [ -z "$cv" ] || ! version_ge "$cv" "$MIN_VERSION"; then
            log "  KEEP     $cp ${cv:-?} -- UPDATE_USER_COPIES=0"
            add_issue "$cp is ${cv:-unreadable} (< $MIN_VERSION); UPDATE_USER_COPIES=0"
        fi
        continue
    fi
    pick=""
    if [ -n "$cv" ]; then
        line=$(release_line "$cv")
        pick=$(fetch_release "$line"); prc=$?
        if [ "$prc" -eq 2 ]; then
            add_issue "could not read the JetBrains releases API ($API_URL) -- $LOG_DIR/intellij_update_api.log"
            finish 1 "IntelliJ IDEA target unknown -- nothing changed."
        fi
        if [ -n "$pick" ] && ! version_ge "${pick%%|*}" "$MIN_VERSION"; then
            log "  $cp: newest $line release is ${pick%%|*}, below $MIN_VERSION"
            pick=""
        fi
    fi
    if [ -z "$pick" ]; then
        if [ -n "$cv" ] && [ "$ALLOW_NEW_LINE" != "1" ]; then
            if version_ge "$cv" "$MIN_VERSION"; then log "  OK       $cp $cv"; continue; fi
            add_issue "$cp ${cv} has no release >= $MIN_VERSION on its line; ALLOW_NEW_LINE=0 (check the license covers a newer line, then set 1)"
            continue
        fi
        if [ -z "$NEWEST" ]; then
            NEWEST=$(fetch_release ""); nrc=$?
            if [ "$nrc" -eq 2 ] || [ -z "$NEWEST" ]; then
                add_issue "could not read the newest release from the JetBrains releases API -- $LOG_DIR/intellij_update_api.log"
                finish 1 "IntelliJ IDEA target unknown -- nothing changed."
            fi
        fi
        pick="$NEWEST"
        [ -n "$cv" ] && log "  $cp: moving to the newest line, ${pick%%|*} (a perpetual fallback license may not cover it)"
    fi
    pv="${pick%%|*}"
    if [ -n "$cv" ] && version_ge "$cv" "$pv"; then
        log "  OK       $cp $cv (newest on its line: $pv)"
    else
        log "  UPDATE   $cp ${cv:-?} -> $pv"
        TODO="$TODO
$cp|$cv|$pick"
    fi
done <<EOF
$COPIES
EOF
if [ -z "$TODO" ]; then
    summary_exit "IntelliJ IDEA is current"
fi

log ""
log "[3] Running IDE"
READY=""
while IFS='|' read -r cp cv pv pl ps psum; do
    [ -n "$cp" ] || continue
    rp=$(copy_pids "$cp")
    if [ -n "$rp" ] && [ -n "$cv" ] && version_ge "$cv" "$MIN_VERSION"; then
        log "  $cp $cv is running and already >= $MIN_VERSION; $pv waits until it is closed."
        continue
    fi
    if [ -n "$rp" ] && [ "$FORCE_CLOSE" != "1" ]; then
        log "  $cp is running (pid $rp) -- deferring this copy."
        add_issue "$cp ${cv:-?} is in use (pid $rp); re-run when IntelliJ IDEA is closed, or set FORCE_CLOSE=1"
        continue
    fi
    [ -n "$rp" ] && log "  $cp is running (pid $rp); it will be quit before the swap."
    READY="$READY
$cp|$cv|$pv|$pl|$ps|$psum"
done <<EOF
$TODO
EOF
if [ -z "$READY" ]; then
    [ -n "$ISSUES" ] && finish 2 "deferred: IntelliJ IDEA is running; nothing updated."
    finish 0 "IntelliJ IDEA is at or above $MIN_VERSION; the newer patch installs on a run while the IDE is closed."
fi
if [ "$DRY_RUN" = "1" ]; then
    printf '%s\n' "$READY" | while IFS='|' read -r cp cv pv pl ps psum; do [ -n "$cp" ] && log "  [DRY_RUN] would replace $cp (${cv:-?}) with $pv from $pl"; done
    add_issue "dry run: nothing changed"
    finish 2 "dry run."
fi

# Download, check and mount the DMG for "$@" (version link size sumlink).
# Sets SRC_APP / T_VER; 0 = ready to copy.
prepare_dmg() {
    T_VER="$1"; pd_link="$2"; pd_size="$3"; pd_sum="$4"
    [ -n "$MOUNTED" ] && { hdiutil detach -force "$MOUNTED" >/dev/null 2>&1; MOUNTED=""; }
    pd_dmg="$WORK_DIR/$(basename "$pd_link")"
    pd_free=$(df -k "$APP_DIR" 2>/dev/null | awk 'NR == 2 { print $4 }')
    if [ -n "$pd_size" ] && [ -n "$pd_free" ] && [ $(( pd_free * 1024 )) -lt $(( pd_size * 4 )) ]; then
        add_issue "not enough free disk for $T_VER: $(( pd_free / 1024 )) MB free, about $(( pd_size * 4 / 1048576 )) MB needed for the DMG and the copy"
        return 1
    fi
    STEP_LOG="$LOG_DIR/intellij_update_download.log"; : > "$STEP_LOG"
    if ! run_limited 60 curl -fsSL --retry 2 -o "$WORK_DIR/dmg.sha256" "$pd_sum"; then
        add_issue "could not read $pd_sum -- $STEP_LOG"; return 1
    fi
    pd_want=$(sha_from_file < "$WORK_DIR/dmg.sha256")
    if [ -z "$pd_want" ]; then
        add_issue "$pd_sum holds no SHA-256 (proxy block page?)"; return 1
    fi
    if [ ! -s "$pd_dmg" ]; then
        log "  Downloading $pd_link"
        if ! run_limited "$DOWNLOAD_TIMEOUT" curl -fsSL --retry 2 -o "$pd_dmg" "$pd_link" || [ ! -s "$pd_dmg" ]; then
            add_issue "download of $pd_link failed -- $STEP_LOG"; rm -f "$pd_dmg"; return 1
        fi
    fi
    pd_len=$(wc -c < "$pd_dmg" | tr -d ' ')
    if [ -n "$pd_size" ] && [ "$pd_len" != "$pd_size" ]; then
        add_issue "the DMG is $pd_len bytes; the API says $pd_size (proxy block page or truncated)"; rm -f "$pd_dmg"; return 1
    fi
    pd_got=$(shasum -a 256 "$pd_dmg" 2>/dev/null | awk '{ print tolower($1) }')
    if [ "$pd_got" != "$pd_want" ]; then
        add_issue "the DMG's SHA-256 does not match $pd_sum"; rm -f "$pd_dmg"; return 1
    fi
    log "  Downloaded $pd_len bytes; size and SHA-256 match JetBrains."
    pd_mnt="$WORK_DIR/mnt"
    mkdir -p "$pd_mnt"
    STEP_LOG="$LOG_DIR/intellij_update_mount.log"; : > "$STEP_LOG"
    if ! run_limited 300 hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "$pd_mnt" "$pd_dmg"; then
        add_issue "hdiutil could not mount the DMG -- $STEP_LOG"; return 1
    fi
    MOUNTED="$pd_mnt"
    SRC_APP="$pd_mnt/$APP_NAME"
    pd_bid=$(plist_value "$SRC_APP" CFBundleIdentifier)
    pd_ver=$(app_version "$SRC_APP")
    if [ "$pd_bid" != "$JB_BUNDLE_ID" ] || [ "$pd_ver" != "$T_VER" ]; then
        add_issue "the DMG's $APP_NAME is ${pd_bid:-missing} ${pd_ver:-?}, not $JB_BUNDLE_ID $T_VER"; return 1
    fi
    pd_min=$(plist_value "$SRC_APP" LSMinimumSystemVersion)
    if [ -n "$pd_min" ] && [ -n "$OS_VERSION" ] && ! version_ge "$OS_VERSION" "$pd_min"; then
        add_issue "IntelliJ IDEA $T_VER needs macOS $pd_min or later; this Mac runs $OS_VERSION"; return 1
    fi
    STEP_LOG="$LOG_DIR/intellij_update_signature.log"; : > "$STEP_LOG"
    if ! run_limited 900 codesign --verify --deep --strict "$SRC_APP"; then
        add_issue "codesign --verify failed for the DMG's $APP_NAME -- $STEP_LOG"; return 1
    fi
    pd_sig="$WORK_DIR/codesign.txt"
    codesign -dv --verbose=2 "$SRC_APP" > "$pd_sig" 2>&1
    if ! signature_is_jetbrains < "$pd_sig"; then
        while IFS= read -r l; do log "    $l"; done < "$pd_sig"
        add_issue "$APP_NAME is not signed with JetBrains' Developer ID (team $JB_TEAM_ID)"; return 1
    fi
    log "  Signature: $(sed -n 's/^Authority=\(Developer ID Application:.*\)$/\1/p' "$pd_sig" | head -n 1)"
    return 0
}

log ""
log "[4] Download, check and replace"
HARD_FAIL=0
CUR_KEY=""
CUR_OK=1
while IFS='|' read -r cp cv pv pl ps psum; do
    [ -n "$cp" ] || continue
    if [ "$pv|$pl" != "$CUR_KEY" ]; then
        CUR_KEY="$pv|$pl"
        if prepare_dmg "$pv" "$pl" "$ps" "$psum"; then CUR_OK=1; else CUR_OK=0; HARD_FAIL=1; fi
    fi
    if [ "$CUR_OK" != "1" ]; then
        log "  $cp not updated (the $pv download did not pass its checks)."
        continue
    fi
    if [ -n "$(copy_pids "$cp")" ]; then
        if [ "$FORCE_CLOSE" = "1" ]; then
            if ! stop_copy "$cp"; then
                add_issue "$cp is still running after quit, TERM and KILL; not replaced"
                continue
            fi
        else
            add_issue "$cp ${cv:-?} was opened during the download; re-run when IntelliJ IDEA is closed"
            continue
        fi
    fi
    replace_app "$cp"
done <<EOF
$(printf '%s\n' "$READY" | sort -t'|' -k3,3)
EOF

log ""
log "[5] Verify"
NOT_FIXED=0
while IFS='|' read -r cp cv pv pl ps psum; do
    [ -n "$cp" ] || continue
    nv=$(app_version "$cp")
    if [ -n "$nv" ] && version_ge "$nv" "$pv"; then
        log "  $cp  $nv  OK"
    else
        log "  $cp  ${nv:-missing}  NOT CURRENT (want $pv)"
        NOT_FIXED=1
    fi
done <<EOF
$READY
EOF
if [ "$NOT_FIXED" = "1" ] && [ "$HARD_FAIL" = "1" ]; then
    finish 1 "IntelliJ IDEA not updated: the download did not pass its checks."
fi
summary_exit "IntelliJ IDEA updated"
