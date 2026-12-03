#!/bin/bash
# =============================================================================
# update-mongodb-compass.sh  (v1)
# Remediates : MongoDB Compass below the latest stable release (plugin 359480
#              "MongoDB Compass 1.44.0 < 1.49.12 Code Injection",
#              CVE-2026-96750, csmb-033 2026-12-02: 1.49.6), and later Compass
#              advisories of the same shape.
# Platform   : macOS (bash 3.2 compatible) | Deploy: Mosyle (runs as root)
#
# No pinned version. The target is the newest stable release in MongoDB's
# download feed (the one the Compass download page and Homebrew read):
#   https://info-mongodb-com.s3.amazonaws.com/com-download-center/compass.json
# Beta, Readonly and Isolated editions in the feed are ignored. Compass has a
# single release line, so every copy goes to that release.
#
# Steps:
#   1. Inventory /Applications/MongoDB Compass.app and per-user copies in
#      /Users/*/Applications (Tenable reports the app path). Spotlight copies
#      anywhere else, and the Readonly / Isolated editions, are reported, not
#      changed.
#   2. Nothing below the target -> exit 0 without downloading.
#   3. A copy with anything running from it (Compass or its helpers) defers
#      with exit 2 unless FORCE_CLOSE=1: quitting drops the user's open
#      connections and shell sessions.
#   4. Download the DMG for this Mac's CPU, mount it read-only, and check the
#      app's bundle ID, version, signature (Developer ID, MongoDB, Inc., team
#      4XWMY46275) and LSMinimumSystemVersion. The feed publishes no checksum,
#      and its "macOS 11.0+" text is out of date (1.53.4 needs 13.0), so the
#      app's own Info.plist decides whether this macOS can run it.
#   5. Replace each old copy: copy the new app beside it, swap, keep the old
#      owner, delete the old app only after the new one is in place.
#   6. Re-read every copy's version.
#
# CONFIG -- Mosyle passes no environment variables. Edit the block below
# before paste, or pass the same names from a terminal (DRY_RUN=1 ...).
# APP_DIR, USERS_DIR, LOG_DIR, WORK_DIR, OS_VERSION and FEED_ARCH may be set
# for tests.
#
# Exit: 0 = every Compass copy is current (or Compass is not installed)
#       2 = deferred (Compass running), macOS too old, not verified, or a copy
#           outside the updated locations is still old -- see the RESULT line
#       1 = could not run (feed, download, DMG contents or signature failed)
# =============================================================================

set -uo pipefail
HOME="${HOME:-/var/root}"
export HOME

# =============================================================================
CFG_DRY_RUN="0"
# Stop Compass running from a copy that needs the update. The user's open
# connections and shell sessions are closed. Off: that copy defers (exit 2).
CFG_FORCE_CLOSE="0"
# Seconds to wait after TERM before KILL when FORCE_CLOSE=1.
CFG_QUIT_TIMEOUT="20"
# Also update older ~/Applications/MongoDB Compass.app copies in place.
CFG_UPDATE_USER_COPIES="1"
CFG_FEED_URL="https://info-mongodb-com.s3.amazonaws.com/com-download-center/compass.json"
# Seconds allowed for the download and for copying the app into place.
CFG_DOWNLOAD_TIMEOUT="900"
CFG_COPY_TIMEOUT="600"
# =============================================================================
DRY_RUN="${DRY_RUN:-$CFG_DRY_RUN}"
FORCE_CLOSE="${FORCE_CLOSE:-$CFG_FORCE_CLOSE}"
QUIT_TIMEOUT="${QUIT_TIMEOUT:-$CFG_QUIT_TIMEOUT}"
UPDATE_USER_COPIES="${UPDATE_USER_COPIES:-$CFG_UPDATE_USER_COPIES}"
FEED_URL="${FEED_URL:-$CFG_FEED_URL}"
DOWNLOAD_TIMEOUT="${DOWNLOAD_TIMEOUT:-$CFG_DOWNLOAD_TIMEOUT}"
COPY_TIMEOUT="${COPY_TIMEOUT:-$CFG_COPY_TIMEOUT}"

APP_DIR="${APP_DIR:-/Applications}"
USERS_DIR="${USERS_DIR:-/Users}"
LOG_DIR="${LOG_DIR:-/var/log/composecure}"
LOG_FILE="$LOG_DIR/mongodb_compass_update.log"
WORK_DIR="${WORK_DIR:-/var/tmp/mongodb_compass_update_$$}"
APP_NAME="MongoDB Compass.app"
MC_TEAM_ID="4XWMY46275"
MC_BUNDLE_ID="com.mongodb.compass"

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"; }

is_version() { echo "$1" | grep -Eq '^[0-9]+\.[0-9]+(\.[0-9]+)*$'; }

# True when $1 >= $2, field by field; missing fields count as 0, so macOS
# "13" meets the app's "13.0".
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

# compass.json on stdin, $1 = arm64|x64 -> "version|url" for every stable
# standard-edition macOS DMG. Readonly/Isolated editions have their own file
# name prefix and betas a "-beta" version, so neither matches.
feed_dmgs() {
    grep -oE "https://downloads\.mongodb\.com/compass/mongodb-compass-[0-9]+(\.[0-9]+)+-darwin-$1\.dmg" |
        awk '!seen[$0]++ { v = $0; sub(/.*\/mongodb-compass-/, "", v); sub(/-darwin-.*/, "", v); print v "|" $0 }'
}

# "version|url" lines on stdin -> the newest one.
newest_item() {
    ni_best=""
    while IFS='|' read -r ni_v ni_u; do
        is_version "$ni_v" || continue
        if [ -z "$ni_best" ] || version_ge "$ni_v" "${ni_best%%|*}"; then ni_best="$ni_v|$ni_u"; fi
    done
    [ -n "$ni_best" ] && echo "$ni_best"
}

# `codesign -dv --verbose=2` output on stdin -> 0 when it is MongoDB's
# Developer ID Application signature on the Compass bundle.
signature_is_mongodb() {
    sm_out=$(cat)
    echo "$sm_out" | grep -q "^Identifier=$MC_BUNDLE_ID\$" || return 1
    echo "$sm_out" | grep -q "^TeamIdentifier=$MC_TEAM_ID\$" || return 1
    echo "$sm_out" | grep -qE "^Authority=Developer ID Application: .+ \\($MC_TEAM_ID\\)\$" || return 1
}

feed_arch() {
    if [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = "1" ]; then echo arm64; else echo x64; fi
}

descendants() (
    for d_child in $(pgrep -P "$1" 2>/dev/null); do
        descendants "$d_child"
        echo "$d_child"
    done
)

if [ "${COMPASS_UPDATE_SELFTEST:-0}" = "1" ]; then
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

# Processes running from inside a copy: Compass and its Helper apps (under
# Contents/Frameworks).
copy_pids() { pgrep -f "$1/Contents/" 2>/dev/null | tr '\n' ' ' | sed 's/ $//'; }

stop_copy() {
    sc_pids=$(copy_pids "$1")
    [ -n "$sc_pids" ] || return 0
    log "  Stopping processes from $1 (pid $sc_pids) -- FORCE_CLOSE=1."
    # shellcheck disable=SC2086
    kill $sc_pids 2>/dev/null
    sc_end=$(( $(date +%s) + QUIT_TIMEOUT ))
    while [ -n "$(copy_pids "$1")" ] && [ "$(date +%s)" -lt "$sc_end" ]; do sleep 1; done
    sc_pids=$(copy_pids "$1")
    if [ -n "$sc_pids" ]; then
        # shellcheck disable=SC2086
        kill -9 $sc_pids 2>/dev/null
        sleep 2
    fi
    [ -z "$(copy_pids "$1")" ]
}

# Swap $1 (an installed MongoDB Compass.app) for $SRC_APP. 0 = new app in place.
replace_app() {
    ra_dst="$1"
    ra_new="$ra_dst.new.$$"
    ra_old="$ra_dst.old.$$"
    ra_owner=$(owner_of "$ra_dst")
    rm -rf "$ra_new"
    STEP_LOG="$LOG_DIR/mongodb_compass_update_copy.log"
    if ! run_limited "$COPY_TIMEOUT" ditto "$SRC_APP" "$ra_new"; then
        rm -rf "$ra_new"
        add_issue "could not copy the new app to $ra_new -- $STEP_LOG"
        return 1
    fi
    [ -n "$ra_owner" ] && chown -R "$ra_owner" "$ra_new"
    ra_ver=$(app_version "$ra_new")
    if [ "$ra_ver" != "$TARGET" ]; then
        rm -rf "$ra_new"
        add_issue "the copied app at $ra_new reads ${ra_ver:-no version}, not $TARGET; $ra_dst left as it was"
        return 1
    fi
    if ! mv "$ra_dst" "$ra_old"; then
        rm -rf "$ra_new"
        add_issue "could not move $ra_dst aside; left as it was"
        return 1
    fi
    if ! mv "$ra_new" "$ra_dst"; then
        mv "$ra_old" "$ra_dst"
        rm -rf "$ra_new"
        add_issue "could not move the new app into $ra_dst; the old one was put back"
        return 1
    fi
    rm -rf "$ra_old"
    log "  Replaced $ra_dst (owner ${ra_owner:-unchanged})."
    return 0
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

OS_VERSION="${OS_VERSION:-$(sw_vers -productVersion 2>/dev/null)}"
FEED_ARCH="${FEED_ARCH:-$(feed_arch)}"
log "===== update-mongodb-compass.sh START ====="
log "Host: $(hostname -s 2>/dev/null || hostname)   macOS ${OS_VERSION:-?}   arch $FEED_ARCH"
log "DryRun=$DRY_RUN  ForceClose=$FORCE_CLOSE  UpdateUserCopies=$UPDATE_USER_COPIES"

log ""
log "[1] Installed copies"
MAIN_APP="$APP_DIR/$APP_NAME"
COPIES=""
if [ -d "$MAIN_APP" ]; then
    mv_ver=$(app_version "$MAIN_APP")
    log "  $MAIN_APP  ${mv_ver:-version unreadable}"
    COPIES="$MAIN_APP|$mv_ver|main"
fi
for ua in "$USERS_DIR"/*/Applications/"$APP_NAME"; do
    [ -d "$ua" ] || continue
    uv=$(app_version "$ua")
    log "  $ua  ${uv:-version unreadable}"
    COPIES="$COPIES
$ua|$uv|user"
done
OTHERS=""
if command -v mdfind >/dev/null 2>&1; then
    STEP_LOG="$LOG_DIR/mongodb_compass_update_mdfind.log"; : > "$STEP_LOG"
    run_limited 60 mdfind "kMDItemCFBundleIdentifier == '$MC_BUNDLE_ID*'"
    while IFS= read -r op; do
        [ -d "$op" ] || continue
        case "$op" in
            "$MAIN_APP"|"$USERS_DIR"/*/Applications/"$APP_NAME"|/Volumes/*|"$MAIN_APP".*) continue ;;
        esac
        ov=$(app_version "$op")
        ob=$(plist_value "$op" CFBundleIdentifier)
        if [ -n "$ob" ] && [ "$ob" != "$MC_BUNDLE_ID" ]; then
            log "  $op  ${ov:-version unreadable}  ($ob edition; reported only)"
        else
            log "  $op  ${ov:-version unreadable}  (found by Spotlight; reported only)"
        fi
        OTHERS="$OTHERS
$op|$ov"
    done < "$STEP_LOG"
fi
for bp in /opt/homebrew /usr/local; do
    [ -d "$bp/Caskroom/mongodb-compass" ] && log "  (Homebrew cask mongodb-compass record in $bp; brew skips it unless GREEDY -- Tenable reads the app)"
done
if [ -z "$COPIES" ] && [ -z "$OTHERS" ]; then
    finish 0 "MongoDB Compass is not installed. Nothing to do."
fi

log ""
log "[2] Latest stable release"
mkdir -p "$WORK_DIR"
FEED="$WORK_DIR/compass.json"
STEP_LOG="$LOG_DIR/mongodb_compass_update_feed.log"; : > "$STEP_LOG"
if ! run_limited 60 curl -fsSL --retry 2 -o "$FEED" "$FEED_URL" || ! grep -q '"versions"' "$FEED" 2>/dev/null; then
    add_issue "could not read the download feed $FEED_URL (proxy block page?) -- $STEP_LOG"
    finish 1 "latest MongoDB Compass version unknown -- nothing changed."
fi
PICK=$(feed_dmgs "$FEED_ARCH" < "$FEED" | newest_item)
if [ -z "$PICK" ]; then
    add_issue "the download feed lists no stable macOS $FEED_ARCH DMG -- $FEED_URL"
    finish 1 "latest MongoDB Compass version unknown -- nothing changed."
fi
TARGET="${PICK%%|*}"
T_URL="${PICK#*|}"
log "  Target: $TARGET  ($T_URL)"

TODO=""
while IFS='|' read -r cp cv ck; do
    [ -n "$cp" ] || continue
    if [ -n "$cv" ] && version_ge "$cv" "$TARGET"; then
        log "  OK       $cp $cv"
    elif [ "$ck" = "user" ] && [ "$UPDATE_USER_COPIES" != "1" ]; then
        log "  KEEP     $cp ${cv:-?} -- UPDATE_USER_COPIES=0"
        add_issue "$cp is ${cv:-unreadable} (< $TARGET); UPDATE_USER_COPIES=0"
    else
        log "  UPDATE   $cp ${cv:-?} -> $TARGET"
        TODO="$TODO
$cp|$cv"
    fi
done <<EOF
$COPIES
EOF
while IFS='|' read -r op ov; do
    [ -n "$op" ] || continue
    if [ -z "$ov" ] || ! version_ge "$ov" "$TARGET"; then
        add_issue "$op is ${ov:-unreadable} (< $TARGET) and is not in /Applications or ~/Applications; update or delete it by hand"
    fi
done <<EOF
$OTHERS
EOF
if [ -z "$TODO" ]; then
    [ -n "$ISSUES" ] && finish 2 "MongoDB Compass copies that this script updates are current ($TARGET); the items above still need attention."
    finish 0 "MongoDB Compass is current ($TARGET)."
fi

log ""
log "[3] Running Compass"
READY=""
while IFS='|' read -r cp cv; do
    [ -n "$cp" ] || continue
    rp=$(copy_pids "$cp")
    if [ -z "$rp" ]; then
        READY="$READY
$cp|$cv"
    elif [ "$FORCE_CLOSE" = "1" ]; then
        log "  $cp is running (pid $rp); will be stopped before the swap."
        READY="$READY
$cp|$cv"
    else
        log "  $cp is running (pid $rp) -- deferring this copy."
        add_issue "$cp ${cv:-?} is in use (pid $rp); re-run when Compass is closed, or set FORCE_CLOSE=1 (open connections are dropped)"
    fi
done <<EOF
$TODO
EOF
if [ -z "$READY" ]; then
    finish 2 "deferred: MongoDB Compass is running; nothing updated."
fi
if [ "$DRY_RUN" = "1" ]; then
    printf '%s\n' "$READY" | while IFS='|' read -r cp cv; do [ -n "$cp" ] && log "  [DRY_RUN] would replace $cp (${cv:-?}) with $TARGET"; done
    add_issue "dry run: nothing changed"
    finish 2 "dry run: target $TARGET."
fi

log ""
log "[4] Download and check"
DMG="$WORK_DIR/compass.dmg"
STEP_LOG="$LOG_DIR/mongodb_compass_update_download.log"; : > "$STEP_LOG"
if ! run_limited "$DOWNLOAD_TIMEOUT" curl -fsSL --retry 2 -o "$DMG" "$T_URL" || [ ! -s "$DMG" ]; then
    add_issue "download failed -- $STEP_LOG"
    finish 1 "could not download $T_URL."
fi
log "  Downloaded $(wc -c < "$DMG" | tr -d ' ') bytes."
MNT="$WORK_DIR/mnt"
mkdir -p "$MNT"
STEP_LOG="$LOG_DIR/mongodb_compass_update_mount.log"; : > "$STEP_LOG"
if ! run_limited 120 hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "$MNT" "$DMG"; then
    add_issue "hdiutil could not mount the DMG (proxy block page or truncated download?) -- $STEP_LOG"
    finish 1 "could not open the MongoDB Compass DMG."
fi
MOUNTED="$MNT"
SRC_APP="$MNT/$APP_NAME"
SRC_BID=$(plist_value "$SRC_APP" CFBundleIdentifier)
SRC_VER=$(app_version "$SRC_APP")
if [ "$SRC_BID" != "$MC_BUNDLE_ID" ] || [ "$SRC_VER" != "$TARGET" ]; then
    add_issue "the DMG's $APP_NAME is ${SRC_BID:-missing} ${SRC_VER:-?}, not $MC_BUNDLE_ID $TARGET"
    finish 1 "refused to install: the DMG does not hold Compass $TARGET."
fi
SRC_MIN=$(plist_value "$SRC_APP" LSMinimumSystemVersion)
if [ -n "$SRC_MIN" ] && [ -n "$OS_VERSION" ] && ! version_ge "$OS_VERSION" "$SRC_MIN"; then
    add_issue "Compass $TARGET needs macOS $SRC_MIN or later; this Mac runs $OS_VERSION. Upgrade macOS, or remove Compass if it is not needed"
    finish 2 "MongoDB Compass not updated: macOS $OS_VERSION is too old for $TARGET."
fi
STEP_LOG="$LOG_DIR/mongodb_compass_update_signature.log"; : > "$STEP_LOG"
if ! run_limited 300 codesign --verify --deep --strict "$SRC_APP"; then
    add_issue "codesign --verify failed for the DMG's $APP_NAME -- $STEP_LOG"
    finish 1 "refused to install an app whose signature does not verify."
fi
SIG_INFO="$WORK_DIR/codesign.txt"
codesign -dv --verbose=2 "$SRC_APP" > "$SIG_INFO" 2>&1
if ! signature_is_mongodb < "$SIG_INFO"; then
    while IFS= read -r l; do log "    $l"; done < "$SIG_INFO"
    add_issue "$APP_NAME is not signed with MongoDB's Developer ID (team $MC_TEAM_ID)"
    finish 1 "refused to install an unverified app."
fi
log "  Signature: $(sed -n 's/^Authority=\(Developer ID Application:.*\)$/\1/p' "$SIG_INFO" | head -n 1)"

log ""
log "[5] Replace"
while IFS='|' read -r cp cv; do
    [ -n "$cp" ] || continue
    if [ -n "$(copy_pids "$cp")" ]; then
        if [ "$FORCE_CLOSE" = "1" ]; then
            if ! stop_copy "$cp"; then
                add_issue "$cp is still running after TERM and KILL; not replaced"
                continue
            fi
        else
            add_issue "$cp ${cv:-?} was opened during the download; re-run when Compass is closed"
            continue
        fi
    fi
    replace_app "$cp"
done <<EOF
$READY
EOF

log ""
log "[6] Verify"
while IFS='|' read -r cp cv; do
    [ -n "$cp" ] || continue
    nv=$(app_version "$cp")
    if [ -n "$nv" ] && version_ge "$nv" "$TARGET"; then
        log "  $cp  $nv  OK"
    else
        log "  $cp  ${nv:-missing}  NOT CURRENT"
        add_issue "$cp is ${nv:-missing} after the update, not $TARGET"
    fi
done <<EOF
$READY
EOF

[ -n "$ISSUES" ] && finish 2 "MongoDB Compass $TARGET installed where possible; the items above still need attention."
finish 0 "MongoDB Compass is current ($TARGET)."
