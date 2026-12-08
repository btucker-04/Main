#!/bin/bash
# =============================================================================
# update-docker-desktop.sh  (v1)
# Remediates : Docker Desktop below a fixed version (plugin 374216 "Docker
#              Desktop < 4.97.0 Multiple Vulnerabilities", CVE-2026-99999,
#              CVE-2026-114409), and later Docker Desktop advisories of the
#              same shape (raise CFG_MIN_VERSION).
# Platform   : macOS (bash 3.2 compatible) | Deploy: Mosyle (runs as root)
#
# csmb-073 (2026-12-08) was flagged for
#   /Users/Developer/Library/Application Support/com.docker.install/in_progress/Docker.app  4.80.0
# a copy Docker's in-app updater left behind when an update did not finish.
# Tenable reads every Docker.app, so these staging copies are findings too.
#
# MIN_VERSION is the finding's fixed version: a floor, not the target. The
# target is whatever Docker serves at its "latest" URL
#   https://desktop.docker.com/mac/main/<arm64|amd64>/Docker.dmg
# (4.102.0 build 247973 on 2026-12-08). That URL names no version, and the
# Sparkle appcast serves a 4.99.0 bridge release instead of the newest, so a
# copy at or above MIN_VERSION is left alone rather than downloading 550 MB
# to find out whether something newer exists.
#
# Steps:
#   1. Inventory /Applications/Docker.app, ~/Applications/Docker.app, and
#      updater staging copies in
#      ~/Library/Application Support/com.docker.install/in_progress. Other
#      copies Spotlight finds are reported, not changed.
#   2. Remove each staging folder whose Docker.app is below MIN_VERSION (or
#      below the installed app), has nothing running from it, and has not
#      been written to for STAGING_IDLE_MINUTES (an update in progress).
#   3. If an installed Docker.app is below MIN_VERSION: defer with exit 2
#      while Docker Desktop is running (quitting it stops every container)
#      unless FORCE_CLOSE=1.
#   4. Download the latest DMG and check it against Docker's checksums.txt,
#      mount it read-only, and check the app's bundle ID, version >=
#      MIN_VERSION, LSMinimumSystemVersion, and signature (Developer ID,
#      Docker Inc, team 9BNSXJN65R).
#   5. Install with Docker's own installer,
#        <dmg>/Docker.app/Contents/MacOS/install --accept-license --user=<user>
#      which replaces /Applications/Docker.app and its privileged helper
#      (com.docker.vmnetd). <user> is the console user, else the app's owner.
#      A ~/Applications copy is replaced in place instead.
#   6. Re-read every version and every staging folder.
#
# CONFIG -- Mosyle passes no environment variables. Edit the block below
# before paste, or pass the same names from a terminal (DRY_RUN=1 ...).
# APP_DIR, USERS_DIR, LOG_DIR, WORK_DIR, OS_VERSION and FEED_ARCH may be set
# for tests.
#
# Exit: 0 = no Docker.app below MIN_VERSION remains (or none is installed)
#       2 = deferred (Docker running, staging copy busy), macOS too old, not
#           verified, or a copy outside the handled locations is still old
#       1 = could not run (download, checksum, DMG contents or signature)
# =============================================================================

set -uo pipefail
HOME="${HOME:-/var/root}"
export HOME

# =============================================================================
CFG_DRY_RUN="0"
# The finding's fixed version. Copies below it are updated or removed.
CFG_MIN_VERSION="4.97.0"
# Quit Docker Desktop when it is running from a copy that needs the update.
# Every running container stops. Off: that copy defers (exit 2).
CFG_FORCE_CLOSE="0"
# Seconds to wait after TERM before KILL when FORCE_CLOSE=1.
CFG_QUIT_TIMEOUT="30"
# Remove vulnerable leftover updater staging copies.
CFG_REMOVE_STAGING="1"
# A staging folder written to within this many minutes is an update in
# progress and is left alone.
CFG_STAGING_IDLE_MINUTES="60"
# Also update older ~/Applications/Docker.app copies in place.
CFG_UPDATE_USER_COPIES="1"
CFG_DOWNLOAD_BASE="https://desktop.docker.com/mac/main"
CFG_DOWNLOAD_TIMEOUT="1800"
CFG_INSTALL_TIMEOUT="900"
# =============================================================================
DRY_RUN="${DRY_RUN:-$CFG_DRY_RUN}"
MIN_VERSION="${MIN_VERSION:-$CFG_MIN_VERSION}"
FORCE_CLOSE="${FORCE_CLOSE:-$CFG_FORCE_CLOSE}"
QUIT_TIMEOUT="${QUIT_TIMEOUT:-$CFG_QUIT_TIMEOUT}"
REMOVE_STAGING="${REMOVE_STAGING:-$CFG_REMOVE_STAGING}"
STAGING_IDLE_MINUTES="${STAGING_IDLE_MINUTES:-$CFG_STAGING_IDLE_MINUTES}"
UPDATE_USER_COPIES="${UPDATE_USER_COPIES:-$CFG_UPDATE_USER_COPIES}"
DOWNLOAD_BASE="${DOWNLOAD_BASE:-$CFG_DOWNLOAD_BASE}"
DOWNLOAD_TIMEOUT="${DOWNLOAD_TIMEOUT:-$CFG_DOWNLOAD_TIMEOUT}"
INSTALL_TIMEOUT="${INSTALL_TIMEOUT:-$CFG_INSTALL_TIMEOUT}"

APP_DIR="${APP_DIR:-/Applications}"
USERS_DIR="${USERS_DIR:-/Users}"
LOG_DIR="${LOG_DIR:-/var/log/composecure}"
LOG_FILE="$LOG_DIR/docker_desktop_update.log"
WORK_DIR="${WORK_DIR:-/var/tmp/docker_desktop_update_$$}"
STAGING_SUBDIR="Library/Application Support/com.docker.install/in_progress"
DD_TEAM_ID="9BNSXJN65R"
DD_BUNDLE_ID="com.docker.docker"

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"; }

is_version() { echo "$1" | grep -Eq '^[0-9]+\.[0-9]+(\.[0-9]+)*$'; }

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

# checksums.txt on stdin ("<sha256> *Docker.dmg") -> the lowercase SHA-256.
checksum_for_dmg() {
    awk '$2 == "*Docker.dmg" || $2 == "Docker.dmg" { print tolower($1); exit }' | grep -E '^[0-9a-f]{64}$'
}

# `codesign -dv --verbose=2` output on stdin -> 0 when it is Docker's
# Developer ID Application signature on the Docker.app bundle.
signature_is_docker() {
    sd_out=$(cat)
    echo "$sd_out" | grep -q "^Identifier=$DD_BUNDLE_ID\$" || return 1
    echo "$sd_out" | grep -q "^TeamIdentifier=$DD_TEAM_ID\$" || return 1
    echo "$sd_out" | grep -qE "^Authority=Developer ID Application: .+ \\($DD_TEAM_ID\\)\$" || return 1
}

# Staging copy version $1, installed /Applications version $2 (may be
# empty), MIN_VERSION $3 -> 0 when the staging copy is stale: below the
# floor, or older than what is installed.
staging_is_stale() {
    is_version "$1" || return 0
    version_ge "$1" "$3" || return 0
    [ -n "$2" ] && ! version_ge "$1" "$2" && return 0
    return 1
}

# `stat -f %Su /dev/console` output, then the app owner's user -> the
# user to pass to `install --user`, or nothing.
install_user() {
    for iu in "$1" "$2"; do
        case "$iu" in ""|root|loginwindow|_*) continue ;; esac
        echo "$iu"; return 0
    done
    return 1
}

feed_arch() {
    if [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = "1" ]; then echo arm64; else echo amd64; fi
}

descendants() (
    for d_child in $(pgrep -P "$1" 2>/dev/null); do
        descendants "$d_child"
        echo "$d_child"
    done
)

if [ "${DOCKER_UPDATE_SELFTEST:-0}" = "1" ]; then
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

# Processes running from inside a copy: the backend, the Docker Desktop
# Electron app and its helpers, and the CLI tools in Contents/Resources/bin.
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

recently_written() {
    [ -n "$(find "$1" -mmin "-$STAGING_IDLE_MINUTES" 2>/dev/null | head -n 1)" ]
}

# Swap a ~/Applications copy ($1) for $SRC_APP, keeping its owner.
replace_user_copy() {
    ru_dst="$1"; ru_new="$ru_dst.new.$$"; ru_old="$ru_dst.old.$$"
    ru_owner=$(owner_of "$ru_dst")
    rm -rf "$ru_new"
    STEP_LOG="$LOG_DIR/docker_desktop_update_copy.log"
    if ! run_limited "$INSTALL_TIMEOUT" ditto "$SRC_APP" "$ru_new"; then
        rm -rf "$ru_new"
        add_issue "could not copy the new app to $ru_new -- $STEP_LOG"
        return 1
    fi
    [ -n "$ru_owner" ] && chown -R "$ru_owner" "$ru_new"
    if ! mv "$ru_dst" "$ru_old"; then
        rm -rf "$ru_new"; add_issue "could not move $ru_dst aside; left as it was"; return 1
    fi
    if ! mv "$ru_new" "$ru_dst"; then
        mv "$ru_old" "$ru_dst"; rm -rf "$ru_new"
        add_issue "could not move the new app into $ru_dst; the old one was put back"; return 1
    fi
    rm -rf "$ru_old"
    log "  Replaced $ru_dst (owner ${ru_owner:-unchanged})."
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
log "===== update-docker-desktop.sh START ====="
log "Host: $(hostname -s 2>/dev/null || hostname)   macOS ${OS_VERSION:-?}   arch $FEED_ARCH"
log "DryRun=$DRY_RUN  MinVersion=$MIN_VERSION  ForceClose=$FORCE_CLOSE  RemoveStaging=$REMOVE_STAGING  UpdateUserCopies=$UPDATE_USER_COPIES"
if ! is_version "$MIN_VERSION"; then
    finish 1 "MIN_VERSION '$MIN_VERSION' is not a version."
fi

log ""
log "[1] Installed copies"
MAIN_APP="$APP_DIR/Docker.app"
MAIN_VER=""
APPS=""
if [ -d "$MAIN_APP" ]; then
    MAIN_VER=$(app_version "$MAIN_APP")
    log "  $MAIN_APP  ${MAIN_VER:-version unreadable}"
    APPS="$MAIN_APP|$MAIN_VER|main"
fi
for ua in "$USERS_DIR"/*/Applications/Docker.app; do
    [ -d "$ua" ] || continue
    uv=$(app_version "$ua")
    log "  $ua  ${uv:-version unreadable}"
    APPS="$APPS
$ua|$uv|user"
done
STAGING=""
for sd in "$USERS_DIR"/*/"$STAGING_SUBDIR"; do
    [ -d "$sd" ] || continue
    sv=$(app_version "$sd/Docker.app")
    log "  $sd/Docker.app  ${sv:-no app / version unreadable}  (updater staging copy)"
    STAGING="$STAGING
$sd|$sv"
done
OTHERS=""
if command -v mdfind >/dev/null 2>&1; then
    STEP_LOG="$LOG_DIR/docker_desktop_update_mdfind.log"; : > "$STEP_LOG"
    run_limited 60 mdfind "kMDItemCFBundleIdentifier == '$DD_BUNDLE_ID'"
    while IFS= read -r op; do
        [ -d "$op" ] || continue
        case "$op" in
            "$MAIN_APP"|"$MAIN_APP".*|"$USERS_DIR"/*/Applications/Docker.app|"$USERS_DIR"/*/"$STAGING_SUBDIR"/*|/Volumes/*|*/Docker.app/Contents/*) continue ;;
        esac
        ov=$(app_version "$op")
        log "  $op  ${ov:-version unreadable}  (found by Spotlight; reported only)"
        OTHERS="$OTHERS
$op|$ov"
    done < "$STEP_LOG"
fi
if [ -z "$APPS" ] && [ -z "$STAGING" ] && [ -z "$OTHERS" ]; then
    finish 0 "Docker Desktop is not installed. Nothing to do."
fi
while IFS='|' read -r op ov; do
    [ -n "$op" ] || continue
    if [ -z "$ov" ] || ! version_ge "$ov" "$MIN_VERSION"; then
        add_issue "$op is ${ov:-unreadable} (< $MIN_VERSION) and is not in a location this script handles; update or delete it by hand"
    fi
done <<EOF
$OTHERS
EOF

log ""
log "[2] Updater staging copies"
STAGING_LEFT=""
while IFS='|' read -r sd sv; do
    [ -n "$sd" ] || continue
    if ! staging_is_stale "$sv" "$MAIN_VER" "$MIN_VERSION"; then
        log "  KEEP     $sd ($sv is not below $MIN_VERSION or the installed app)"
        continue
    fi
    if [ "$REMOVE_STAGING" != "1" ]; then
        log "  KEEP     $sd -- REMOVE_STAGING=0"
        add_issue "$sd/Docker.app is ${sv:-unreadable} (< $MIN_VERSION); REMOVE_STAGING=0"
        STAGING_LEFT="$STAGING_LEFT
$sd"
        continue
    fi
    sp=$(copy_pids "$sd/Docker.app")
    if [ -n "$sp" ]; then
        log "  BUSY     $sd -- pid $sp runs from it"
        add_issue "$sd/Docker.app ${sv:-?} is in use (pid $sp); re-run later"
        STAGING_LEFT="$STAGING_LEFT
$sd"
        continue
    fi
    if recently_written "$sd"; then
        log "  BUSY     $sd -- written within the last $STAGING_IDLE_MINUTES minutes (update in progress?)"
        add_issue "$sd was written within the last $STAGING_IDLE_MINUTES minutes; re-run later"
        STAGING_LEFT="$STAGING_LEFT
$sd"
        continue
    fi
    if [ "$DRY_RUN" = "1" ]; then
        log "  [DRY_RUN] would remove $sd (Docker.app ${sv:-unreadable})"
        STAGING_LEFT="$STAGING_LEFT
$sd"
        continue
    fi
    if rm -rf "$sd" && [ ! -e "$sd" ]; then
        log "  REMOVED  $sd (Docker.app ${sv:-unreadable}; leftover from an unfinished update)"
    else
        add_issue "could not remove $sd"
        STAGING_LEFT="$STAGING_LEFT
$sd"
    fi
done <<EOF
$STAGING
EOF

log ""
log "[3] Installed apps"
TODO=""
while IFS='|' read -r ap av ak; do
    [ -n "$ap" ] || continue
    if [ -n "$av" ] && version_ge "$av" "$MIN_VERSION"; then
        log "  OK       $ap $av"
    elif [ "$ak" = "user" ] && [ "$UPDATE_USER_COPIES" != "1" ]; then
        log "  KEEP     $ap ${av:-?} -- UPDATE_USER_COPIES=0"
        add_issue "$ap is ${av:-unreadable} (< $MIN_VERSION); UPDATE_USER_COPIES=0"
    else
        ar=$(copy_pids "$ap")
        if [ -n "$ar" ] && [ "$FORCE_CLOSE" != "1" ]; then
            log "  DEFER    $ap ${av:-?} -- Docker Desktop is running (pid $ar)"
            add_issue "$ap ${av:-?} is in use (pid $ar); re-run when Docker Desktop is quit, or set FORCE_CLOSE=1 (every container stops)"
        else
            log "  UPDATE   $ap ${av:-?} (< $MIN_VERSION)"
            TODO="$TODO
$ap|$av|$ak"
        fi
    fi
done <<EOF
$APPS
EOF

summary_exit() {
    if [ -n "$ISSUES" ]; then finish 2 "$1; the items above still need attention."; fi
    finish 0 "$1."
}
if [ -z "$TODO" ]; then
    summary_exit "no Docker.app this script handles is below $MIN_VERSION"
fi
if [ "$DRY_RUN" = "1" ]; then
    printf '%s\n' "$TODO" | while IFS='|' read -r ap av ak; do [ -n "$ap" ] && log "  [DRY_RUN] would update $ap (${av:-?}) to the latest Docker Desktop"; done
    add_issue "dry run: nothing changed"
    finish 2 "dry run."
fi

log ""
log "[4] Download and check"
mkdir -p "$WORK_DIR"
DMG_URL="$DOWNLOAD_BASE/$FEED_ARCH/Docker.dmg"
SUM_URL="$DOWNLOAD_BASE/$FEED_ARCH/checksums.txt"
DMG="$WORK_DIR/Docker.dmg"
STEP_LOG="$LOG_DIR/docker_desktop_update_download.log"; : > "$STEP_LOG"
if ! run_limited 60 curl -fsSL --retry 2 -o "$WORK_DIR/checksums.txt" "$SUM_URL"; then
    add_issue "could not read $SUM_URL -- $STEP_LOG"
    finish 1 "Docker Desktop not updated: no checksum to check the download against."
fi
WANT_SHA=$(checksum_for_dmg < "$WORK_DIR/checksums.txt")
if [ -z "$WANT_SHA" ]; then
    add_issue "$SUM_URL has no Docker.dmg SHA-256 (proxy block page?)"
    finish 1 "Docker Desktop not updated: no checksum to check the download against."
fi
log "  Downloading $DMG_URL"
if ! run_limited "$DOWNLOAD_TIMEOUT" curl -fsSL --retry 2 -o "$DMG" "$DMG_URL" || [ ! -s "$DMG" ]; then
    add_issue "download failed -- $STEP_LOG"
    finish 1 "could not download $DMG_URL."
fi
GOT_SHA=$(shasum -a 256 "$DMG" 2>/dev/null | awk '{ print tolower($1) }')
if [ "$GOT_SHA" != "$WANT_SHA" ]; then
    add_issue "the DMG's SHA-256 $GOT_SHA does not match checksums.txt ($WANT_SHA); a release may be mid-publish, or a proxy changed the file -- re-run later"
    finish 1 "refused to install an unverified download."
fi
log "  Downloaded $(wc -c < "$DMG" | tr -d ' ') bytes; SHA-256 matches checksums.txt."
MNT="$WORK_DIR/mnt"
mkdir -p "$MNT"
STEP_LOG="$LOG_DIR/docker_desktop_update_mount.log"; : > "$STEP_LOG"
if ! run_limited 300 hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "$MNT" "$DMG"; then
    add_issue "hdiutil could not mount the DMG -- $STEP_LOG"
    finish 1 "could not open the Docker Desktop DMG."
fi
MOUNTED="$MNT"
SRC_APP="$MNT/Docker.app"
SRC_BID=$(plist_value "$SRC_APP" CFBundleIdentifier)
TARGET=$(app_version "$SRC_APP")
T_BUILD=$(plist_value "$SRC_APP" CFBundleVersion)
if [ "$SRC_BID" != "$DD_BUNDLE_ID" ] || [ -z "$TARGET" ]; then
    add_issue "the DMG's Docker.app is ${SRC_BID:-missing} ${TARGET:-?}, not $DD_BUNDLE_ID"
    finish 1 "refused to install: the DMG does not hold Docker Desktop."
fi
if ! version_ge "$TARGET" "$MIN_VERSION"; then
    add_issue "Docker's latest DMG is $TARGET, below MIN_VERSION $MIN_VERSION"
    finish 1 "no Docker Desktop >= $MIN_VERSION is published yet."
fi
log "  DMG holds Docker Desktop $TARGET (build ${T_BUILD:-?})."
SRC_MIN=$(plist_value "$SRC_APP" LSMinimumSystemVersion)
if [ -n "$SRC_MIN" ] && [ -n "$OS_VERSION" ] && ! version_ge "$OS_VERSION" "$SRC_MIN"; then
    add_issue "Docker Desktop $TARGET needs macOS $SRC_MIN or later; this Mac runs $OS_VERSION. Upgrade macOS, or remove Docker Desktop if it is not needed"
    finish 2 "Docker Desktop not updated: macOS $OS_VERSION is too old for $TARGET."
fi
STEP_LOG="$LOG_DIR/docker_desktop_update_signature.log"; : > "$STEP_LOG"
if ! run_limited 600 codesign --verify --deep --strict "$SRC_APP"; then
    add_issue "codesign --verify failed for the DMG's Docker.app -- $STEP_LOG"
    finish 1 "refused to install an app whose signature does not verify."
fi
SIG_INFO="$WORK_DIR/codesign.txt"
codesign -dv --verbose=2 "$SRC_APP" > "$SIG_INFO" 2>&1
if ! signature_is_docker < "$SIG_INFO"; then
    while IFS= read -r l; do log "    $l"; done < "$SIG_INFO"
    add_issue "Docker.app is not signed with Docker's Developer ID (team $DD_TEAM_ID)"
    finish 1 "refused to install an unverified app."
fi
log "  Signature: $(sed -n 's/^Authority=\(Developer ID Application:.*\)$/\1/p' "$SIG_INFO" | head -n 1)"

log ""
log "[5] Install"
while IFS='|' read -r ap av ak; do
    [ -n "$ap" ] || continue
    if [ -n "$(copy_pids "$ap")" ]; then
        if [ "$FORCE_CLOSE" = "1" ]; then
            if ! stop_copy "$ap"; then
                add_issue "$ap is still running after TERM and KILL; not updated"
                continue
            fi
        else
            add_issue "$ap ${av:-?} was opened during the download; re-run when Docker Desktop is quit"
            continue
        fi
    fi
    if [ "$ak" = "user" ]; then
        replace_user_copy "$ap"
        continue
    fi
    IUSER=$(install_user "$(stat -f %Su /dev/console 2>/dev/null)" "$(owner_of "$ap" | cut -d: -f1)")
    STEP_LOG="$LOG_DIR/docker_desktop_update_install.log"; : > "$STEP_LOG"
    log "  $SRC_APP/Contents/MacOS/install --accept-license${IUSER:+ --user=$IUSER}"
    run_limited "$INSTALL_TIMEOUT" "$SRC_APP/Contents/MacOS/install" --accept-license ${IUSER:+"--user=$IUSER"}
    irc=$?
    log "  install exit $irc"
    if [ "$irc" -ne 0 ]; then
        tail -n 20 "$STEP_LOG" | while IFS= read -r l; do log "    $l"; done
        add_issue "Docker's installer exited $irc -- $STEP_LOG"
    fi
done <<EOF
$TODO
EOF

log ""
log "[6] Verify"
while IFS='|' read -r ap av ak; do
    [ -n "$ap" ] || continue
    nv=$(app_version "$ap")
    if [ -n "$nv" ] && version_ge "$nv" "$MIN_VERSION"; then
        log "  $ap  $nv  OK"
    else
        log "  $ap  ${nv:-missing}  NOT FIXED"
        add_issue "$ap is ${nv:-missing} after the update, not >= $MIN_VERSION"
    fi
done <<EOF
$TODO
EOF
summary_exit "Docker Desktop $TARGET installed; no Docker.app this script handles is below $MIN_VERSION"
