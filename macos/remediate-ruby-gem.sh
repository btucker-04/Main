#!/bin/bash
# =============================================================================
# remediate-ruby-gem.sh  (v4.2)
# Generic remediation for a vulnerable Ruby gem on macOS.
# Platform : macOS (bash 3.2 compatible) | Deploy: Mosyle (runs as root)
#
# Supersedes four single-purpose scripts:
#   remediate_rexml_210049.sh + cleanup_rexml_gemspec_210049.sh   (plugin 210049)
#   ruby-netimap-update.sh    + ruby-netimap-cellar-cleanup.sh    (plugin 313278)
#
# WHY UPDATE AND CLEANUP MUST BE ONE SCRIPT: Tenable keys these findings on
# GEMSPEC FILE PRESENCE, not on what `gem list` reports. `gem update` installs
# the patched gem into the SHARED gems directory and leaves the old .gemspec
# behind -- often in a completely different tree, e.g. Homebrew's Cellar
# built-in specs. So the finding does not clear on update alone. But cleanup run
# on its own is DANGEROUS: with no knowledge of whether the update succeeded, it
# can delete the only copy of a gem and break Ruby. Combined, the deletion is
# gated on a patched spec being confirmed present in the SAME BRANCH first.
#
# v3 (from the 2026-08-17 ARMB-02 run, where nothing was removed):
#   * THE GUARD WAS UNSATISFIABLE for a global threshold. It required a patched
#     spec in the same VERSION BRANCH, so a 3.2.5 spec needed a patched 3.2.x --
#     impossible when the fix is 3.3.9. The guard is now scoped to the same RUBY
#     TREE: a patched spec anywhere that Ruby loads from satisfies it. Homebrew's
#     Cellar built-in specs and <prefix>/lib/ruby/gems/<abi> are treated as one
#     tree, which is the whole point -- `gem update` writes to the shared dir
#     while the stale spec sits in the Cellar. Branch matching is applied ONLY
#     when THRESHOLDS are per-branch (net-imap style), because there an app
#     pinned to ~>0.4 is not helped by a 0.6.4 spec.
#   * ORDERING BUG: the guard's early exit ran BEFORE the portable-ruby and
#     system-Ruby classification, so superseded portable-ruby trees were logged
#     as KEEP instead of being removed. Classification now happens first.
#   * Default gems (specifications/default/...) are recognised and never deleted;
#     they ship with Ruby and removing one breaks the interpreter.
#
# v3.1 (CSMB-017, 2026-08-20 Tenable group export):
#   * Default CONFIG is now rexml >= 3.4.2 (plugin 265895 / CVE-2025-58767).
#     3.3.9 cleared the older ReDoS finding (210049) but 3.4.0 and 3.4.1 are
#     still DoS-vulnerable. CSMB-017 has TWO Homebrew Cellar copies of
#     rexml-3.4.0.gemspec (ruby 3.4.1 and ruby 3.4.3 kegs). Both are the
#     HOMEBREW tree, so one `gem install rexml` into the shared gems dir
#     satisfies the patched-sibling guard for both, then both Cellar specs
#     can go. `brew cleanup ruby` afterwards is optional keg hygiene, not
#     required to clear Tenable (it keys on the .gemspec path).
#   * Plugin 240854 (webrick 1.7.0 < 1.8.2) on the same host is macOS
#     SYSTEM Ruby: /Library/Ruby/Gems/2.6.0/specifications/webrick-1.7.0.gemspec.
#     [v4: SYSTEM_RUBY=1 now installs the patched release there and removes
#     the old copy; the rest of this note describes v3.1.]
#     This script will REPORT it and leave it (SIP-adjacent). Do not deploy a
#     webrick job expecting the finding to clear -- recast/accept, or migrate
#     off the built-in Ruby. Alternate CONFIG for a diagnostic-only run:
#       CFG_GEM="webrick"  CFG_THRESHOLDS="1.8.2"  CFG_PLUGIN="240854"
#
# v3.2 (jriegel-mac, 2026-08-20 run):
#   * SYSTEM leftover NON-DEFAULT specs are now removable when a patched
#     sibling is already loadable in the same /Library/Ruby tree -- including
#     a default gem. jriegel-mac had
#     specifications/rexml-3.2.5.gemspec next to
#     specifications/default/rexml-3.4.2.gemspec. Plugin 210049 keys on the
#     3.2.5 path; v3.1 left it (blanket SYSTEM skip) and the finding resurfaced.
#     Default gems are still never deleted. A SYSTEM spec with NO patched
#     sibling is still reported, not modified.
#   * Homebrew formula vendored gems (e.g. Cellar/fastlane/*/libexec) are a
#     distinct tree, not "the only copy of rexml on the machine". v3.1 KEEP'd
#     fastlane's rexml-3.4.0 because scope was OTHER. v3.2 classifies them as
#     FORMULA:<name>, brew-upgrades the formula, removes SUPERSEDED kegs, and
#     leaves the CURRENT keg alone if it still vendors a vulnerable spec
#     (upstream formula pin -- recast, same as current portable-ruby).
#
# v3.4 (ARMB-09, 2026-09-28, plugin 321503): gem install succeeded (net-imap
#   0.6.7 into lib/ruby/gems/4.0.0) but the vulnerable spec was in
#   lib/ruby/gems/3.3.0 and the run ended "not remediated". The same-tree guard
#   also requires the same ABI, and that is correct -- Ruby 4.0 cannot load a
#   3.3.0 gem dir and vice versa. But the only Homebrew Ruby on the host was
#   4.0.5: the 3.3.0 gem dir was left behind when ruby was upgraded, and
#   `gem install` only ever writes to the CURRENT Ruby, so no patched sibling
#   could ever appear there. A HOMEBREW-scope spec whose ABI has no Cellar
#   ruby*/... keg is now classified ORPHAN and removed: nothing can require
#   from it, so deleting it cannot break a Ruby. A gem dir whose interpreter
#   still exists is unchanged -- the guard still refuses to strip the only
#   copy on that branch.
#
# v3.5 (ARMB-02, 2026-10-06, plugin 313278): Cellar/ruby/3.3.5 bundles
#   net-imap 0.4.9.1. `gem install net-imap` installed 0.6.7 into the same
#   3.3.0 tree, but per-branch thresholds require a patched 0.4.x before the
#   0.4.9.1 spec may go, and plain `gem install` only ever fetches the newest
#   release -- so that guard could never be satisfied and the spec was KEPT.
#   Step 2a now installs the patched release ON THE VULNERABLE BRANCH
#   (gem install net-imap -v '>= 0.4.24, < 0.5') into the current Ruby, after
#   `gem cleanup` so cleanup cannot remove it again. Step 3 then finds the
#   same-branch sibling and removes the old spec.
#
# v4 (ARMB-02, 2026-11-05, plugin 210049): the finding was
#   /Library/Ruby/Gems/2.6.0/specifications/rexml-3.2.5.gemspec, but the stock
#   paste logged GEM=net-imap and never looked at rexml -- every finding needed
#   the CONFIG edited first. And even a rexml run would only have REPORTED a
#   macOS system Ruby copy: nothing ever installed a patched sibling there.
#   * One run now covers every gem in GEMS (default: rexml, net-imap, webrick).
#   * No hand-maintained version floors by default. "latest" resolves the
#     newest release from rubygems.org; "branch" resolves the newest release
#     of every major.minor line (net-imap backports fixes per branch).
#     Explicit THRESHOLDS still work and keep the old strict semantics.
#   * SYSTEM_RUBY=1 (default): an outdated NON-default spec in
#     /Library/Ruby/Gems/<abi> gets the patched release installed with
#     /usr/bin/gem as root -- the same place `sudo gem install` writes; that
#     directory is not SIP-protected. Step 3 then removes the old copy through
#     the usual patched-sibling guard. Default gems are still never deleted.
#   * In latest/branch mode a copy this script cannot change (a default gem,
#     the CURRENT portable-ruby, the CURRENT formula keg) is listed as
#     OUTDATED but does not fail the run: "not the newest release" is not by
#     itself a vulnerability. Use explicit THRESHOLDS to make such copies
#     exit 2 for a known advisory.
#
# v4.1 (CSPRMB-14-A, 2026-12-02, GEM=rexml THRESHOLDS=3.4.4):
#   * ~/.gem/specs/<source>/quick/Marshal.4.8/*.gemspec is RubyGems' remote
#     spec cache, not an install. v4 logged ten entries there as VULN, then
#     KEEP "the only copy". The cache is now skipped by every inventory pass;
#     PURGE_SPEC_CACHE=1 (default) deletes its entries below the floor.
#   * /usr/bin/gem install failed on Zscaler TLS interception: Ruby's OpenSSL
#     does not read the keychain. Every gem call (and the rubygems.org
#     lookup) now gets a CA bundle exported from the System keychains as
#     SSL_CERT_FILE.
#   * It then hit Gem::FilePermissionError on the SIP-protected
#     Ruby.framework gem dir; step 2c now passes --install-dir
#     /Library/Ruby/Gems/<abi>, where the outdated spec lives.
#   * brew upgrade fastlane hit "Another brew update process is already
#     running" although fastlane 2.242.0 already vendored rexml 3.4.4. Only a
#     formula with an outdated vendored copy, and that brew reports
#     outdated, is upgraded; brew lock errors are retried with a wait.
#
# v4.2 (CSPRMB-14-A, 2026-12-02 run): /usr/bin/gem printed the Zscaler
#   "You must add ... to your local trusted store" errors and then
#   "Successfully installed rexml-3.4.4", but step 2c still logged "TLS
#   inspection rejected the fetch". The hint now only appears when the install
#   did not succeed; otherwise the errors are logged as harmless.
#
# PER-BRANCH THRESHOLDS: gems are commonly fixed independently per minor line.
# A flat "greater than X" test is wrong and has caused a real bug here -- a
# net-imap 0.6.3 spec satisfied a flat >= 0.5.14 check while being vulnerable in
# its own branch, which would have let the cleanup remove every remaining spec.
# Thresholds are therefore matched longest-prefix-first, per branch.
#
# ENVIRONMENT:
#   (Configure via the CONFIG block below, or positional args, or environment.)
#   GEMS="rexml net-imap=branch webrick"
#                                   gems to remediate, one run each. An entry
#                                   is NAME or NAME=SPEC; SPEC is "latest"
#                                   (default), "branch", or explicit THRESHOLDS.
#   GEM=rexml                       single gem; overrides GEMS
#   THRESHOLDS="3.4.2"              for GEM: "latest", "branch", a single
#   THRESHOLDS="0.4:0.4.24;0.5:0.5.15;0.6:0.6.4.1"
#                                   minimum, or per-branch "prefix:minimum"
#                                   pairs. A spec whose version matches no
#                                   branch prefix is REPORTED, never deleted.
#   PLUGIN=265895                   (optional) for the log header only
#   SYSTEM_RUBY=0                   (optional) never install into macOS Ruby
#   NO_INSTALL=1                    (optional) clean up only; never install
#   DRY_RUN=1                       (optional) report only, delete nothing
#   PURGE_SPEC_CACHE=0              (optional) keep outdated ~/.gem/specs
#                                   cache entries (never counted either way)
#
# Examples:
#   (no arguments)                  rexml + webrick at latest, net-imap per branch
#   ./remediate-ruby-gem.sh rexml                       -> latest
#   ./remediate-ruby-gem.sh rexml "3.4.2" 265895        -> fixed floor (strict)
#   ./remediate-ruby-gem.sh net-imap "0.4:0.4.24;0.5:0.5.15;0.6:0.6.4.1" 321503
#
# HOMEBREW PORTABLE RUBY: Homebrew ships its own Ruby under
# <prefix>/Library/Homebrew/vendor/portable-ruby/<version>/ to run brew itself,
# and each copy carries its own bundled gems. armb-02 (2026-08-17) had THREE
# stale portable-ruby trees holding vulnerable rexml specs -- 3.1.4, 3.3.1 and
# 3.3.2 -- alongside the real Cellar Ruby. Those specs are NOT user-updatable
# with `gem install`; the correct remediation is to remove the SUPERSEDED
# portable-ruby trees (brew keeps only the current one), while the CURRENT tree
# is left alone because deleting it breaks brew. A vulnerable spec in the
# current portable-ruby is a Homebrew-upstream matter: reported, not touched.
#
# Covers the Ruby locations the fleet actually has: macOS system Ruby
# (/Library/Ruby/Gems -- default gems are never deleted; leftover NON-default
# specs in the same tree are removed once a patched sibling is present),
# Homebrew Ruby (prefix auto-detected, including Cellar built-in specs),
# Homebrew formula libexec trees (fastlane etc.), per-user rbenv under
# /Users/*/.rbenv, and the Homebrew rbenv root.
#
# Exit (per gem, and OVERALL = worst of them: 1 > 2 > 0):
#       0 = no vulnerable spec remains (latest/branch: none this script can update)
#       2 = something needs a human (unpatched SYSTEM spec with no sibling,
#           CURRENT formula keg / portable-ruby, unknown branch, or no
#           usable brew user to install with)
#       1 = a vulnerable spec remains that should have been fixable
# =============================================================================

set -uo pipefail
HOME="${HOME:-/var/root}"
export HOME

# =============================================================================
# CONFIG -- a stock Mosyle paste needs no edits.
# Mosyle runs the script directly and passes no environment variables, so
# in-script config is the deployable path (same constraint as EC stripping
# parameters). Precedence: command-line args > environment > these defaults.
#
# GEMS entries are NAME or NAME=SPEC. SPEC "latest" (the default) treats any
# copy older than the newest rubygems.org release as the one to replace;
# "branch" does that per major.minor line. A fixed floor for one advisory
# (strict: unfixable copies below it exit 2) is still possible, e.g.
#   CFG_GEMS="rexml=3.4.2"   or   CFG_GEMS="net-imap=0.4:0.4.24;0.5:0.5.15;0.6:0.6.4.1"
# =============================================================================
CFG_GEMS="rexml net-imap=branch webrick"
CFG_SYSTEM_RUBY="1"
CFG_NO_INSTALL="0"
CFG_DRY_RUN="0"
CFG_PURGE_SPEC_CACHE="1"

# Positional args win, then environment, then the CONFIG block above.
if [ -n "${1:-}" ]; then
    GEMS="$1=${2:-latest}"
    PLUGIN="${3:-${PLUGIN:-}}"
elif [ -n "${GEM:-}" ]; then
    GEMS="$GEM=${THRESHOLDS:-latest}"
    PLUGIN="${PLUGIN:-}"
else
    GEMS="${GEMS:-$CFG_GEMS}"
    PLUGIN="${PLUGIN:-}"
fi
GEM=""
THRESHOLDS=""
SYSTEM_RUBY="${SYSTEM_RUBY:-$CFG_SYSTEM_RUBY}"
NO_INSTALL="${NO_INSTALL:-$CFG_NO_INSTALL}"
DRY_RUN="${DRY_RUN:-$CFG_DRY_RUN}"
PURGE_SPEC_CACHE="${PURGE_SPEC_CACHE:-$CFG_PURGE_SPEC_CACHE}"

# macOS system Ruby locations; overridable only so the tests can stage a fake one.
SYS_RUBY_ROOT="${SYS_RUBY_ROOT:-/Library/Ruby}"
SYS_GEM_BIN="${SYS_GEM_BIN:-/usr/bin/gem}"
SYS_RUBY_BIN="${SYS_RUBY_BIN:-/usr/bin/ruby}"
USERS_ROOT="${USERS_ROOT:-/Users}"
SECURITY_BIN="${SECURITY_BIN:-/usr/bin/security}"
CA_KEYCHAINS="${CA_KEYCHAINS:-/Library/Keychains/System.keychain /System/Library/Keychains/SystemRootCertificates.keychain}"
BREW_LOCK_TRIES="${BREW_LOCK_TRIES:-4}"
BREW_LOCK_WAIT="${BREW_LOCK_WAIT:-30}"
CA_BUNDLE=""

LOG_DIR="${LOG_DIR:-/var/log/composecure}"
LOG_FILE="$LOG_DIR/ruby_gem_remediation.log"
mkdir -p "$LOG_DIR" 2>/dev/null
log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"; }

# rubygems.org /api/v1/versions/<gem>.json on stdin -> release numbers, one
# per line. Prereleases are skipped; sed/tr only (no jq or python on a stock Mac).
release_versions() {
    grep -o '"number":"[^"]*"[^{}]*"prerelease":false' \
        | sed -n 's/^"number":"\([^"]*\)".*/\1/p' | grep -E '^[0-9]' | sort -u
}
newest_release() { sort -V | tail -n1; }
# Release list on stdin -> "0.4:0.4.24;0.5:0.5.15;..." (newest of each major.minor).
branch_floors() {
    sort -V | awk -F. 'NF >= 2 {
        b = $1 "." $2
        if (!(b in last)) order[++n] = b
        last[b] = $0
    } END { for (i = 1; i <= n; i++) printf "%s%s:%s", (i > 1 ? ";" : ""), order[i], last[order[i]] }'
}
# SPEC (latest | branch | explicit) + release list file -> THRESHOLDS.
thresholds_for_spec() {
    case "$1" in
        latest) newest_release < "$2" ;;
        branch) branch_floors < "$2" ;;
        *)      echo "$1" ;;
    esac
}
fetch_release_list() {
    curl -fsS --max-time 30 ${CA_BUNDLE:+--cacert "$CA_BUNDLE"} "https://rubygems.org/api/v1/versions/$1.json" 2>/dev/null | release_versions
}

version_ge() { [ "$(printf '%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]; }

# Longest-prefix-first branch match. Returns "" when no branch covers it.
required_for() {
    ver="$1"; best_pref=""; best_min=""
    echo "$THRESHOLDS" | tr ';' '\n' | while IFS= read -r pair; do
        [ -z "$pair" ] && continue
        case "$pair" in
            *:*) pref="${pair%%:*}"; min="${pair##*:}" ;;
            *)   pref=""; min="$pair" ;;          # single global minimum
        esac
        if [ -z "$pref" ]; then
            echo "GLOBAL $min"
        else
            case "$ver" in
                "$pref".*|"$pref") echo "${#pref} $min" ;;
            esac
        fi
    done | sort -rn | head -1 | awk '{print $2}'
}

# Which Ruby "tree" (load-path scope) does this spec belong to, and its ABI?
# Homebrew's Cellar ruby and <prefix>/lib/ruby/gems share a scope on purpose.
abi_of() {
    echo "$1" | sed -nE 's|.*/[Gg]ems/([0-9][0-9.]+)/specifications.*|\1|p'
}
scope_of() {
    s="$1"
    if [ -n "$PORTABLE_ROOT" ]; then
        case "$s" in
            "$PORTABLE_ROOT"/*)
                echo "PORTABLE:$(echo "$s" | sed "s|^$PORTABLE_ROOT/||" | cut -d/ -f1)"; return ;;
        esac
    fi
    case "$s" in
        "$SYS_RUBY_ROOT"/*) echo "SYSTEM"; return ;;
        */.rbenv/versions/*) echo "RBENV:$(echo "$s" | sed -nE 's|.*/\.rbenv/versions/([^/]+)/.*|\1|p')"; return ;;
    esac
    if [ -n "$BREW_PREFIX" ]; then
        case "$s" in
            "$BREW_PREFIX"/Cellar/ruby/*|"$BREW_PREFIX"/lib/ruby/gems/*|"$BREW_PREFIX"/opt/ruby/*)
                echo "HOMEBREW"; return ;;
            "$BREW_PREFIX"/Cellar/*)
                echo "FORMULA:$(echo "$s" | sed -nE "s|^$BREW_PREFIX/Cellar/([^/]+)/.*|\\1|p")"
                return ;;
        esac
    fi
    echo "OTHER:$(dirname "$(dirname "$s")")"
}
is_default_gem() { case "$1" in */specifications/default/*) return 0 ;; *) return 1 ;; esac; }

# Does any Homebrew Ruby keg (ruby, ruby@3.3, ...) still ship stdlib for this
# ABI? <prefix>/lib/ruby/gems/<abi> is only loadable by an interpreter of that
# ABI; when the keg is gone the gem dir is an orphan nothing can require from.
homebrew_abi_has_interpreter() {
    abi="$1"
    [ -n "${BREW_PREFIX:-}" ] && [ -n "$abi" ] || return 1
    for d in "$BREW_PREFIX"/Cellar/ruby*/*/lib/ruby/"$abi"; do
        [ -d "$d" ] && return 0
    done
    return 1
}
homebrew_current_abi() {
    [ -n "${BREW_PREFIX:-}" ] || { echo ""; return; }
    for d in "$BREW_PREFIX"/opt/ruby/lib/ruby/[0-9]*; do
        [ -d "$d" ] && { basename "$d"; return; }
    done
    echo ""
}

formula_keg_of() {
    echo "$1" | sed -nE "s|^$BREW_PREFIX/Cellar/[^/]+/([^/]+)/.*|\\1|p"
}
formula_current_keg() {
    # $1 = formula name. Homebrew's opt/<formula> symlink points at the live keg.
    [ -n "$BREW_PREFIX" ] || { echo ""; return; }
    opt="$BREW_PREFIX/opt/$1"
    if [ -L "$opt" ]; then
        basename "$(readlink "$opt")"
    else
        echo ""
    fi
}
# Per-branch thresholds present? Then a patched spec must also match the branch.
# SOFT_UNFIXABLE: floors came from "latest"/"branch", not an advisory, so a
# copy this script cannot change is OUTDATED rather than a failure.
THRESH_PER_BRANCH=0
SOFT_UNFIXABLE=0
apply_thresholds() {
    THRESHOLDS="$1"; SOFT_UNFIXABLE="${2:-0}"; THRESH_PER_BRANCH=0
    case "$THRESHOLDS" in *:*) THRESH_PER_BRANCH=1 ;; esac
}

spec_version() { echo "$1" | sed -E "s/^${GEM}-([0-9][0-9A-Za-z.]*)\.gemspec$/\1/"; }

# gem install -v requirement for the patched release on VER's own major.minor
# branch, e.g. 0.4.9.1 -> ">= 0.4.24, < 0.5". Empty unless thresholds are
# per-branch (with a global minimum, plain `gem install` already satisfies it).
branch_requirement() {
    [ "$THRESH_PER_BRANCH" -eq 1 ] || { echo ""; return; }
    need=$(required_for "$1")
    [ -n "$need" ] || { echo ""; return; }
    major=$(echo "$1" | cut -d. -f1)
    minor=$(echo "$1" | cut -d. -f2)
    case "$major$minor" in *[!0-9]*|"") echo ""; return ;; esac
    echo ">= $need, < $major.$((minor + 1))"
}

# Newest patched version in LIST that Ruby could load in place of SPEC: same
# scope, same ABI, and (per-branch thresholds) same major.minor. Empty if none.
patched_sibling_of() {
    ps_spec="$1"; ps_list="$2"; ps_found=""
    ps_sc=$(scope_of "$ps_spec")
    ps_abi=$(abi_of "$ps_spec")
    ps_branch=$(spec_version "$(basename "$ps_spec")" | cut -d. -f1,2)
    while IFS= read -r ps_other; do
        [ -f "$ps_other" ] || continue
        ps_ov=$(spec_version "$(basename "$ps_other")")
        [ "$ps_ov" = "$(basename "$ps_other")" ] && continue
        [ "$(scope_of "$ps_other")" = "$ps_sc" ] || continue
        ps_oabi=$(abi_of "$ps_other")
        [ -n "$ps_abi" ] && [ -n "$ps_oabi" ] && [ "$ps_abi" != "$ps_oabi" ] && continue
        if [ "$THRESH_PER_BRANCH" -eq 1 ]; then
            [ "$(echo "$ps_ov" | cut -d. -f1,2)" = "$ps_branch" ] || continue
        fi
        ps_oneed=$(required_for "$ps_ov")
        [ -z "$ps_oneed" ] && continue
        version_ge "$ps_ov" "$ps_oneed" && ps_found="$ps_ov"
    done < "$ps_list"
    echo "$ps_found"
}

system_ruby_abi() {
    [ -x "$SYS_RUBY_BIN" ] || { echo ""; return; }
    "$SYS_RUBY_BIN" -e 'print RbConfig::CONFIG["ruby_version"]' 2>/dev/null
}

# Spec list + system Ruby ABI -> '|'-separated `gem install -v` requirements
# for the outdated NON-default specs in /Library/Ruby/Gems/<abi> ("any" = plain
# install). Only that ABI: /usr/bin/ruby cannot load any other gem dir there.
system_install_requirements() {
    si_list="$1"; si_abi="$2"; si_reqs=""
    [ -n "$si_abi" ] || { echo ""; return; }
    while IFS= read -r si_spec; do
        case "$si_spec" in "$SYS_RUBY_ROOT/Gems/$si_abi/specifications/"*) ;; *) continue ;; esac
        is_default_gem "$si_spec" && continue
        si_ver=$(spec_version "$(basename "$si_spec")")
        [ "$si_ver" = "$(basename "$si_spec")" ] && continue
        si_need=$(required_for "$si_ver")
        [ -n "$si_need" ] || continue
        version_ge "$si_ver" "$si_need" && continue
        si_req=$(branch_requirement "$si_ver")
        [ -n "$si_req" ] || si_req="any"
        case "|$si_reqs|" in *"|$si_req|"*) ;; *) si_reqs="${si_reqs:+$si_reqs|}$si_req" ;; esac
    done < "$si_list"
    echo "$si_reqs"
}

# Copies no step here can replace: default gems, the CURRENT portable-ruby,
# the CURRENT keg of a formula that vendors the gem.
unfixable_reason() {
    if is_default_gem "$1"; then echo "Ruby default gem"; return; fi
    uf_sc=$(scope_of "$1")
    case "$uf_sc" in
        PORTABLE:*)
            [ "${uf_sc#PORTABLE:}" = "$PORTABLE_CURRENT" ] && echo "current Homebrew portable-ruby" ;;
        FORMULA:*)
            uf_cur=$(formula_current_keg "${uf_sc#FORMULA:}")
            [ -n "$uf_cur" ] && [ "$(formula_keg_of "$1")" = "$uf_cur" ] && echo "current ${uf_sc#FORMULA:} formula keg" ;;
    esac
}

# RubyGems' remote spec cache (~/.gem/specs/<source>/quick/Marshal.4.8/, or
# $GEM_SPEC_CACHE) holds index metadata for every version `gem` has looked up.
# Nothing loads from it, so it is never an installed copy (CSPRMB-14-A had ten).
is_spec_cache() { case "$1" in */.gem/specs/*|*/quick/Marshal.*/*) return 0 ;; *) return 1 ;; esac; }

# Installed specs -> $1; spec-cache entries -> $2 (optional).
collect_specs() {
    : > "$1"
    [ -n "${2:-}" ] && : > "$2"
    for root in $SEARCH_ROOTS; do
        [ -d "$root" ] || continue
        find "$root" -name "${GEM}-*.gemspec" -type f 2>/dev/null || true
    done | sort -u | while IFS= read -r cs_f; do
        if is_spec_cache "$cs_f"; then
            if [ -n "${2:-}" ]; then echo "$cs_f" >> "$2"; fi
        else
            echo "$cs_f" >> "$1"
        fi
    done
}

# Formulae with a vendored copy below the floor. A formula whose copies are
# all current needs no brew upgrade (CSPRMB-14-A: fastlane 2.242.0 already
# vendored rexml 3.4.4, and its upgrade then hit the brew lock).
vulnerable_formulae() {
    vf=""
    while IFS= read -r vf_spec; do
        [ -f "$vf_spec" ] || continue
        vf_sc=$(scope_of "$vf_spec")
        case "$vf_sc" in FORMULA:*) ;; *) continue ;; esac
        vf_ver=$(spec_version "$(basename "$vf_spec")")
        [ "$vf_ver" = "$(basename "$vf_spec")" ] && continue
        vf_need=$(required_for "$vf_ver")
        [ -n "$vf_need" ] || continue
        version_ge "$vf_ver" "$vf_need" && continue
        vf_f="${vf_sc#FORMULA:}"
        case " $vf " in *" $vf_f "*) ;; *) vf="${vf:+$vf }$vf_f" ;; esac
    done < "$1"
    echo "$vf"
}

is_brew_lock_error() {
    printf '%s' "$1" | grep -qiE 'already running|has already locked|another active homebrew'
}
# retry_brew_lock <tries> <wait seconds> <command...>: re-runs the command while
# another brew process holds the lock, waiting wait*attempt between tries.
# Prints the last output; returns the last exit code.
retry_brew_lock() {
    rb_tries=$1; rb_wait=$2; shift 2; rb_n=1
    while :; do
        rb_out=$("$@" 2>&1); rb_rc=$?
        if ! is_brew_lock_error "$rb_out" || [ "$rb_n" -ge "$rb_tries" ]; then
            printf '%s\n' "$rb_out"
            return "$rb_rc"
        fi
        log "  Another brew process holds the lock (try $rb_n/$rb_tries); waiting $((rb_wait * rb_n))s..." >&2
        sleep $((rb_wait * rb_n))
        rb_n=$((rb_n + 1))
    done
}

# Ruby's OpenSSL does not read the keychain, so behind Zscaler (TLS inspection)
# every gem fetch fails with "You must add ... Zscaler Root CA to your local
# trusted store". The System keychain holds the MDM-pushed Zscaler root and
# SystemRootCertificates the public roots; both together are a full bundle.
build_ca_bundle() {
    : > "$1"
    [ -x "$SECURITY_BIN" ] || return 1
    for cb_kc in $CA_KEYCHAINS; do
        [ -f "$cb_kc" ] || continue
        "$SECURITY_BIN" find-certificate -a -p "$cb_kc" >> "$1" 2>/dev/null || true
    done
    grep -q 'BEGIN CERTIFICATE' "$1"
}

# What `gem install` output ($1) says about TLS inspection: "blocked" when a
# certificate error stopped it, "recovered" when certificate errors were
# printed but the gem still installed, nothing when there were none.
gem_tls_outcome() {
    case "$1" in
        *"trusted store"*|*"certificate verify failed"*) ;;
        *) return 0 ;;
    esac
    case "$1" in
        *"Successfully installed"*) echo recovered ;;
        *) echo blocked ;;
    esac
}

# Unit tests source this file for required_for / version_ge; stop before the run.
if [ "${RUBY_GEM_SELFTEST:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

# One gem per call, always in a subshell: the body ends with `exit`, which
# then only ends that gem's run.
remediate_one() {
WORK="/tmp/rubygem_$$_$GEM"; mkdir -p "$WORK"
trap 'rm -rf "$WORK"' EXIT

log "===== remediate-ruby-gem.sh START ====="
log "Host: $(hostname -s)   GEM=$GEM   SPEC=$GEM_SPEC   THRESHOLDS=$THRESHOLDS   PLUGIN=${PLUGIN:-n/a}"

# -----------------------------------------------------------------------
# 0. Homebrew prefix + a non-root user able to run brew/gem
# -----------------------------------------------------------------------
BREW_PREFIX=""
for p in /opt/homebrew /usr/local; do
    [ -x "$p/bin/brew" ] && BREW_PREFIX="$p" && break
done
[ -n "$BREW_PREFIX" ] && log "Homebrew prefix: $BREW_PREFIX" || log "Homebrew not installed."

CONSOLE_USER=$(stat -f "%Su" /dev/console 2>/dev/null || true)
case "$CONSOLE_USER" in ""|root|loginwindow|_mbsetupuser)
    if [ -n "$BREW_PREFIX" ]; then
        CONSOLE_USER=$(stat -f "%Su" "$BREW_PREFIX/bin/brew" 2>/dev/null || true)
    else
        CONSOLE_USER=""
    fi ;;
esac
BREW_USER=""
if [ -n "$CONSOLE_USER" ] && [ "$CONSOLE_USER" != "root" ]; then
    BREW_USER="$CONSOLE_USER"
    log "Acting user for gem operations: $BREW_USER"
else
    log "WARNING: no non-root user found; cannot install gems. Cleanup only."
fi

run_as_user() {
    sudo -u "$BREW_USER" \
        HOME="/Users/$BREW_USER" \
        PATH="$BREW_PREFIX/opt/ruby/bin:$BREW_PREFIX/bin:$BREW_PREFIX/sbin:/usr/bin:/bin" \
        NONINTERACTIVE=1 ${CA_BUNDLE:+SSL_CERT_FILE="$CA_BUNDLE"} "$@"
}

run_brew() {
    sudo -u "$BREW_USER" \
        HOME="/Users/$BREW_USER" \
        PATH="$BREW_PREFIX/bin:$BREW_PREFIX/sbin:/usr/bin:/bin:/usr/sbin:/sbin" \
        NONINTERACTIVE=1 \
        ${CA_BUNDLE:+SSL_CERT_FILE="$CA_BUNDLE"} \
        "$BREW_PREFIX/bin/brew" "$@"
}

# -----------------------------------------------------------------------
# 1. Find every gemspec for this gem, in every Ruby tree we know about
# -----------------------------------------------------------------------
log ""
log "[1] Locating $GEM gemspecs..."
SEARCH_ROOTS="$SYS_RUBY_ROOT/Gems"
PORTABLE_ROOT=""
PORTABLE_CURRENT=""
if [ -n "$BREW_PREFIX" ]; then
    SEARCH_ROOTS="$SEARCH_ROOTS $BREW_PREFIX/lib/ruby/gems $BREW_PREFIX/Cellar $BREW_PREFIX/opt/rbenv"
    PORTABLE_ROOT="$BREW_PREFIX/Library/Homebrew/vendor/portable-ruby"
    if [ -d "$PORTABLE_ROOT" ]; then
        SEARCH_ROOTS="$SEARCH_ROOTS $PORTABLE_ROOT"
        # 'current' symlink when present, else the highest version directory.
        if [ -L "$PORTABLE_ROOT/current" ]; then
            PORTABLE_CURRENT=$(basename "$(readlink "$PORTABLE_ROOT/current")")
        else
            PORTABLE_CURRENT=$(find "$PORTABLE_ROOT" -mindepth 1 -maxdepth 1 -type d 2>/dev/null \
                               | sed "s|.*/||" | grep -E '^[0-9]' | sort -V | tail -1)
        fi
        log "Homebrew portable-ruby root: $PORTABLE_ROOT (current: ${PORTABLE_CURRENT:-unknown})"
    fi
fi
for udir in "$USERS_ROOT"/*; do
    [ -d "$udir/.rbenv" ] && SEARCH_ROOTS="$SEARCH_ROOTS $udir/.rbenv"
    [ -d "$udir/.gem" ]   && SEARCH_ROOTS="$SEARCH_ROOTS $udir/.gem"
done

collect_specs "$WORK/specs" "$WORK/cache"
CACHE_OLD=0
while IFS= read -r spec; do
    ver=$(spec_version "$(basename "$spec")")
    need=$(required_for "$ver")
    if [ -n "$need" ] && ! version_ge "$ver" "$need"; then
        echo "$spec" >> "$WORK/cache_old"; CACHE_OLD=$((CACHE_OLD+1))
    fi
done < "$WORK/cache"
if [ -s "$WORK/cache" ]; then
    log "  Skipped $(wc -l < "$WORK/cache" | tr -d ' ') RubyGems spec-cache entries (~/.gem/specs/.../quick):"
    log "  index metadata from gem lookups, not installed gems ($CACHE_OLD below the floor)."
fi
purge_spec_cache() {
    [ -s "$WORK/cache_old" ] || return 0
    if [ "$PURGE_SPEC_CACHE" != "1" ]; then
        log "  PURGE_SPEC_CACHE=0 -- leaving $CACHE_OLD outdated spec-cache entries."
        return 0
    fi
    if [ "$DRY_RUN" = "1" ]; then
        log "  [DRY_RUN] Would delete $CACHE_OLD outdated spec-cache entries (gem refetches on demand)."
        return 0
    fi
    pc_n=0
    while IFS= read -r spec; do rm -f "$spec" && pc_n=$((pc_n+1)); done < "$WORK/cache_old"
    log "  CACHE    deleted $pc_n outdated spec-cache entries (gem refetches them on demand)."
    : > "$WORK/cache_old"
}

if [ ! -s "$WORK/specs" ]; then
    log "  No installed $GEM gemspecs found anywhere. Nothing to remediate."
    purge_spec_cache
    log "===== END ====="
    exit 0
fi

VULN=0; UNKNOWN=0; SYSTEM_VULN=0; HOMEBREW_VULN=0
while IFS= read -r spec; do
    base=$(basename "$spec"); ver=$(spec_version "$base")
    if [ "$ver" = "$base" ]; then log "  ?        $spec  (unparseable version)"; continue; fi
    need=$(required_for "$ver")
    if [ -z "$need" ]; then
        log "  REVIEW   $ver  $spec  [no branch in THRESHOLDS covers this version]"
        UNKNOWN=1
    elif version_ge "$ver" "$need"; then
        log "  OK       $ver  $spec  (>= $need)"
    else
        log "  VULN     $ver  $spec  (< $need)"
        VULN=1
        case "$spec" in "$SYS_RUBY_ROOT"/*) SYSTEM_VULN=1 ;; esac
        [ "$(scope_of "$spec")" = "HOMEBREW" ] && HOMEBREW_VULN=1
    fi
done < "$WORK/specs"

if [ "$VULN" -eq 0 ]; then
    log ""
    log "  No vulnerable $GEM spec present."
    purge_spec_cache
    [ "$UNKNOWN" -eq 1 ] && { log "  (Some specs need review -- see REVIEW above.)"; log "===== END ====="; exit 2; }
    log "===== END ====="
    exit 0
fi

# -----------------------------------------------------------------------
# 2. Install a patched gem (unless told not to)
# -----------------------------------------------------------------------
log ""
log "[2] Ensuring a patched $GEM is installed..."
# ARMB-02 (2026-11-05): webrick's only outdated copy was the system Ruby's
# default gem, yet webrick-1.9.2 was installed into Homebrew Ruby, which had
# none -- a new gem on the host that helps no copy and is one more to track.
if [ "$HOMEBREW_VULN" -eq 0 ]; then
    log "  No outdated copy in the Homebrew Ruby tree -- not installing there."
elif [ "$NO_INSTALL" = "1" ]; then
    log "  NO_INSTALL=1 -- skipping install; cleanup will only remove specs that"
    log "  already have a patched sibling in the same branch."
elif [ -z "$BREW_USER" ] || [ -z "$BREW_PREFIX" ]; then
    log "  Cannot install (no Homebrew and/or no non-root user)."
elif [ "$DRY_RUN" = "1" ]; then
    log "  [DRY_RUN] Would run: gem install $GEM ; gem cleanup $GEM"
    [ "$THRESH_PER_BRANCH" -eq 1 ] && log "  [DRY_RUN] ...then gem install $GEM -v '>= <floor>, < <next minor>' for each vulnerable branch with no patched copy"
else
    GEMBIN="$BREW_PREFIX/opt/ruby/bin/gem"
    [ -x "$GEMBIN" ] || GEMBIN=$(command -v gem 2>/dev/null || true)
    if [ -n "$GEMBIN" ] && [ -x "$GEMBIN" ]; then
        log "  Using $GEMBIN"
        OUT=$(run_as_user "$GEMBIN" install "$GEM" 2>&1); log "  $OUT"
        OUT=$(run_as_user "$GEMBIN" cleanup "$GEM" 2>&1); log "  cleanup: $OUT"

        # 2a. Per-branch thresholds: a vulnerable spec is only removed once a
        # patched spec on ITS branch is loadable beside it, and `gem install`
        # above fetched only the newest release. Install the patched release
        # for each such branch -- after cleanup, which would remove it again.
        if [ "$THRESH_PER_BRANCH" -eq 1 ]; then
            collect_specs "$WORK/specs_after"
            CUR_ABI=$(homebrew_current_abi)
            BRANCH_REQS=""
            while IFS= read -r spec; do
                [ -f "$spec" ] || continue
                is_default_gem "$spec" && continue
                [ "$(scope_of "$spec")" = "HOMEBREW" ] || continue
                [ -n "$CUR_ABI" ] && [ "$(abi_of "$spec")" = "$CUR_ABI" ] || continue
                ver=$(spec_version "$(basename "$spec")")
                need=$(required_for "$ver")
                [ -n "$need" ] || continue
                version_ge "$ver" "$need" && continue
                [ -n "$(patched_sibling_of "$spec" "$WORK/specs_after")" ] && continue
                req=$(branch_requirement "$ver")
                [ -n "$req" ] || continue
                case "|$BRANCH_REQS|" in *"|$req|"*) ;; *) BRANCH_REQS="${BRANCH_REQS:+$BRANCH_REQS|}$req" ;; esac
            done < "$WORK/specs_after"
            if [ -n "$BRANCH_REQS" ]; then
                OLDIFS=$IFS; IFS='|'
                for req in $BRANCH_REQS; do
                    IFS=$OLDIFS
                    log "  Branch install: $GEM -v '$req' (patched release on the vulnerable branch)"
                    OUT=$(run_as_user "$GEMBIN" install "$GEM" -v "$req" 2>&1); log "  $OUT"
                done
                IFS=$OLDIFS
            fi
        fi
    else
        log "  No usable gem binary found."
    fi
fi

# -----------------------------------------------------------------------
# 2b. Homebrew formulae that vendor this gem (fastlane, cocoapods, ...)
# -----------------------------------------------------------------------
log ""
log "[2b] Homebrew formulae with a vendored $GEM..."
FORMULAE=$(vulnerable_formulae "$WORK/specs")
if [ -z "$FORMULAE" ]; then
    log "  None -- no Cellar/<formula> keg vendors an outdated $GEM."
elif [ "$NO_INSTALL" = "1" ]; then
    log "  NO_INSTALL=1 -- not running brew upgrade for:$FORMULAE"
elif [ -z "$BREW_USER" ] || [ -z "$BREW_PREFIX" ]; then
    log "  Cannot brew upgrade (no Homebrew and/or no non-root user):$FORMULAE"
elif [ "$DRY_RUN" = "1" ]; then
    log "  [DRY_RUN] Would brew upgrade + cleanup for:$FORMULAE"
else
    for f in $FORMULAE; do
        OUT=$(retry_brew_lock "$BREW_LOCK_TRIES" "$BREW_LOCK_WAIT" run_brew outdated --quiet "$f")
        if [ $? -eq 0 ] && [ -z "$OUT" ]; then
            log "  $f is already the newest formula ($(formula_current_keg "$f")); no upgrade."
            log "  Step 3 removes superseded $f kegs; a vulnerable CURRENT keg is reported."
            continue
        fi
        is_brew_lock_error "$OUT" && log "  brew outdated $f: still locked; trying the upgrade anyway."
        log "  brew upgrade $f ..."
        OUT=$(retry_brew_lock "$BREW_LOCK_TRIES" "$BREW_LOCK_WAIT" run_brew upgrade "$f"); log "  $OUT"
        if is_brew_lock_error "$OUT"; then
            log "  brew stayed locked after $BREW_LOCK_TRIES tries; $f not upgraded. Re-run later."
            continue
        fi
        OUT=$(retry_brew_lock "$BREW_LOCK_TRIES" "$BREW_LOCK_WAIT" run_brew cleanup "$f"); log "  cleanup $f: $OUT"
    done
fi

# -----------------------------------------------------------------------
# 2c. macOS system Ruby: install the patched release where `sudo gem install`
#     writes (/Library/Ruby/Gems/<abi>), so step 3 has a sibling to keep
# -----------------------------------------------------------------------
if [ "$SYSTEM_VULN" -eq 1 ]; then
    log ""
    log "[2c] macOS system Ruby has an outdated non-default $GEM..."
    SYS_ABI=$(system_ruby_abi)
    SYS_REQS=$(system_install_requirements "$WORK/specs" "$SYS_ABI")
    # Without --install-dir, /usr/bin/gem as root targets the SIP-protected
    # /System/Library/Frameworks/Ruby.framework gem dir (CSPRMB-14-A:
    # Gem::FilePermissionError). /Library/Ruby/Gems/<abi> is where the
    # outdated spec is, and /usr/bin/ruby loads from it.
    SYS_DIR="$SYS_RUBY_ROOT/Gems/$SYS_ABI"
    if [ "$SYSTEM_RUBY" != "1" ]; then
        log "  SYSTEM_RUBY=0 -- not installing into /Library/Ruby; reported only."
    elif [ "$NO_INSTALL" = "1" ]; then
        log "  NO_INSTALL=1 -- not installing into /Library/Ruby."
    elif [ ! -x "$SYS_GEM_BIN" ]; then
        log "  $SYS_GEM_BIN not present -- cannot install into the system Ruby."
    elif [ -z "$SYS_REQS" ]; then
        log "  No outdated non-default spec in /Library/Ruby/Gems/$(system_ruby_abi) (the gem dir"
        log "  /usr/bin/ruby loads). Nothing an install there could replace."
    else
        OLDIFS=$IFS; IFS='|'
        for req in $SYS_REQS; do
            IFS=$OLDIFS
            if [ "$req" = "any" ]; then
                shown="$SYS_GEM_BIN install $GEM --no-document --install-dir $SYS_DIR"
            else
                shown="$SYS_GEM_BIN install $GEM --no-document --install-dir $SYS_DIR -v '$req'"
            fi
            if [ "$DRY_RUN" = "1" ]; then
                log "  [DRY_RUN] Would run: $shown"
                continue
            fi
            log "  $shown"
            if [ "$req" = "any" ]; then
                OUT=$(HOME=/var/root "$SYS_GEM_BIN" install "$GEM" --no-document --install-dir "$SYS_DIR" 2>&1)
            else
                OUT=$(HOME=/var/root "$SYS_GEM_BIN" install "$GEM" --no-document --install-dir "$SYS_DIR" -v "$req" 2>&1)
            fi
            log "  $OUT"
            case "$(gem_tls_outcome "$OUT")" in
                blocked)
                    log "  TLS inspection rejected the fetch$( [ -n "$CA_BUNDLE" ] && echo " even with the keychain CA bundle" ). Check that"
                    log "  the Zscaler root is in /Library/Keychains/System.keychain." ;;
                recovered)
                    log "  The certificate errors above did not stop the install." ;;
            esac
        done
        IFS=$OLDIFS
    fi
fi

# -----------------------------------------------------------------------
# 3. Cleanup -- gated per branch on a confirmed patched sibling
# -----------------------------------------------------------------------
log ""
log "[3] Removing vulnerable specs (newest patched copy per Ruby tree is kept)..."
purge_spec_cache
collect_specs "$WORK/specs2"
[ "$THRESH_PER_BRANCH" -eq 1 ] && log "  (per-branch thresholds: a patched spec must match the branch too)"

REMOVED=0; KEPT=0
while IFS= read -r spec; do
    [ -f "$spec" ] || continue
    base=$(basename "$spec"); ver=$(spec_version "$base")
    [ "$ver" = "$base" ] && continue
    need=$(required_for "$ver")
    [ -z "$need" ] && continue                       # unknown branch: never delete
    version_ge "$ver" "$need" && continue            # already patched

    # --- classify FIRST; these paths have their own remediation ---
    if is_default_gem "$spec"; then
        log "  DEFAULT  $spec ($ver < $need)"
        log "           A Ruby DEFAULT gem. Never deleted -- it ships with the"
        log "           interpreter and removing it breaks Ruby. Fixed only by"
        log "           updating Ruby itself."
        KEPT=$((KEPT+1)); continue
    fi

    sc=$(scope_of "$spec")
    case "$sc" in
        PORTABLE:*)
            prver="${sc#PORTABLE:}"
            if [ "$prver" = "$PORTABLE_CURRENT" ]; then
                log "  BREW-CUR $spec ($ver < $need)"
                log "           CURRENT Homebrew portable-ruby ($prver). Removing it breaks"
                log "           brew and the bundled gem is not user-updatable. Report/recast."
                KEPT=$((KEPT+1)); continue
            fi
            if [ "$DRY_RUN" = "1" ]; then
                log "  [DRY_RUN] Would remove superseded portable-ruby tree $PORTABLE_ROOT/$prver"
                continue
            fi
            log "  BREW-OLD Removing superseded portable-ruby tree: $PORTABLE_ROOT/$prver"
            log "           (current is ${PORTABLE_CURRENT:-unknown}; brew keeps only that one)"
            rm -rf "$PORTABLE_ROOT/$prver" && REMOVED=$((REMOVED+1))
            continue ;;
        FORMULA:*)
            formula="${sc#FORMULA:}"
            keg=$(formula_keg_of "$spec")
            cur=$(formula_current_keg "$formula")
            if [ -n "$cur" ] && [ "$keg" = "$cur" ]; then
                log "  FORMULA  $spec ($ver < $need)"
                log "           CURRENT Homebrew $formula keg ($keg). The formula vendors this"
                log "           gem; gem install cannot patch it. brew upgrade already ran."
                log "           Recast until the formula ships a patched $GEM, or pin off it."
                KEPT=$((KEPT+1)); continue
            fi
            kegroot="$BREW_PREFIX/Cellar/$formula/$keg"
            if [ -z "$formula" ] || [ -z "$keg" ] || [ "$kegroot" = "$BREW_PREFIX/Cellar/$formula/" ] || [ "$kegroot" = "$BREW_PREFIX/Cellar/$formula" ]; then
                log "  KEEP     $spec -- could not parse keg path; refusing to rm -rf."
                KEPT=$((KEPT+1)); continue
            fi
            if [ "$DRY_RUN" = "1" ]; then
                log "  [DRY_RUN] Would remove superseded $formula keg $kegroot"
                continue
            fi
            log "  FORMULA-OLD Removing superseded $formula keg: $kegroot"
            log "              (current is ${cur:-unknown}; brew keeps only that one)"
            rm -rf "${kegroot:?}" && REMOVED=$((REMOVED+1))
            continue ;;
    esac

    # --- normal tree: is a patched copy loadable by THIS Ruby? ---
    myabi=$(abi_of "$spec")
    mybranch=$(echo "$ver" | cut -d. -f1,2)
    patched_what=$(patched_sibling_of "$spec" "$WORK/specs2")
    patched_here=0
    [ -n "$patched_what" ] && patched_here=1

    if [ "$patched_here" -eq 0 ]; then
        # ARMB-09 (2026-09-28): the vulnerable spec sat in lib/ruby/gems/3.3.0
        # but the only Homebrew Ruby was 4.0.5. `gem install` writes to the
        # CURRENT Ruby's gem dir (4.0.0), so a patched 0.6.x sibling can never
        # appear beside a 3.3.0 spec and the guard above is unsatisfiable. A
        # gem dir whose interpreter is gone cannot be loaded by anything;
        # removing the spec there breaks nothing.
        if [ "$sc" = "HOMEBREW" ] && [ -n "$myabi" ] && ! homebrew_abi_has_interpreter "$myabi"; then
            curabi=$(homebrew_current_abi)
            if [ "$DRY_RUN" = "1" ]; then
                log "  [DRY_RUN] Would remove $spec (orphaned gem dir: no Homebrew Ruby with ABI $myabi; current is ${curabi:-unknown})"
                continue
            fi
            log "  ORPHAN   $spec ($ver < $need)"
            log "           Gem dir is for Ruby ABI $myabi but no Homebrew Ruby keg ships that"
            log "           ABI any more (current: ${curabi:-unknown}). Nothing can load it, and"
            log "           gem install only ever writes to the current Ruby, so a patched"
            log "           sibling cannot appear here. Removing the dead spec."
            if rm -f "$spec"; then
                REMOVED=$((REMOVED+1))
                specdir=$(dirname "$spec")
                gemdir="$(dirname "$specdir")/gems/${GEM}-${ver}"
                [ -d "$gemdir" ] && rm -rf "$gemdir" && log "           removed payload: $gemdir"
            else
                log "           rm failed (permissions?). Leaving it for a human."
                KEPT=$((KEPT+1))
            fi
            continue
        fi
        if [ "$sc" = "SYSTEM" ]; then
            log "  SYSTEM   $spec ($ver < $need) -- macOS system Ruby, no patched $GEM"
            log "           sibling in /Library/Ruby (including default gems). Recast/accept,"
            log "           or migrate off the built-in Ruby. Default gems are never deleted."
            KEPT=$((KEPT+1)); continue
        fi
        if [ "$THRESH_PER_BRANCH" -eq 1 ]; then
            log "  KEEP     $spec ($ver < $need) -- no patched ${mybranch}.x in this Ruby"
            log "           tree ($sc); refusing to remove the only $GEM on this branch."
        else
            log "  KEEP     $spec ($ver < $need) -- no patched $GEM in this Ruby tree"
            log "           ($sc); refusing to remove the only copy."
        fi
        KEPT=$((KEPT+1)); continue
    fi
    if [ "$DRY_RUN" = "1" ]; then
        log "  [DRY_RUN] Would remove $spec (patched $patched_what present in $sc)"
        continue
    fi
    log "  REMOVE   $spec ($ver < $need; patched $patched_what present in $sc)"
    if rm -f "$spec"; then
        REMOVED=$((REMOVED+1))
        specdir=$(dirname "$spec")
        gemdir="$(dirname "$specdir")/gems/${GEM}-${ver}"
        [ -d "$gemdir" ] && rm -rf "$gemdir" && log "           removed payload: $gemdir"
    else
        log "           rm failed (permissions?). Leaving it for a human."
        KEPT=$((KEPT+1))
    fi
done < "$WORK/specs2"

# -----------------------------------------------------------------------
# 4. Verify
# -----------------------------------------------------------------------
log ""
log "[4] Final state..."
REMAIN=0; REMAIN_SYSTEM=0
collect_specs "$WORK/specs_final"
while IFS= read -r spec; do
    base=$(basename "$spec"); ver=$(spec_version "$base")
    need=$(required_for "$ver")
    if [ -n "$need" ] && ! version_ge "$ver" "$need"; then
        if [ "$SOFT_UNFIXABLE" = "1" ]; then
            why=$(unfixable_reason "$spec")
            if [ -n "$why" ]; then
                log "  OUTDATED          $ver  $spec  (newest $need; $why -- not updatable here)"
                echo x >> "$WORK/outdated"
                continue
            fi
        fi
        log "  STILL VULNERABLE  $ver  $spec"
        echo x >> "$WORK/remain"
        case "$spec" in */specifications/default/*) echo x >> "$WORK/remain_sys" ;; esac
        case "$spec" in "$SYS_RUBY_ROOT"/*) echo x >> "$WORK/remain_sys" ;; esac
        if [ -n "$PORTABLE_CURRENT" ]; then
            case "$spec" in
                *"/portable-ruby/$PORTABLE_CURRENT/"*) echo x >> "$WORK/remain_brewcur" ;;
            esac
        fi
        sc=$(scope_of "$spec")
        case "$sc" in
            FORMULA:*)
                formula="${sc#FORMULA:}"
                keg=$(formula_keg_of "$spec")
                cur=$(formula_current_keg "$formula")
                if [ -n "$cur" ] && [ "$keg" = "$cur" ]; then
                    echo x >> "$WORK/remain_sys"
                fi
                ;;
        esac
    else
        log "  ok                $ver  $spec"
    fi
done < "$WORK/specs_final"
[ -f "$WORK/remain" ] && REMAIN=1
[ -f "$WORK/remain_sys" ] && REMAIN_SYSTEM=1
[ -f "$WORK/remain_brewcur" ] && REMAIN_SYSTEM=1

log ""
log "Removed: $REMOVED   Kept: $KEPT"
if [ "$DRY_RUN" = "1" ]; then
    log "DRY_RUN=1 -- nothing was changed."
    log "===== END (dry run) ====="
    exit 0
fi
if [ "$REMAIN" -eq 1 ]; then
    if [ "$REMAIN_SYSTEM" -eq 1 ] || [ "$UNKNOWN" -eq 1 ]; then
        log "RESULT: vulnerable specs remain, but only where a human must decide"
        log "        (unpatched macOS system Ruby with no sibling, the CURRENT Homebrew"
        log "        portable-ruby or formula keg, or a branch not covered by THRESHOLDS)."
        log "===== END (needs a decision) ====="
        exit 2
    fi
    log "RESULT: a vulnerable $GEM spec remains that should have been fixable."
    log "        Check whether the gem install succeeded above."
    log "===== END (not remediated) ====="
    exit 1
fi
if [ -f "$WORK/outdated" ]; then
    log "RESULT: every $GEM copy this script can update is current. OUTDATED copies"
    log "        above ship with Ruby, Homebrew, or a formula and only change when"
    log "        that does; they are not a failure of this run."
else
    log "RESULT: no vulnerable $GEM spec remains."
fi
log "Re-run a Nessus scan to confirm the ${PLUGIN:+plugin $PLUGIN }finding clears."
log "===== remediate-ruby-gem.sh END ====="
exit 0
}

# GEM, GEM_SPEC -> THRESHOLDS, then the run. Always called in a subshell.
resolve_and_remediate() {
    case "$GEM_SPEC" in
        latest|branch)
            rel="/tmp/rubygem_releases_$$_$GEM"
            fetch_release_list "$GEM" > "$rel"
            resolved=$(thresholds_for_spec "$GEM_SPEC" "$rel")
            rm -f "$rel"
            if [ -z "$resolved" ]; then
                log "===== remediate-ruby-gem.sh START ====="
                log "ERROR: could not read $GEM releases from rubygems.org (offline, proxy,"
                log "       or TLS inspection). Re-run when online, or give a fixed floor:"
                log "       GEMS=\"$GEM=<min version>\""
                log "===== END (not remediated) ====="
                exit 1
            fi
            apply_thresholds "$resolved" 1 ;;
        *)  apply_thresholds "$GEM_SPEC" 0 ;;
    esac
    remediate_one
}

CA_TMP="/tmp/rubygem_ca_$$.pem"
trap 'rm -f "$CA_TMP"' EXIT
if build_ca_bundle "$CA_TMP"; then
    chmod 644 "$CA_TMP"
    CA_BUNDLE="$CA_TMP"
    export SSL_CERT_FILE="$CA_BUNDLE"
    log "CA bundle for gem/curl: $(grep -c 'BEGIN CERTIFICATE' "$CA_BUNDLE") certificates from the System keychains (SSL_CERT_FILE)."
else
    rm -f "$CA_TMP"
    log "WARNING: could not export a CA bundle from the System keychains; gem fetches"
    log "         behind Zscaler will fail certificate verification."
fi

OVERALL=0
SUMMARY=""
for entry in $GEMS; do
    GEM="${entry%%=*}"
    GEM_SPEC="latest"
    case "$entry" in *=*) GEM_SPEC="${entry#*=}" ;; esac
    [ -n "$GEM_SPEC" ] || GEM_SPEC="latest"
    ( resolve_and_remediate )
    rc=$?
    SUMMARY="$SUMMARY $GEM=$rc"
    if [ "$rc" -eq 1 ]; then OVERALL=1
    elif [ "$rc" -ne 0 ] && [ "$OVERALL" -ne 1 ]; then OVERALL=2
    fi
    log ""
done
log "OVERALL: exit $OVERALL  (per gem:$SUMMARY; 0 = clean, 2 = needs a decision, 1 = not remediated)"
exit "$OVERALL"
