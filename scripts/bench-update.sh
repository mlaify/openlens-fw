#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# bench-update.sh: build a branch as a signed release update for the builder's own cameras, so a
# feature is tried on real hardware before it merges. Owner's Mac (Docker Desktop, the signing key):
#
#   scripts/bench-update.sh [--install] [--version YYYYMMDD.N] [--no-fetch] [--no-archive] [BRANCH]
#
# BRANCH is a branch on origin (default main). The build runs in a separate git worktree
# (BENCH_DIR), so this checkout keeps whatever branch and changes it has. Steps:
#   1. fetch origin and check out origin/BRANCH (detached) in BENCH_DIR; a worktree with changes
#      to tracked files is refused;
#   2. copy the builder's local inputs from this checkout when BENCH_DIR lacks them: cam-net.local,
#      rootfs/update-keys.local, bench-logs/iq-profile-stock.bin, build/arm/dropbearmulti;
#   3. pick the version: one newer than every camera's /etc/cam/version and every package already
#      built here (YYYYMMDD.N; today's date in UTC, or N+1 on the newest date seen);
#   4. rebuild camtls when src/camtls or CAM_NET changed since its last build, then src/build.sh
#      and a release build-rootfs.sh (never --bench: no accounts or keys inside, RESUME §6.3);
#   5. sign with make-update.sh (PIN and touch), giving build/update/VERSION.camfw in BENCH_DIR;
#      a build of main is a release: scripts/archive-release.sh then tags it vVERSION (signed) and
#      (both scripts are this checkout's, run on BENCH_DIR with CAM_TREE: never the branch's, #215)
#      puts it on the dev repo's GitHub Releases, before any install (--no-archive skips that; a
#      failed archive stops here and says how to run it again);
#   6. with --install: one camera at a time, camupdate --check, ask, install, then wait up to
#      5 minutes for the camera to come back with the new version; stop at the first that doesn't.
#      Without --install, print the commands.
#
# Settings: bench-conf/bench.conf in this checkout (gitignored; sourced as shell assignments):
#   BENCH_CAMS="HOST1 HOST2"                     the cameras that get bench builds, in install order
#   SIGN_KEY=$HOME/.ssh/<your-signing-key>       make-update.sh's key (one of rootfs/update-keys.local)
#   STOCK_ROOTFS=/path/to/stock-rootfs           the stock rootfs dump (build-rootfs.sh's /vendor)
#   CAM_SSH_OPTS="-i $HOME/.ssh/<camera-key> -o IdentitiesOnly=yes -o UserKnownHostsFile=$HOME/.ssh/known_hosts_cam"
#   BENCH_DIR=/path/to/openlens-fw-bench         optional; default: openlens-fw-bench next to this checkout
#   ARCHIVE_REPO=owner/name                      optional; the private repo for releases (default: origin's)
# The cameras get the build in BENCH_CAMS order (cam #1 first): the script asks before each one, so
# cam #2 still gets an update only with the owner's OK for it (AGENTS.md).
# Each package gets build/update/VERSION.info in BENCH_DIR (branch, commit, time): what each camera runs,
# and VERSION.build-info.txt (the image's BUILD-INFO.txt).
set -euo pipefail

usage() { sed -n '3,6p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
INSTALL=0 FETCH=1 ARCHIVE=1 VERSION='' BRANCH=''
while [ $# -gt 0 ]; do
	case $1 in
	--install) INSTALL=1 ;;
	--no-fetch) FETCH=0 ;;
	--no-archive) ARCHIVE=0 ;;
	--version) [ $# -ge 2 ] || usage; VERSION=$2; shift ;;
	-h|--help) usage ;;
	-*) echo "unknown option: $1" >&2; usage ;;
	*) [ -z "$BRANCH" ] || usage; BRANCH=$1 ;;
	esac
	shift
done
BRANCH=${BRANCH:-main}
[[ "$BRANCH" =~ ^[A-Za-z0-9._/-]+$ ]] && [[ "$BRANCH" != -* ]] || { echo "bad branch name: $BRANCH" >&2; exit 2; }
[ -z "$VERSION" ] || [[ "$VERSION" =~ ^[0-9]{8}\.[0-9]{1,6}$ ]] || { echo "bad --version (YYYYMMDD.N)" >&2; exit 2; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CONF=$ROOT/bench-conf/bench.conf
[ -f "$CONF" ] || { echo "missing $CONF: see the settings at the top of $0" >&2; exit 1; }
BENCH_CAMS='' SIGN_KEY='' STOCK_ROOTFS='' CAM_SSH_OPTS='' BENCH_DIR='' ARCHIVE_REPO=''
# shellcheck disable=SC1090
. "$CONF"
BENCH_DIR=${BENCH_DIR:-$(dirname "$ROOT")/openlens-fw-bench}
for v in BENCH_CAMS SIGN_KEY STOCK_ROOTFS; do
	[ -n "${!v}" ] || { echo "$CONF: $v is not set" >&2; exit 1; }
done
[ -d "$STOCK_ROOTFS/config" ] || { echo "STOCK_ROOTFS=$STOCK_ROOTFS is not the stock rootfs dump" >&2; exit 1; }
# CAM_SSH_OPTS is split into words on purpose (options and their values)
# shellcheck disable=SC2086
cam_ssh() { local h=$1; shift; ssh -o ConnectTimeout=10 $CAM_SSH_OPTS "root@$h" "$@"; }
DOCKER=${DOCKER:-docker}
"$DOCKER" info > /dev/null 2>&1 || { echo "docker isn't running (start Docker Desktop)" >&2; exit 1; }

# 1. the worktree at origin/BRANCH
[ "$FETCH" = 0 ] || git -C "$ROOT" fetch --quiet origin
SHA=$(git -C "$ROOT" rev-parse --verify --quiet "refs/remotes/origin/$BRANCH^{commit}") ||
	{ echo "no branch origin/$BRANCH (fetched: $([ "$FETCH" = 1 ] && echo yes || echo no))" >&2; exit 1; }
if [ -e "$BENCH_DIR" ]; then
	common() { (cd "$1" && cd "$(git rev-parse --git-common-dir)" && pwd -P) 2>/dev/null; }
	[ -n "$(common "$BENCH_DIR")" ] && [ "$(common "$BENCH_DIR")" = "$(common "$ROOT")" ] ||
		{ echo "$BENCH_DIR exists but isn't a worktree of $ROOT" >&2; exit 1; }
	[ -z "$(git -C "$BENCH_DIR" status --porcelain --untracked-files=no)" ] ||
		{ echo "$BENCH_DIR has changes to tracked files: commit or discard them there first" >&2; exit 1; }
	git -C "$BENCH_DIR" checkout --quiet --detach "$SHA"
else
	git -C "$ROOT" worktree add --quiet --detach "$BENCH_DIR" "$SHA"
fi
cd "$BENCH_DIR"
echo "bench tree $BENCH_DIR at origin/$BRANCH ${SHA:0:12}"

# 2. the builder's local inputs (gitignored, so a new worktree has none of them)
for f in cam-net.local rootfs/update-keys.local bench-logs/iq-profile-stock.bin \
	build/arm/dropbearmulti build/arm/dropbearmulti.sha256; do
	if [ ! -e "$f" ] && [ -e "$ROOT/$f" ]; then mkdir -p "$(dirname "$f")"; cp -p "$ROOT/$f" "$f"; fi
done
[ -f rootfs/update-keys.local ] || { echo "no rootfs/update-keys.local in $ROOT: a release image needs update keys" >&2; exit 1; }
[ -f build/arm/dropbearmulti ] ||
	"$DOCKER" run --rm -v "$PWD":/src -w /src debian:trixie bash scripts/build-dropbear.sh

# 3. the version
ver_key() { echo "${1%%.*} ${1#*.}"; }          # YYYYMMDD.N -> "YYYYMMDD N"
newer() { # newer A B: A > B
	local a b; a=$(ver_key "$1"); b=$(ver_key "$2")
	[ "${a% *}" -gt "${b% *}" ] || { [ "${a% *}" = "${b% *}" ] && [ "${a#* }" -gt "${b#* }" ]; }
}
seen=
for h in $BENCH_CAMS; do
	v=$(cam_ssh "$h" cat /etc/cam/version < /dev/null 2>/dev/null | tr -d '\r\n' || true)
	if [[ "$v" =~ ^[0-9]{8}\.[0-9]{1,6}$ ]]; then
		echo "$h runs $v"; seen="$seen $v"
	elif [ -z "$VERSION" ]; then
		echo "can't read /etc/cam/version on $h: give --version (newer than what it runs)" >&2; exit 1
	else
		echo "$h: version unknown (--version $VERSION given)"
	fi
done
for p in build/update/*.camfw; do
	[ -e "$p" ] || continue
	v=$(basename "$p" .camfw)
	[[ "$v" =~ ^[0-9]{8}\.[0-9]{1,6}$ ]] && seen="$seen $v"
done
if [ -z "$VERSION" ]; then
	VERSION="$(date -u +%Y%m%d).0"
	for v in $seen; do
		newer "$VERSION" "$v" || VERSION="${v%%.*}.$(( ${v#*.} + 1 ))"
	done
fi
for v in $seen; do
	newer "$VERSION" "$v" ||
		{ echo "version $VERSION isn't newer than $v (a camera's, or a package already built here)" >&2; exit 1; }
done
echo "version $VERSION"

# 4. build (release image)
CAMTLS_STAMP="$(git rev-parse "HEAD:src/camtls") $(head -n1 cam-net.local 2>/dev/null || true) ${CAM_NET:-}"
if [ ! -f build/arm/camtls ] || [ "$(cat build/arm/camtls.stamp 2>/dev/null || true)" != "$CAMTLS_STAMP" ]; then
	echo "building camtls (src/camtls or CAM_NET changed)"
	"$DOCKER" run --rm -v "$PWD":/src -w /src ${CAM_NET:+-e CAM_NET="$CAM_NET"} debian:trixie bash scripts/build-camtls.sh
	echo "$CAMTLS_STAMP" > build/arm/camtls.stamp
fi
"$DOCKER" run --rm -v "$PWD":/src -w /src ${CAM_NET:+-e CAM_NET="$CAM_NET"} -e FWVER="$VERSION" \
	ubuntu:24.04 bash src/build.sh
"$DOCKER" run --rm -v "$PWD":/src -w /src -v "$STOCK_ROOTFS":/vendor:ro ${CAM_NET:+-e CAM_NET="$CAM_NET"} \
	-e FW_VERSION="$VERSION" ubuntu:24.04 bash scripts/build-rootfs.sh
grep -q '^image: release' build/rootfs/BUILD-INFO.txt || { echo "build/rootfs/BUILD-INFO.txt doesn't say release" >&2; exit 1; }

# 5. sign: with this checkout's make-update.sh, not the branch's (#215). What runs on this machine
# at the PIN and touch is code the owner pulled, never a pushed branch's; the branch's own code
# only ran inside the build containers above.
CAM_TREE=$BENCH_DIR "$ROOT/scripts/make-update.sh" "$SIGN_KEY"
PKG=$BENCH_DIR/build/update/$VERSION.camfw
[ -f "$PKG" ] || { echo "make-update.sh didn't write $PKG" >&2; exit 1; }
printf 'version=%s\nbranch=%s\ncommit=%s\nbuilt=%s\n' "$VERSION" "$BRANCH" "$SHA" \
	"$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "build/update/$VERSION.info"
cp build/rootfs/BUILD-INFO.txt "build/update/$VERSION.build-info.txt"

# 5b. a build of main is a release: archive it before it goes anywhere
AGAIN="CAM_TREE=$BENCH_DIR ${ARCHIVE_REPO:+ARCHIVE_REPO=$ARCHIVE_REPO }$ROOT/scripts/archive-release.sh $VERSION"
if [ "$BRANCH" != main ]; then
	echo "not archived: only builds of main are releases"
elif [ "$ARCHIVE" = 0 ]; then
	echo "not archived (--no-archive). Later: $AGAIN"
else
	# this checkout's script too, for the same reason as make-update.sh
	CAM_TREE=$BENCH_DIR ARCHIVE_REPO=$ARCHIVE_REPO bash "$ROOT/scripts/archive-release.sh" "$VERSION" || {
		echo "archiving $VERSION failed (the package is built: $PKG). Run it again with:" >&2
		echo "  $AGAIN" >&2
		exit 1
	}
fi

# 6. install
if [ "$INSTALL" = 0 ]; then
	echo
	echo "built $PKG (origin/$BRANCH ${SHA:0:12}). Install, one camera at a time:"
	for h in $BENCH_CAMS; do
		echo "  ssh $CAM_SSH_OPTS root@$h camupdate --check < $PKG && ssh $CAM_SSH_OPTS root@$h camupdate < $PKG"
	done
	exit 0
fi
# BENCH_TTY and BENCH_POLL are for scripts/test_bench_update.py: the answers' source, the seconds between polls
exec 3< "${BENCH_TTY:-/dev/tty}"
for h in $BENCH_CAMS; do
	echo
	echo "== $h: checking $VERSION"
	cam_ssh "$h" camupdate --check < "$PKG" || { echo "$h refused the package: stopping" >&2; exit 1; }
	printf 'Install %s (origin/%s %s) on %s? [y/N] ' "$VERSION" "$BRANCH" "${SHA:0:12}" "$h"
	read -r ans <&3 || ans=
	[ "$ans" = y ] || [ "$ans" = Y ] || { echo "skipped $h; stopping here"; exit 0; }
	# the camera reboots at the end, which can cut the session: the version afterwards is the answer
	cam_ssh "$h" camupdate < "$PKG" || true
	echo "waiting for $h to come back with $VERSION (up to 5 minutes)"
	ok=0
	for _ in $(seq 30); do
		sleep "${BENCH_POLL:-10}"
		v=$(cam_ssh "$h" cat /etc/cam/version < /dev/null 2>/dev/null | tr -d '\r\n' || true)
		[ "$v" = "$VERSION" ] && { ok=1; break; }
	done
	[ "$ok" = 1 ] || { echo "$h didn't come back with $VERSION within 5 minutes: stopping before the next camera" >&2; exit 1; }
	echo "$h runs $VERSION"
done
