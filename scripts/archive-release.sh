#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# archive-release.sh: put a signed release build on the dev repo's GitHub Releases, under a signed
# tag vVERSION on the commit it was built from. Owner's Mac (git signing tags, gh logged in):
#
#   scripts/archive-release.sh [--dry-run] [--dir DIR] VERSION
#
# bench-update.sh runs it after every build of main; run it by hand to retry or to look first.
# DIR (default build/update) holds VERSION.camfw, VERSION.info and VERSION.build-info.txt as
# bench-update.sh leaves them. Every check runs before anything changes:
#   - VERSION.info says branch=main, and its commit is on origin/main: only main is released;
#   - the package is what camupdate accepts: its signature over the header verifies against
#     rootfs/update-keys.local (namespace cam-firmware; an sk key's signature has the touch and PIN
#     flags), the header names VERSION, and the payload is a squashfs of the header's size and
#     SHA-256;
#   - the archive repo (ARCHIVE_REPO=owner/name, default: origin's GitHub repo) is private. A build
#     carries the builder's CAM_NET, update keys and stock IQ profile: never a public repo;
#   - tag vVERSION, where it already exists (here or on origin), points at that commit. The repo's
#     tag rule refuses moving or deleting a v* tag, and unsigned v* tags.
# Then, each step only if it isn't done yet, so a second run carries on after a failure:
#   1. a signed annotated tag vVERSION on the commit (git tag -s: the git signing key; with a
#      YubiKey, a touch), pushed to origin;
#   2. the release "openlens-fw VERSION" (notes: the commits since the previous v* tag) with the
#      package, its .info, its BUILD-INFO and SHA256SUMS; if the release exists, only the files it
#      lacks are uploaded, and one that differs from the local file is refused, never replaced;
#   3. every file is downloaded back and compared with the local one.
# --dry-run: the checks, then the commands it would run. Host test: scripts/test_archive_release.py.
set -euo pipefail

usage() { sed -n '5p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
DRY=0 DIR=build/update VERSION=''
while [ $# -gt 0 ]; do
	case $1 in
	--dry-run) DRY=1 ;;
	--dir) [ $# -ge 2 ] || usage; DIR=$2; shift ;;
	-h|--help) usage ;;
	-*) echo "unknown option: $1" >&2; usage ;;
	*) [ -z "$VERSION" ] || usage; VERSION=$1 ;;
	esac
	shift
done
[[ "$VERSION" =~ ^[0-9]{8}\.[0-9]{1,6}$ ]] || { echo "VERSION must be YYYYMMDD.N" >&2; usage; }

die() { echo "archive-release: $*" >&2; exit 1; }
# CAM_TREE: the tree that was built (bench-update.sh: its bench worktree, #215); default: this script's
ROOT=$(cd "${CAM_TREE:-$(dirname "$0")/..}" && pwd)
cd "$ROOT"
case $DIR in /*) ;; *) DIR=$ROOT/$DIR ;; esac
TAG=v$VERSION
NAMES="$VERSION.camfw $VERSION.info $VERSION.build-info.txt"
for n in $NAMES; do [ -f "$DIR/$n" ] || die "missing $DIR/$n"; done
WORK=$(mktemp -d "${TMPDIR:-/tmp}/archive-release.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
GH=${GH:-gh}

# --- the build: from main, on origin/main
info() { sed -n "s/^$1=//p" "$DIR/$VERSION.info" | head -n 1; }
[ "$(info version)" = "$VERSION" ] || die "$VERSION.info is for version '$(info version)', not $VERSION"
[ "$(info branch)" = main ] || die "$VERSION was built from '$(info branch)', not main: only builds of main are released"
COMMIT=$(info commit)
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "$VERSION.info has no commit"
git fetch --quiet origin
git merge-base --is-ancestor "$COMMIT" refs/remotes/origin/main 2>/dev/null ||
	die "commit ${COMMIT:0:12} isn't on origin/main"

# --- the package, checked as camupdate checks it (src/camupdate/camupdate.c, pkg_check)
[ -s rootfs/update-keys.local ] || die "no rootfs/update-keys.local: the keys the cameras trust"
pkgcheck() { # pkgcheck split PKG OUTDIR | pkgcheck fields PKG VERSION
	python3 -I - "$@" <<'EOF'
import base64, hashlib, struct, sys

mode, pkg = sys.argv[1], sys.argv[2]
with open(pkg, "rb") as f:
    b = f.read()
e = b.find(b"\n\n", 0, 4096)
if e < 0:
    sys.exit("the package has no header")
hl = e + 2
end = b"-----END SSH SIGNATURE-----"
s = b.find(end, hl)
if s < 0:
    sys.exit("the package has no signature")
s += len(end)
if b[s:s + 1] == b"\n":
    s += 1
if mode == "split":
    out = sys.argv[3]
    with open(out + "/hdr", "wb") as f:
        f.write(b[:hl])
    with open(out + "/sig", "wb") as f:
        f.write(b[hl:s])
    # an sk signature must carry user presence (0x01) and user verification, the PIN (0x04)
    lines = b[hl:s].decode("ascii", "replace").splitlines()
    blob = base64.b64decode("".join(l for l in lines if l and not l.startswith("-----")))
    def field(buf, o):
        n = struct.unpack(">I", buf[o:o + 4])[0]
        return buf[o + 4:o + 4 + n], o + 4 + n
    if blob[:6] != b"SSHSIG":
        sys.exit("the signature isn't an SSH signature")
    o = 10
    for _ in range(4):                       # public key, namespace, reserved, hash algorithm
        _, o = field(blob, o)
    sig, _ = field(blob, o)
    typ, q = field(sig, 0)
    if typ.startswith(b"sk-"):
        _, q = field(sig, q)
        flags = sig[q] if q < len(sig) else 0
        if flags & 0x05 != 0x05:
            sys.exit("the sk signature lacks the touch or PIN flag (0x%02x): camupdate refuses it" % flags)
    sys.exit(0)
ver = sys.argv[3]
h = {}
for line in b[:e].decode("ascii", "replace").split("\n"):
    k, _, v = line.partition("=")
    h[k] = v
payload = b[s:]
if h.get("magic") != "camfw1":
    sys.exit("header: magic is %r, not camfw1" % h.get("magic"))
if h.get("version") != ver:
    sys.exit("header: version is %r, not %s" % (h.get("version"), ver))
if h.get("part") != "rootfs":
    sys.exit("header: part is %r, not rootfs" % h.get("part"))
if h.get("size") != str(len(payload)):
    sys.exit("header: size %r, but the payload has %d bytes" % (h.get("size"), len(payload)))
if h.get("sha256") != hashlib.sha256(payload).hexdigest():
    sys.exit("header: the payload's SHA-256 differs")
if payload[:4] != b"hsqs":
    sys.exit("the payload isn't a squashfs")
EOF
}
pkgcheck split "$DIR/$VERSION.camfw" "$WORK" || die "$VERSION.camfw: refused"
while read -r t k _; do
	case $t in ssh-ed25519|sk-ssh-ed25519@openssh.com) echo "openlens namespaces=\"cam-firmware\" $t $k" ;; esac
done < rootfs/update-keys.local > "$WORK/allowed"
[ -s "$WORK/allowed" ] || die "rootfs/update-keys.local has no ssh-ed25519 or sk-ssh-ed25519 key"
ssh-keygen -Y verify -f "$WORK/allowed" -I openlens -n cam-firmware -s "$WORK/sig" < "$WORK/hdr" > /dev/null 2>&1 ||
	die "$VERSION.camfw: the signature doesn't verify against rootfs/update-keys.local"
pkgcheck fields "$DIR/$VERSION.camfw" "$VERSION" || die "$VERSION.camfw: refused"
echo "package $VERSION.camfw: signature and header ok (commit ${COMMIT:0:12} on origin/main)"

# --- the archive repo: private only
REPO=${ARCHIVE_REPO:-}
if [ -z "$REPO" ]; then
	url=$(git config --get remote.origin.url)        # as written: insteadOf rewrites not applied
	REPO=$(printf '%s\n' "$url" | sed -nE 's#^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)([^/]+/[^/]+)$#\2#p' | sed 's/\.git$//')
	[ -n "$REPO" ] || die "origin ($url) isn't a GitHub repo: set ARCHIVE_REPO=owner/name"
fi
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "bad ARCHIVE_REPO: $REPO"
vis=$("$GH" repo view "$REPO" --json visibility -q .visibility) || die "can't read $REPO with gh (gh auth status?)"
[ "$vis" = PRIVATE ] || [ "$vis" = INTERNAL ] ||
	die "$REPO is $vis: a build carries the builder's CAM_NET, update keys and stock IQ profile; archive only to a private repo"

# --- the tag: absent, or on the commit
remote_tag() { # the commit origin's tag TAG resolves to (empty: no such tag)
	git ls-remote origin "refs/tags/$1" "refs/tags/$1^{}" |
		awk -v t="refs/tags/$1" '$2 == t "^{}" { p = $1 } $2 == t { r = $1 } END { print (p != "" ? p : r) }'
}
REMOTE_TAG=$(remote_tag "$TAG")
[ -z "$REMOTE_TAG" ] || [ "$REMOTE_TAG" = "$COMMIT" ] ||
	die "origin's tag $TAG points at ${REMOTE_TAG:0:12}, not ${COMMIT:0:12}: v* tags can't be moved; build a new version"
LOCAL_TAG=$(git rev-parse -q --verify "refs/tags/$TAG^{commit}" || true)
[ -z "$LOCAL_TAG" ] || [ "$LOCAL_TAG" = "$COMMIT" ] ||
	die "the local tag $TAG points at ${LOCAL_TAG:0:12}, not ${COMMIT:0:12} (it was never pushed: git tag -d $TAG)"

# --- the release as it stands
if out=$("$GH" release view "$TAG" -R "$REPO" --json tagName -q .tagName 2>&1); then
	HAVE=$("$GH" release view "$TAG" -R "$REPO" --json assets -q '.assets[].name')
	EXISTS=1
elif printf '%s' "$out" | grep -qi 'not found'; then
	HAVE='' EXISTS=0
else
	die "gh release view $TAG: $out"
fi
# shellcheck disable=SC2086
(cd "$DIR" && shasum -a 256 $NAMES) > "$WORK/SHA256SUMS"     # NAMES: three plain file names
file_of() { if [ "$1" = SHA256SUMS ]; then echo "$WORK/SHA256SUMS"; else echo "$DIR/$1"; fi; }
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
UPLOAD=''
for n in $NAMES SHA256SUMS; do
	if printf '%s\n' "$HAVE" | grep -qxF "$n"; then
		mkdir -p "$WORK/have"
		"$GH" release download "$TAG" -R "$REPO" -p "$n" -D "$WORK/have" ||
			die "can't download $n from release $TAG"
		[ "$(sha "$WORK/have/$n")" = "$(sha "$(file_of "$n")")" ] ||
			die "release $TAG already has a different $n: not replaced (look at it on GitHub)"
	else
		UPLOAD="$UPLOAD $(file_of "$n")"
	fi
done

# --- the changes since the previous release
prev='' prevc=''
older() { # older A B: version A < version B
	local a=$1 b=$2
	[ "${a%%.*}" -lt "${b%%.*}" ] || { [ "${a%%.*}" = "${b%%.*}" ] && [ "${a#*.}" -lt "${b#*.}" ]; }
}
while read -r _ ref; do
	t=${ref#refs/tags/v}
	case $t in *'^{}') continue ;; esac
	[[ "$t" =~ ^[0-9]{8}\.[0-9]{1,6}$ ]] || continue
	older "$t" "$VERSION" || continue
	if [ -z "$prev" ] || older "$prev" "$t"; then prev=$t; fi
done < <(git ls-remote --tags origin 'refs/tags/v*')
[ -z "$prev" ] || prevc=$(remote_tag "v$prev")
{
	echo "openlens-fw $VERSION, built from main ${COMMIT:0:12} on $(info built)."
	echo
	echo "Install: \`ssh root@CAMERA camupdate --check < $VERSION.camfw && ssh root@CAMERA camupdate < $VERSION.camfw\`"
	echo
	echo "The image carries this builder's CAM_NET, update keys and stock IQ profile: it is for the builder's cameras only."
	echo
	if [ -n "$prev" ] && git merge-base --is-ancestor "$prevc" "$COMMIT" 2>/dev/null; then
		echo "Changes since $prev:"
		git log --no-merges --format='- %s' "$prevc..$COMMIT" | head -n 60
	else
		echo "The first archived release."
	fi
} > "$WORK/notes"

# --- act
run() { if [ "$DRY" = 1 ]; then echo "would run: $*"; else "$@"; fi; }
if [ -z "$LOCAL_TAG" ] && [ -z "$REMOTE_TAG" ]; then
	echo "tagging $TAG on ${COMMIT:0:12} (signed: touch the key if asked)"
	run git tag -s -m "openlens-fw $VERSION" "$TAG" "$COMMIT"
fi
if [ -z "$REMOTE_TAG" ]; then
	run git push --quiet origin "refs/tags/$TAG"
fi
if [ "$EXISTS" = 0 ]; then
	# shellcheck disable=SC2086
	run "$GH" release create "$TAG" $UPLOAD -R "$REPO" --verify-tag --title "openlens-fw $VERSION" \
		--notes-file "$WORK/notes"
elif [ -n "$UPLOAD" ]; then
	# shellcheck disable=SC2086
	run "$GH" release upload "$TAG" $UPLOAD -R "$REPO"
fi
if [ "$DRY" = 1 ]; then
	echo "dry run: nothing changed. The notes would be:"
	sed 's/^/  /' "$WORK/notes"
	exit 0
fi

# --- read it back
mkdir "$WORK/back"
"$GH" release download "$TAG" -R "$REPO" -D "$WORK/back" || die "can't download release $TAG back"
for n in $NAMES SHA256SUMS; do
	[ -f "$WORK/back/$n" ] || die "release $TAG lacks $n"
	[ "$(sha "$WORK/back/$n")" = "$(sha "$(file_of "$n")")" ] || die "release $TAG: $n differs from the local file"
done
echo "archived $VERSION: $("$GH" release view "$TAG" -R "$REPO" --json url -q .url)"
