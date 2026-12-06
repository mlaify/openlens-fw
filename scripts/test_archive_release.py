#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host test of scripts/archive-release.sh: no network, no GitHub.

  python3 scripts/test_archive_release.py

GitHub is emulated: the "origin" is a local repository whose pre-receive hook enforces the dev
repo's v* tag rule (signed annotated tags only; no deleting or moving one), and `gh` is a stub that
keeps releases and their files in a state directory, takes only the flags the script uses (any
other flag fails, as a typo would on the real gh), and can fail or corrupt on request: a create
that dies after the first file, a failing upload, a file stored wrong. The packages are real:
make-update.sh signs a real squashfs with a throwaway ssh-keygen key, git signs the tags with
another, and the sk-key vectors from the owner's YubiKey (src/camupdate/testdata) check the touch
and PIN flags. When the real gh is installed, its help is checked for every flag the script uses.
test_bench_update.py loads this file for the same emulation around bench-update.sh.
"""
import re
import json
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TESTDATA = os.path.join(HERE, "..", "src", "camupdate", "testdata")
REPO = "test/fw-dev"
V1, V2 = "20990101.1", "20990101.2"
NAMES = lambda v: [f"{v}.camfw", f"{v}.info", f"{v}.build-info.txt", "SHA256SUMS"]

# gh, emulated: only what archive-release.sh calls, with the real gh's flag names
GH = r'''#!/usr/bin/env python3
import json, os, shutil, subprocess, sys
state, log = os.environ["GH_STATE"], os.environ["STUB_LOG"]
args = sys.argv[1:]
with open(log, "a") as f:
    f.write("gh " + " ".join(args) + "\n")

def die(msg, code=1):
    sys.stderr.write(msg + "\n")
    sys.exit(code)

def parse(a, valued, bools=()):
    opts, pos, i = {}, [], 0
    while i < len(a):
        x = a[i]
        if x in bools:
            opts[x] = True; i += 1
        elif x in valued:
            if i + 1 >= len(a):
                die("flag needs an argument: " + x, 2)
            opts[valued[x]] = a[i + 1]; i += 2
        elif x.startswith("-"):
            die("unknown flag: " + x, 2)
        else:
            pos.append(x); i += 1
    return opts, pos

def inject(what):
    p = os.path.join(state, "fail")
    lines = open(p).read().split() if os.path.exists(p) else []
    if what in lines:
        lines.remove(what)
        open(p, "w").write("".join(l + "\n" for l in lines))
        return True
    return False

repos = json.load(open(os.path.join(state, "repos.json")))
def repo_of(o):
    r = o.get("repo") or die("stub: -R is required", 2)
    if r not in repos:
        die("GraphQL: Could not resolve to a Repository with the name '%s'." % r)
    return r
def rdir(r, tag):
    return os.path.join(state, "releases", r.replace("/", "__"), tag)
def meta(r, tag):
    p = os.path.join(rdir(r, tag), "meta.json")
    return json.load(open(p)) if os.path.exists(p) else None
def save(r, tag, m):
    json.dump(m, open(os.path.join(rdir(r, tag), "meta.json"), "w"))
def store(r, tag, m, path):
    name = os.path.basename(path)
    if name in m["assets"]:
        die("asset under the same name already exists: [%s]" % name)
    data = open(path, "rb").read()
    if os.path.exists(os.path.join(state, "corrupt")) and name in open(os.path.join(state, "corrupt")).read().split():
        data += b"x"
    open(os.path.join(rdir(r, tag), "assets", name), "wb").write(data)
    m["assets"].append(name)
    save(r, tag, m)

R = {"-R": "repo", "--repo": "repo"}
J = {"--json": "json", "-q": "jq", "--jq": "jq"}
if args[:2] == ["repo", "view"]:
    o, p = parse(args[2:], J)
    if len(p) != 1 or (o.get("json"), o.get("jq")) != ("visibility", ".visibility"):
        die("stub: unsupported repo view " + " ".join(args), 2)
    r = repo_of({"repo": p[0]})
    print(repos[r]["visibility"])
elif args[:2] == ["release", "view"]:
    o, p = parse(args[2:], dict(R, **J))
    r = repo_of(o)
    m = meta(r, p[0])
    if m is None:
        die("release not found")
    q = (o.get("json"), o.get("jq"))
    if q == ("tagName", ".tagName"):
        print(p[0])
    elif q == ("assets", ".assets[].name"):
        for n in m["assets"]:
            print(n)
    elif q == ("url", ".url"):
        print("https://github.com/%s/releases/tag/%s" % (r, p[0]))
    else:
        die("stub: unsupported release view " + " ".join(args), 2)
elif args[:2] == ["release", "create"]:
    o, p = parse(args[2:], dict(R, **{"--title": "title", "-t": "title", "--notes-file": "notes", "-F": "notes"}),
                 ("--verify-tag",))
    r, tag, files = repo_of(o), p[0], p[1:]
    if meta(r, tag) is not None:
        die("HTTP 422: Validation Failed (already_exists: tag_name)")
    if "--verify-tag" in o and subprocess.run(["git", "-C", os.environ["GH_ORIGIN"], "rev-parse", "-q", "--verify",
                                              "refs/tags/" + tag], capture_output=True).returncode:
        die("tag %s doesn't exist in the repo, aborting" % tag)
    if inject("create"):
        die("HTTP 502: Bad Gateway")
    os.makedirs(os.path.join(rdir(r, tag), "assets"))
    m = {"title": o.get("title"), "notes": open(o["notes"]).read() if "notes" in o else "", "assets": []}
    save(r, tag, m)
    for i, f in enumerate(files):
        if i == 1 and inject("create-partial"):
            die("HTTP 502: Bad Gateway (uploading %s)" % os.path.basename(f))
        store(r, tag, m, f)
    print("https://github.com/%s/releases/tag/%s" % (r, tag))
elif args[:2] == ["release", "upload"]:
    o, p = parse(args[2:], R, ("--clobber",))
    r, tag = repo_of(o), p[0]
    m = meta(r, tag) or die("release not found")
    if inject("upload"):
        die("HTTP 502: Bad Gateway")
    for f in p[1:]:
        store(r, tag, m, f)
elif args[:2] == ["release", "download"]:
    o, p = parse(args[2:], dict(R, **{"-D": "dir", "--dir": "dir", "-p": "pattern", "--pattern": "pattern"}),
                 ("--clobber", "--skip-existing"))
    r, tag = repo_of(o), p[0]
    m = meta(r, tag) or die("release not found")
    if not m["assets"]:
        die("no assets to download")
    names = [n for n in m["assets"] if o.get("pattern") in (None, n)]
    if not names:
        die("no assets match the file pattern")
    d = o.get("dir", ".")
    os.makedirs(d, exist_ok=True)
    for n in names:
        if os.path.exists(os.path.join(d, n)):
            die("%s already exists (use `--clobber` to overwrite file or `--skip-existing` to skip file)" % n)
        shutil.copy(os.path.join(rdir(r, tag), "assets", n), os.path.join(d, n))
else:
    die("stub: unsupported command " + " ".join(args), 2)
'''

# the dev repo's ruleset "v* tag rule": deletion, non_fast_forward, required_signatures
HOOK = r'''#!/usr/bin/env bash
z=0000000000000000000000000000000000000000
while read -r old new ref; do
	case $ref in refs/tags/v*)
		[ "$new" != "$z" ] || { echo "GH013: Repository rule violations found for $ref: cannot delete" >&2; exit 1; }
		[ "$old" = "$z" ] || { echo "GH013: Repository rule violations found for $ref: cannot update" >&2; exit 1; }
		[ "$(git cat-file -t "$new")" = tag ] &&
			git -c gpg.ssh.allowedSignersFile="$TAG_SIGNERS" verify-tag "$new" > /dev/null 2>&1 ||
			{ echo "GH013: Repository rule violations found for $ref: required_signatures" >&2; exit 1; } ;;
	esac
done
'''

GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]


def sh(*args, **kw):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kw).stdout


class Emulation:
    """GitHub around a checkout: call setup(t, up, root, binpath) from a test's setUp."""

    def setup(self, t, up, root, bindir):
        self.t, self.up, self.root, self.bin = t, up, root, bindir
        self.state = os.path.join(t, "gh-state")
        self.log = os.path.join(t, "log")
        os.makedirs(self.state, exist_ok=True)
        os.makedirs(bindir, exist_ok=True)
        self.set_visibility("PRIVATE")
        p = os.path.join(bindir, "gh")
        with open(p, "w") as f:
            f.write(GH)
        os.chmod(p, 0o755)
        # the git key that signs tags, and the origin's rule
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "tags", "-f", os.path.join(t, "tagkey"))
        with open(os.path.join(t, "tagkey.pub")) as f:
            k = f.read().split()
        self.signers = os.path.join(t, "tag-signers")
        with open(self.signers, "w") as f:
            f.write(f"t@example.invalid {k[0]} {k[1]}\n")
        hook = os.path.join(up, ".git", "hooks", "pre-receive")
        with open(hook, "w") as f:
            f.write(HOOK)
        os.chmod(hook, 0o755)
        for kv in ("user.name=t", "user.email=t@example.invalid", "gpg.format=ssh",
                   f"user.signingkey={t}/tagkey", "commit.gpgsign=false"):
            sh("git", "-C", root, "config", *kv.split("=", 1))

    def set_visibility(self, v):
        with open(os.path.join(self.state, "repos.json"), "w") as f:
            json.dump({REPO: {"visibility": v}}, f)

    def env(self, **extra):
        return dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], GH_STATE=self.state,
                    STUB_LOG=self.log, GH_ORIGIN=self.up, TAG_SIGNERS=self.signers, **extra)

    def inject(self, *what):
        with open(os.path.join(self.state, "fail"), "a") as f:
            f.write("".join(w + "\n" for w in what))

    def corrupt(self, name):
        with open(os.path.join(self.state, "corrupt"), "w") as f:
            f.write(name + "\n")

    def release(self, tag):
        d = os.path.join(self.state, "releases", REPO.replace("/", "__"), tag)
        if not os.path.exists(d):
            return None
        with open(os.path.join(d, "meta.json")) as f:
            m = json.load(f)
        m["files"] = {}
        for n in m["assets"]:
            with open(os.path.join(d, "assets", n), "rb") as f:
                m["files"][n] = f.read()
        return m

    def gh_calls(self, word):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return [l for l in f.read().splitlines() if l.startswith("gh ") and word in l]

    def origin_tag(self, tag):
        """(object type, peeled commit) of the origin's tag, or None"""
        r = subprocess.run(["git", "-C", self.up, "rev-parse", "-q", "--verify", f"refs/tags/{tag}"],
                           capture_output=True, text=True)
        if r.returncode:
            return None
        return (sh("git", "-C", self.up, "cat-file", "-t", r.stdout.strip()).strip(),
                sh("git", "-C", self.up, "rev-parse", f"refs/tags/{tag}^{{commit}}").strip())


def isolate_git(test, t):
    """The builder's own git config (signing on by default, other keys) stays out of the test."""
    empty = os.path.join(t, "gitconfig")
    open(empty, "w").close()
    for k, v in (("GIT_CONFIG_GLOBAL", empty), ("GIT_CONFIG_NOSYSTEM", "1")):
        test.addCleanup(lambda k=k, old=os.environ.get(k): os.environ.pop(k) if old is None
                        else os.environ.__setitem__(k, old))
        os.environ[k] = v


def make_package(root, version, key, commit, branch="main", d=None, device="test-device"):
    """A real signed package in root/build/update (or d), as bench-update.sh leaves it."""
    rd = os.path.join(root, "build", "rootfs")
    shutil.rmtree(rd, ignore_errors=True)
    os.makedirs(os.path.join(rd, "root", "etc", "cam"))
    for n, v in (("version", version), ("device", device)):
        with open(os.path.join(rd, "root", "etc", "cam", n), "w") as f:
            f.write(v + "\n")
    with open(os.path.join(rd, "BUILD-INFO.txt"), "w") as f:
        f.write(f"image: release (no credentials; scan passed)\nversion: {version}\ncam_net: 192.0.2.0/24\n")
    sh("mksquashfs", os.path.join(rd, "root"), os.path.join(rd, "rootfs.sqfs"), "-quiet", "-noappend")
    sh("bash", os.path.join(root, "scripts", "make-update.sh"), key, cwd=root)
    out = os.path.join(root, "build", "update")
    with open(os.path.join(out, f"{version}.info"), "w") as f:
        f.write(f"version={version}\nbranch={branch}\ncommit={commit}\nbuilt=2099-01-01T00:00:00Z\n")
    shutil.copy(os.path.join(rd, "BUILD-INFO.txt"), os.path.join(out, f"{version}.build-info.txt"))
    if d:
        os.makedirs(d, exist_ok=True)
        for n in NAMES(version)[:3]:
            shutil.move(os.path.join(out, n), os.path.join(d, n))
    return out if not d else d


@unittest.skipUnless(shutil.which("mksquashfs") and shutil.which("ssh-keygen") and shutil.which("git")
                     and shutil.which("shasum"), "needs mksquashfs, ssh-keygen, git and shasum")
class ArchiveRelease(unittest.TestCase):
    def setUp(self):
        self.t = t = tempfile.mkdtemp(dir=os.environ.get("TMPDIR"))
        isolate_git(self, t)
        up = os.path.join(t, "up")
        os.makedirs(os.path.join(up, "scripts"))
        for s in ("archive-release.sh", "make-update.sh"):
            shutil.copy(os.path.join(HERE, s), os.path.join(up, "scripts", s))
        with open(os.path.join(up, ".gitignore"), "w") as f:
            f.write("build/\nrootfs/update-keys.local\n")
        sh("git", "init", "-q", "-b", "main", up)
        sh(*GIT, "-C", up, "add", "-A")
        sh(*GIT, "-C", up, "commit", "-q", "-m", "base")
        sh(*GIT, "-C", up, "commit", "-q", "--allow-empty", "-m", "Second change (#2)")
        sh("git", "-C", up, "checkout", "-q", "-b", "feat")
        sh(*GIT, "-C", up, "commit", "-q", "--allow-empty", "-m", "unmerged work")
        sh("git", "-C", up, "checkout", "-q", "main")
        self.up = up
        self.root = os.path.join(t, "fw")
        sh("git", "clone", "-q", up, self.root)
        self.key = os.path.join(t, "signkey")
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.key)
        os.makedirs(os.path.join(self.root, "rootfs"))
        shutil.copy(self.key + ".pub", os.path.join(self.root, "rootfs", "update-keys.local"))
        self.gh = Emulation()
        self.gh.setup(t, up, self.root, os.path.join(t, "bin"))

    def tearDown(self):
        shutil.rmtree(self.t)

    def head(self, ref="main"):
        return sh("git", "-C", self.up, "rev-parse", ref).strip()

    def package(self, version=V1, **kw):
        return make_package(self.root, version, self.key, kw.pop("commit", self.head()), **kw)

    def archive(self, *args, **env):
        env.setdefault("ARCHIVE_REPO", REPO)
        return subprocess.run(["bash", os.path.join(self.root, "scripts", "archive-release.sh"), *args],
                              env=self.gh.env(**env), capture_output=True, text=True, stdin=subprocess.DEVNULL)

    def read(self, *p):
        with open(os.path.join(*p), "rb") as f:
            return f.read()

    def assert_archived(self, version, commit):
        tag = "v" + version
        self.assertEqual(self.gh.origin_tag(tag), ("tag", commit))
        rel = self.gh.release(tag)
        self.assertIsNotNone(rel)
        self.assertEqual(sorted(rel["assets"]), sorted(NAMES(version)))
        out = os.path.join(self.root, "build", "update")
        for n in NAMES(version)[:3]:
            self.assertEqual(rel["files"][n], self.read(out, n), n)
        sums = rel["files"]["SHA256SUMS"].decode()
        for n in NAMES(version)[:3]:
            self.assertIn("  " + n + "\n", sums)
        r = subprocess.run(["shasum", "-a", "256", "-c", "-"], input=sums, cwd=out, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return rel

    def test_archive_then_again(self):
        self.package()
        r = self.archive(V1)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"archived {V1}: https://github.com/{REPO}/releases/tag/v{V1}", r.stdout)
        rel = self.assert_archived(V1, self.head())
        self.assertEqual(rel["title"], f"openlens-fw {V1}")
        self.assertIn("The first archived release.", rel["notes"])
        self.assertIn("for the builder's cameras only", rel["notes"])
        # the tag is signed by the git key and verifies against it
        sh("git", "-C", self.up, "-c", f"gpg.ssh.allowedSignersFile={self.gh.signers}", "verify-tag", "v" + V1)
        # again: everything is there, so nothing is created, uploaded or pushed
        n = len(self.gh.gh_calls("release"))
        r = self.archive(V1)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse([c for c in self.gh.gh_calls("release")[n:] if " create " in c or " upload " in c])
        self.assertNotIn("tagging", r.stdout)

    def test_notes_since_previous_release(self):
        self.package()
        self.assertEqual(self.archive(V1).returncode, 0)
        sh(*GIT, "-C", self.up, "commit", "-q", "--allow-empty", "-m", "Network page (#204)")
        sh(*GIT, "-C", self.up, "commit", "-q", "--allow-empty", "-m", "CONTRIBUTING links (#206)")
        self.package(V2)
        r = self.archive(V2)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        notes = self.assert_archived(V2, self.head())["notes"]
        self.assertIn(f"Changes since {V1}:\n- CONTRIBUTING links (#206)\n- Network page (#204)\n", notes)
        self.assertNotIn("Second change", notes)

    def test_only_main(self):
        self.package(branch="feat", commit=self.head("feat"))
        r = self.archive(V1)
        self.assertEqual(r.returncode, 1)
        self.assertIn("built from 'feat', not main", r.stderr)
        self.package(commit=self.head("feat"))          # says main, but the commit isn't on it
        r = self.archive(V1)
        self.assertEqual(r.returncode, 1)
        self.assertIn("isn't on origin/main", r.stderr)
        self.assertIsNone(self.gh.origin_tag("v" + V1))
        self.assertEqual(self.gh.gh_calls("release"), [])

    def test_bad_packages(self):
        out = self.package()
        pkg = os.path.join(out, V1 + ".camfw")
        good = self.read(pkg)
        cases = [
            (good[:-1] + bytes([good[-1] ^ 1]), "SHA-256 differs"),          # a payload byte
            (good + b"\0" * 4096, "the payload has"),                           # bytes appended
        ]
        for data, why in cases:
            with open(pkg, "wb") as f:
                f.write(data)
            r = self.archive(V1)
            self.assertEqual(r.returncode, 1, why)
            self.assertIn(why, r.stderr)
        # signed by a key the cameras don't trust
        other = os.path.join(self.t, "otherkey")
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other)
        self.package(V1)
        shutil.copy(other + ".pub", os.path.join(self.root, "rootfs", "update-keys.local"))
        r = self.archive(V1)
        self.assertIn("doesn't verify against rootfs/update-keys.local", r.stderr)
        shutil.copy(self.key + ".pub", os.path.join(self.root, "rootfs", "update-keys.local"))
        # a package for another version under this one's name
        out = self.package(V2)
        for n in NAMES(V2)[:3]:
            os.replace(os.path.join(out, n), os.path.join(out, n.replace(V2, V1)))
        with open(os.path.join(out, V1 + ".info"), "w") as f:
            f.write(f"version={V1}\nbranch=main\ncommit={self.head()}\nbuilt=x\n")
        r = self.archive(V1)
        self.assertIn(f"version is '{V2}', not {V1}", r.stderr)
        self.assertIsNone(self.gh.origin_tag("v" + V1))
        self.assertEqual(self.gh.gh_calls("release"), [])

    def test_sk_signatures(self):
        """The owner's YubiKey vector: its signature and flags pass, so the header check is reached;
        the same signature with the PIN flag cleared is refused before ssh-keygen."""
        import base64
        out = self.package()
        with open(os.path.join(TESTDATA, "sk-nano.hdr"), "rb") as f:
            hdr = f.read()
        with open(os.path.join(TESTDATA, "sk-nano.hdr.sig"), "rb") as f:
            sig = f.read()
        shutil.copy(os.path.join(TESTDATA, "sk-keys"), os.path.join(self.root, "rootfs", "update-keys.local"))
        pkg = os.path.join(out, V1 + ".camfw")
        with open(pkg, "wb") as f:
            f.write(hdr + sig + b"hsqs" + b"\0" * 92)
        r = self.archive(V1)
        self.assertIn("header: magic is 'test', not camfw1", r.stderr)
        lines = sig.decode().splitlines()
        blob = bytearray(base64.b64decode("".join(lines[1:-1])))
        self.assertEqual(blob[-5], 0x05)                       # flags: touch and PIN
        blob[-5] = 0x01
        b64 = base64.b64encode(bytes(blob)).decode()
        armored = "\n".join([lines[0]] + [b64[i:i + 70] for i in range(0, len(b64), 70)] + [lines[-1]]) + "\n"
        with open(pkg, "wb") as f:
            f.write(hdr + armored.encode() + b"hsqs" + b"\0" * 92)
        r = self.archive(V1)
        self.assertIn("lacks the touch or PIN flag (0x01)", r.stderr)

    def test_public_repo_refused(self):
        self.package()
        self.gh.set_visibility("PUBLIC")
        r = self.archive(V1)
        self.assertEqual(r.returncode, 1)
        self.assertIn("is PUBLIC", r.stderr)
        self.assertIsNone(self.gh.origin_tag("v" + V1))
        self.assertEqual(self.gh.gh_calls("release"), [])

    def test_repo_from_origin(self):
        self.package()
        url = "https://github.com/" + REPO + ".git"
        sh("git", "-C", self.root, "config", "remote.origin.url", url)
        sh("git", "-C", self.root, "config", f"url.{self.up}.insteadOf", url)
        r = self.archive(V1, ARCHIVE_REPO="")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(self.gh.gh_calls(f"-R {REPO} "))
        for u in ("git@github.com:" + REPO + ".git", "ssh://git@github.com/" + REPO):
            sh("git", "-C", self.root, "config", "remote.origin.url", u)
            sh("git", "-C", self.root, "config", f"url.{self.up}.insteadOf", u)
            r = self.archive(V1, ARCHIVE_REPO="")
            self.assertEqual(r.returncode, 0, u + r.stdout + r.stderr)
        sh("git", "-C", self.root, "config", "remote.origin.url", self.up)
        r = self.archive(V1, ARCHIVE_REPO="")
        self.assertIn("isn't a GitHub repo: set ARCHIVE_REPO", r.stderr)

    def test_tag_elsewhere_refused(self):
        self.package()
        sh("git", "-C", self.root, "tag", "-s", "-m", "x", "v" + V1, "HEAD~1")
        r = self.archive(V1)
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"the local tag v{V1} points at", r.stderr)
        self.assertIn(f"git tag -d v{V1}", r.stderr)
        sh("git", "-C", self.root, "push", "-q", "origin", f"refs/tags/v{V1}", env=self.gh.env())
        r = self.archive(V1)
        self.assertIn(f"origin's tag v{V1} points at", r.stderr)
        self.assertEqual(self.gh.gh_calls("release create"), [])

    def test_retry_after_partial_create(self):
        self.package()
        self.gh.inject("create-partial")             # the release and its first file, then 502
        r = self.archive(V1)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.gh.origin_tag("v" + V1), ("tag", self.head()))
        self.assertEqual(self.gh.release("v" + V1)["assets"], [V1 + ".camfw"])
        r = self.archive(V1)                         # the tag is there: carries on
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        up = self.gh.gh_calls("release upload")
        self.assertEqual(len(up), 1)
        self.assertNotIn(V1 + ".camfw", up[0])
        self.assertEqual(len(self.gh.gh_calls("release create")), 1)
        self.assert_archived(V1, self.head())

    def test_retry_after_failed_upload(self):
        self.package()
        self.gh.inject("create-partial", "upload")
        self.assertEqual(self.archive(V1).returncode, 1)
        r = self.archive(V1)
        self.assertEqual(r.returncode, 1)
        self.assertIn("502", r.stderr)
        r = self.archive(V1)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assert_archived(V1, self.head())

    def test_different_file_not_replaced(self):
        self.package()
        self.gh.inject("create-partial")
        self.archive(V1)
        with open(os.path.join(self.root, "build", "update", V1 + ".camfw"), "ab") as f:
            f.write(b"\0")                           # the local package changed since
        r = self.archive(V1)
        self.assertEqual(r.returncode, 1)
        # the size check refuses it first; with a header-consistent change it's the release check
        self.assertIn("refused", r.stderr)
        self.package(device="test-device-2")         # rebuilt: same version, another package
        r = self.archive(V1)
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"already has a different {V1}.camfw: not replaced", r.stderr)
        self.assertEqual(self.gh.gh_calls("release upload"), [])

    def test_corrupt_upload_detected(self):
        self.package()
        self.gh.corrupt(V1 + ".info")
        r = self.archive(V1)
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"{V1}.info differs from the local file", r.stderr)

    def test_dry_run(self):
        self.package()
        r = self.archive("--dry-run", V1)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"would run: git tag -s -m openlens-fw {V1} v{V1} {self.head()}", r.stdout)
        self.assertIn(f"would run: git push --quiet origin refs/tags/v{V1}", r.stdout)
        self.assertIn(f"would run: gh release create v{V1}", r.stdout)
        self.assertIn("The first archived release.", r.stdout)
        self.assertIsNone(self.gh.origin_tag("v" + V1))
        self.assertEqual(subprocess.run(["git", "-C", self.root, "rev-parse", "-q", "--verify", "refs/tags/v" + V1],
                                        capture_output=True).returncode, 1)
        self.assertEqual(self.gh.gh_calls("release create"), [])

    def test_bad_args(self):
        for a in ((), ("1.2",), ("--nope", V1), (V1, V2)):
            self.assertEqual(self.archive(*a).returncode, 2, a)
        r = self.archive(V1)
        self.assertEqual(r.returncode, 1)
        self.assertIn("missing", r.stderr)

    def test_tag_rule_emulation(self):
        """The origin refuses what GitHub's v* rule refuses, so the passes above mean something."""
        env = self.gh.env()
        sh("git", "-C", self.root, "tag", "v20990101.7")                      # lightweight
        r = subprocess.run(["git", "-C", self.root, "push", "origin", "refs/tags/v20990101.7"],
                           env=env, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("required_signatures", r.stderr)
        sh("git", "-C", self.root, "-c", "tag.gpgSign=false", "tag", "-a", "-m", "x", "v20990101.8")   # unsigned
        r = subprocess.run(["git", "-C", self.root, "push", "origin", "refs/tags/v20990101.8"],
                           env=env, capture_output=True, text=True)
        self.assertIn("required_signatures", r.stderr)
        sh("git", "-C", self.root, "tag", "-s", "-m", "x", "v20990101.9")
        sh("git", "-C", self.root, "push", "-q", "origin", "refs/tags/v20990101.9", env=env)
        r = subprocess.run(["git", "-C", self.root, "push", "origin", ":refs/tags/v20990101.9"],
                           env=env, capture_output=True, text=True)
        self.assertIn("cannot delete", r.stderr)
        sh("git", "-C", self.root, "tag", "-f", "-s", "-m", "y", "v20990101.9", "HEAD~1")
        r = subprocess.run(["git", "-C", self.root, "push", "-f", "origin", "refs/tags/v20990101.9"],
                           env=env, capture_output=True, text=True)
        self.assertIn("cannot update", r.stderr)

    @unittest.skipUnless(shutil.which("gh"), "the real gh isn't installed")
    def test_real_gh_has_the_flags(self):
        """Every flag the script passes exists in the installed gh (the stub can't see a typo)."""
        with open(os.path.join(HERE, "archive-release.sh")) as f:
            src = f.read()
        need = {("repo", "view"): ["--json", "-q"],
                ("release", "view"): ["--json", "-q", "-R"],
                ("release", "create"): ["--verify-tag", "--title", "--notes-file", "-R"],
                ("release", "upload"): ["-R"],
                ("release", "download"): ["-p", "-D", "-R"]}
        for (a, b), flags in need.items():
            self.assertIn(f'"$GH" {a} {b}', src)
            r = subprocess.run(["gh", a, b, "--help"], capture_output=True, text=True,
                               env=dict(os.environ, GH_PROMPT_DISABLED="1", NO_COLOR="1"))
            text = r.stdout + r.stderr
            for fl in flags:
                # the name, then anything but more name: "--verify-tag[=true|false]" (gh 2.105), "-R, --repo"
                self.assertRegex(text, r"(^|[\s,])" + re.escape(fl) + r"(?![\w-])", f"gh {a} {b} has no {fl}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
