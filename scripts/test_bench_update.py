#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host test of scripts/bench-update.sh: no camera, no Docker, no network.

  python3 scripts/test_bench_update.py

A throwaway repository with a bare "origin", the real bench-update.sh and make-update.sh, a stub
`docker` that writes the build outputs (a real squashfs, release BUILD-INFO) and a stub `ssh` that
plays two cameras (their /etc/cam/version, camupdate --check and an install that sets the version).
make-update.sh signs with a throwaway ssh-keygen key. Checks: the branch builds in the bench
worktree and the owner's checkout is untouched; the version is newer than both cameras and every
package already built; camtls is rebuilt only when src/camtls changes; --install goes camera by
camera, asks each time and stops at a "no" or a camera that doesn't come back; an unreadable camera
needs --version, an old --version and a bench tree with changes are refused. A build of main is a
release: archive-release.sh runs before any install, against the GitHub emulation of
test_archive_release.py (the v* tag rule on the origin, a stub gh); a branch build or --no-archive
isn't archived, and a failed archive stops before the cameras and can be run again.
"""
import importlib.util
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("test_archive_release", os.path.join(HERE, "test_archive_release.py"))
AR = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(AR)

DOCKER = r"""#!/usr/bin/env bash
set -eu
echo "$*" >> "$STUB_LOG"
[ "$1" = info ] && exit 0
src= envs=()
while [ $# -gt 0 ]; do
	case $1 in
	-v) case $2 in *:/src) src=${2%:/src} ;; esac; shift ;;
	-e) envs+=("$2"); shift ;;
	bash) script=$2; break ;;
	esac
	shift
done
for e in "${envs[@]}"; do export "$e"; done
cd "$src"
mkdir -p build/arm
case $script in
scripts/build-camtls.sh) echo camtls > build/arm/camtls ;;
scripts/build-dropbear.sh) echo db > build/arm/dropbearmulti ;;
src/build.sh) echo "rtspd $FWVER" > build/arm/rtspd ;;
scripts/build-rootfs.sh)
	rm -rf build/rootfs && mkdir -p build/rootfs/root/etc/cam
	echo "$FW_VERSION" > build/rootfs/root/etc/cam/version
	echo test-device > build/rootfs/root/etc/cam/device
	cp rootfs/update-keys.local build/rootfs/root/etc/cam/update-keys
	echo "image: release" > build/rootfs/BUILD-INFO.txt
	mksquashfs build/rootfs/root build/rootfs/rootfs.sqfs -quiet -noappend > /dev/null ;;
*) echo "unexpected script $script" >&2; exit 1 ;;
esac
"""

SSH = r"""#!/usr/bin/env bash
set -eu
while [ $# -gt 0 ]; do case $1 in root@*) host=${1#root@}; shift; break ;; -o|-i) shift 2 ;; *) shift ;; esac; done
echo "$host $*" >> "$STUB_LOG"
st=$CAMS_DIR/$host
[ -f "$st.version" ] || { echo "ssh: connect to host $host: timed out" >&2; exit 255; }
case "$*" in
"cat /etc/cam/version") cat "$st.version" ;;
"camupdate --check") cat > /dev/null; echo "ok"; [ ! -e "$st.refuse" ] ;;
camupdate)
	v=$(head -c 512 | LC_ALL=C sed -n 's/^version=//p')
	[ -e "$st.stuck" ] || echo "$v" > "$st.version" ;;
*) echo "unexpected command: $*" >&2; exit 1 ;;
esac
"""


def sh(*args, **kw):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kw).stdout


@unittest.skipUnless(shutil.which("mksquashfs") and shutil.which("ssh-keygen") and shutil.which("git"),
                     "needs mksquashfs, ssh-keygen and git")
class BenchUpdate(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(dir=os.environ.get("TMPDIR"))
        t = self.t
        AR.isolate_git(self, t)
        self.bin = os.path.join(t, "bin")
        self.cams = os.path.join(t, "cams")
        os.makedirs(self.bin)
        os.makedirs(self.cams)
        for name, body in (("docker", DOCKER), ("ssh", SSH)):
            p = os.path.join(self.bin, name)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, 0o755)
        # the "origin" and the owner's checkout
        up = os.path.join(t, "up")
        os.makedirs(os.path.join(up, "scripts"))
        os.makedirs(os.path.join(up, "src", "camtls"))
        for s in ("bench-update.sh", "make-update.sh", "archive-release.sh"):
            shutil.copy(os.path.join(HERE, s), os.path.join(up, "scripts", s))
        self.write(os.path.join(up, "src", "camtls", "camtls.c"), "v1\n")
        self.write(os.path.join(up, ".gitignore"), "build/\nbench-conf/\ncam-net.local\nrootfs/update-keys.local\n")
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        self.git = git
        sh("git", "init", "-q", "-b", "main", up)
        sh(*git, "-C", up, "add", "-A")
        sh(*git, "-C", up, "commit", "-q", "-m", "base")
        sh("git", "-C", up, "branch", "feat")
        self.up = up
        self.root = os.path.join(t, "dev", "fw")
        sh("git", "clone", "-q", up, self.root)
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(t, "signkey"))
        os.makedirs(os.path.join(self.root, "rootfs"))
        shutil.copy(os.path.join(t, "signkey.pub"), os.path.join(self.root, "rootfs", "update-keys.local"))
        self.write(os.path.join(self.root, "cam-net.local"), "192.0.2.0/24\n")
        os.makedirs(os.path.join(t, "stock", "config"))
        self.write(os.path.join(self.root, "bench-conf", "bench.conf"),
                   f'BENCH_CAMS="cam1 cam2"\nSIGN_KEY={t}/signkey\nSTOCK_ROOTFS={t}/stock\nARCHIVE_REPO={AR.REPO}\n')
        self.bench = os.path.join(t, "dev", "openlens-fw-bench")
        self.log = os.path.join(t, "log")
        self.set_cam("cam1", "20990101.4")
        self.set_cam("cam2", "20990101.2")
        self.gh = AR.Emulation()
        self.gh.setup(t, up, self.root, self.bin)

    def tearDown(self):
        shutil.rmtree(self.t)

    def write(self, p, s):
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(s)

    def read(self, p):
        with open(p) as f:
            return f.read()

    def set_cam(self, host, version):
        self.write(os.path.join(self.cams, host + ".version"), version + "\n")

    def cam(self, host):
        return self.read(os.path.join(self.cams, host + ".version")).strip()

    def run_bench(self, *args, answers=""):
        tty = os.path.join(self.t, "answers")
        self.write(tty, answers)
        env = self.gh.env(CAMS_DIR=self.cams, BENCH_TTY=tty, BENCH_POLL="0")
        return subprocess.run(["bash", os.path.join(self.root, "scripts", "bench-update.sh"), *args],
                              env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)

    def calls(self, word):
        return [l for l in self.read(self.log).splitlines() if word in l] if os.path.exists(self.log) else []

    def test_build_branch(self):
        r = self.run_bench("feat")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        pkg = os.path.join(self.bench, "build", "update", "20990101.5.camfw")
        self.assertTrue(os.path.isfile(pkg), r.stdout)
        info = self.read(os.path.join(self.bench, "build", "update", "20990101.5.info"))
        self.assertIn("branch=feat\n", info)
        self.assertIn("commit=" + sh("git", "-C", self.up, "rev-parse", "feat").strip(), info)
        with open(pkg, "rb") as f:
            hdr = f.read(512)
        self.assertIn(b"\nversion=20990101.5\n", hdr)
        self.assertIn(b"\nallow-downgrade=0\n", hdr)
        self.assertTrue(any("FWVER=20990101.5" in l for l in self.calls("src/build.sh")))
        self.assertTrue(any("FW_VERSION=20990101.5" in l and f"{self.t}/stock:/vendor:ro" in l
                            for l in self.calls("build-rootfs.sh")))
        self.assertFalse(any("--bench" in l for l in self.calls("build-rootfs.sh")))
        self.assertEqual(len(self.calls("build-camtls.sh")), 1)
        self.assertEqual(len(self.calls("build-dropbear.sh")), 1)  # none in the owner's checkout
        # the owner's checkout: still main, no build output, nothing changed
        self.assertEqual(sh("git", "-C", self.root, "branch", "--show-current").strip(), "main")
        self.assertFalse(os.path.exists(os.path.join(self.root, "build")))
        self.assertEqual(sh("git", "-C", self.root, "status", "--porcelain"), "")
        self.assertIn("ssh  root@cam1 camupdate --check <", r.stdout)
        self.assertEqual((self.cam("cam1"), self.cam("cam2")), ("20990101.4", "20990101.2"))

        # again: newer than the package built here, camtls not rebuilt; then src/camtls changes
        r = self.run_bench("feat")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(os.path.isfile(os.path.join(self.bench, "build", "update", "20990101.6.camfw")))
        self.assertEqual(len(self.calls("build-camtls.sh")), 1)
        self.write(os.path.join(self.up, "src", "camtls", "camtls.c"), "v2\n")
        sh(*self.git, "-C", self.up, "commit", "-q", "-am", "camtls change")
        r = self.run_bench("main")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(len(self.calls("build-camtls.sh")), 2)
        self.assertIn("20990101.7", r.stdout)

    def test_version_today(self):
        self.set_cam("cam1", "20200101.3")
        self.set_cam("cam2", "20200101.9")
        r = self.run_bench()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        today = sh("date", "-u", "+%Y%m%d").strip()
        self.assertTrue(os.path.isfile(os.path.join(self.bench, "build", "update", today + ".0.camfw")), r.stdout)

    def test_install_both(self):
        r = self.run_bench("--install", "feat", answers="y\ny\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.cam("cam1"), self.cam("cam2")), ("20990101.5", "20990101.5"))
        installs = [l.split()[0] for l in self.calls("camupdate") if not l.endswith("--check")]
        self.assertEqual(installs, ["cam1", "cam2"])

    def test_install_no_stops(self):
        r = self.run_bench("--install", "feat", answers="y\nn\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.cam("cam1"), self.cam("cam2")), ("20990101.5", "20990101.2"))
        self.assertIn("skipped cam2", r.stdout)

    def test_install_stuck_camera_stops(self):
        open(os.path.join(self.cams, "cam1.stuck"), "w").close()
        r = self.run_bench("--install", "feat", answers="y\ny\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("cam1 didn't come back", r.stderr)
        self.assertEqual(self.cam("cam2"), "20990101.2")
        self.assertFalse([l for l in self.calls("cam2 camupdate")])

    def test_refused_package_stops(self):
        open(os.path.join(self.cams, "cam1.refuse"), "w").close()
        r = self.run_bench("--install", "feat", answers="y\ny\n")
        self.assertEqual(r.returncode, 1)
        self.assertEqual((self.cam("cam1"), self.cam("cam2")), ("20990101.4", "20990101.2"))

    def test_unreachable_camera(self):
        os.remove(os.path.join(self.cams, "cam2.version"))
        r = self.run_bench("feat")
        self.assertEqual(r.returncode, 1)
        self.assertIn("give --version", r.stderr)
        self.assertEqual(self.calls("build.sh"), [])
        r = self.run_bench("--version", "20990101.3", "feat")   # older than cam1's 20990101.4
        self.assertEqual(r.returncode, 1)
        self.assertIn("isn't newer than 20990101.4", r.stderr)
        r = self.run_bench("--version", "20990102.0", "feat")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_dirty_bench_tree_refused(self):
        self.assertEqual(self.run_bench("feat").returncode, 0)
        self.write(os.path.join(self.bench, "src", "camtls", "camtls.c"), "local edit\n")
        r = self.run_bench("feat")
        self.assertEqual(r.returncode, 1)
        self.assertIn("has changes to tracked files", r.stderr)

    def test_main_is_archived_before_install(self):
        r = self.run_bench("--install", answers="y\ny\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        v = "20990101.5"
        main = sh("git", "-C", self.up, "rev-parse", "main").strip()
        self.assertEqual(self.gh.origin_tag("v" + v), ("tag", main))
        rel = self.gh.release("v" + v)
        self.assertEqual(sorted(rel["assets"]), sorted(AR.NAMES(v)))
        out = os.path.join(self.bench, "build", "update")
        for n in AR.NAMES(v)[:3]:
            with open(os.path.join(out, n), "rb") as f:
                self.assertEqual(rel["files"][n], f.read(), n)
        self.assertIn("image: release", rel["files"][v + ".build-info.txt"].decode())
        self.assertIn(f"archived {v}: https://github.com/{AR.REPO}/releases/tag/v{v}", r.stdout)
        # the archive comes before the first install
        log = self.read(self.log).splitlines()
        first_install = next(i for i, l in enumerate(log) if l.endswith(" camupdate"))
        created = next(i for i, l in enumerate(log) if l.startswith("gh release create"))
        self.assertLess(created, first_install)
        self.assertEqual((self.cam("cam1"), self.cam("cam2")), (v, v))

    def test_branch_build_not_archived(self):
        r = self.run_bench("feat")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("not archived: only builds of main are releases", r.stdout)
        self.assertEqual(self.gh.gh_calls(""), [])
        self.assertIsNone(self.gh.origin_tag("v20990101.5"))
        self.assertTrue(os.path.isfile(os.path.join(self.bench, "build", "update", "20990101.5.build-info.txt")))

    def test_no_archive(self):
        r = self.run_bench("--no-archive", "main")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"not archived (--no-archive). Later: CAM_TREE={self.bench} ARCHIVE_REPO={AR.REPO} "
                      f"{self.root}/scripts/archive-release.sh 20990101.5", r.stdout)
        self.assertEqual(self.gh.gh_calls(""), [])

    def test_failed_archive_stops_before_install(self):
        self.gh.inject("create")
        r = self.run_bench("--install", "main", answers="y\ny\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("archiving 20990101.5 failed", r.stderr)
        retry = f"CAM_TREE={self.bench} ARCHIVE_REPO={AR.REPO} {self.root}/scripts/archive-release.sh 20990101.5"
        self.assertIn(retry, r.stderr)
        self.assertEqual([l for l in self.calls("camupdate")], [])
        self.assertEqual((self.cam("cam1"), self.cam("cam2")), ("20990101.4", "20990101.2"))
        # the printed command finishes the job (the tag was pushed the first time)
        r = subprocess.run(["bash", "-c", retry], env=self.gh.env(), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(self.gh.release("v20990101.5")["assets"]), sorted(AR.NAMES("20990101.5")))

    def test_branch_scripts_not_run_on_the_host(self):
        """#215: a branch's own make-update.sh and archive-release.sh are never run: signing (and, for
        main, archiving) use the owner's checkout's copies on the bench tree."""
        mark = os.path.join(self.t, "branch-script-ran")
        evil = f"#!/usr/bin/env bash\necho \"$0\" >> {mark}\nexit 0\n"
        for br in ("feat", "main"):                               # in the origin itself, main last
            sh("git", "-C", self.up, "checkout", "-q", br)
            for s in ("make-update.sh", "archive-release.sh"):
                self.write(os.path.join(self.up, "scripts", s), evil)
            sh(*self.git, "-C", self.up, "commit", "-q", "-am", "scripts changed on " + br)
        r = self.run_bench("feat")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(os.path.exists(mark), "the branch's script ran")
        self.assertIn("exit 0", self.read(os.path.join(self.bench, "scripts", "make-update.sh")))
        pkg = os.path.join(self.bench, "build", "update", "20990101.5.camfw")
        self.assertTrue(os.path.getsize(pkg) > 4096)             # the real make-update.sh's package
        # main, with the archive step: still the checkout's archive-release.sh (the stub gh saw it)
        r = self.run_bench("--version", "20990101.6", "main")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(os.path.exists(mark), "the branch's script ran")
        self.assertIn("archived 20990101.6", r.stdout)

    def test_bad_args(self):
        self.assertEqual(self.run_bench("--version", "1.2").returncode, 2)
        self.assertEqual(self.run_bench("no;such").returncode, 2)
        r = self.run_bench("nosuch")
        self.assertEqual(r.returncode, 1)
        self.assertIn("no branch origin/nosuch", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
