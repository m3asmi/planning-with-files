"""Linux regression coverage for the fork's upstream hardening pass."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


@unittest.skipUnless(sys.platform == "linux" and shutil.which("sh"), "Linux hardening")
class ForkHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.project = self.root / "project"
        self.project.mkdir()
        self.outside = self.root / "outside"
        self.outside.write_bytes(b"unchanged")
        self.home = self.root / "home"
        self.home.mkdir()
        self.env = dict(os.environ, HOME=str(self.home),
                        XDG_CACHE_HOME=str(self.home / "cache"),
                        PWF_TRUSTED_PYTHON=sys.executable)
        for key in ("PLAN_ID", "PWF_PLAN_ROOT", "PLANNING_DISABLED", "PWF_SESSION_ID"):
            self.env.pop(key, None)

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, script, *args, env=None, cwd=None):
        return subprocess.run(["sh", str(SCRIPTS / script), *args],
                              cwd=cwd or self.project, env=self.env if env is None else env,
                              capture_output=True, timeout=15)

    def test_snapshot_refuses_hardlinks_and_fifo(self):
        probe = (
            "import importlib.util, sys\n"
            "spec = importlib.util.spec_from_file_location('inject', sys.argv[1])\n"
            "module = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(module)\n"
            "assert module.safe_snapshot(sys.argv[2], sys.argv[3], 1024) is None\n"
        )
        path = self.project / "task_plan.md"
        os.link(self.outside, path)
        for kind in ("hardlink", "fifo"):
            with self.subTest(kind=kind):
                if kind == "fifo":
                    path.unlink()
                    os.mkfifo(path)
                result = subprocess.run(
                    [sys.executable, "-I", "-B", "-c", probe,
                     str(SCRIPTS / "inject-plan.py"), str(path), str(self.project)],
                    capture_output=True, timeout=5,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outside.read_bytes(), b"unchanged")

    def test_init_refuses_dangling_symlink(self):
        target = self.root / "missing"
        (self.project / "task_plan.md").symlink_to(target)
        r = self.run_script("init-session.sh")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(target.exists())

    def test_init_refuses_linked_mode_sidecar(self):
        (self.project / ".mode").symlink_to(self.outside)
        r = self.run_script("init-session.sh", "--autonomous")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.outside.read_bytes(), b"unchanged")

    def test_init_and_attest_private(self):
        r = self.run_script("init-session.sh", "--autonomous")
        self.assertEqual(r.returncode, 0, r.stderr)
        for name in ("task_plan.md", "findings.md", "progress.md",
                     ".mode", ".nonce", ".stop_blocks", ".plan-attestation"):
            self.assertEqual((self.project / name).stat().st_mode & 0o777, 0o600, name)
        self.assertEqual((self.project / ".plan-attestation").read_text().strip(),
                         hashlib.sha256((self.project / "task_plan.md").read_bytes()).hexdigest())

    def test_attest_refuses_symlink_destination(self):
        (self.project / "task_plan.md").write_text("# Plan\n")
        (self.project / ".plan-attestation").symlink_to(self.outside)
        r = self.run_script("attest-plan.sh")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.outside.read_bytes(), b"unchanged")

    def test_ledger_refuses_links_and_fifo(self):
        (self.project / "task_plan.md").write_text("# Plan\n")
        path = self.project / "ledger-main.jsonl"
        path.symlink_to(self.outside)
        self.assertNotEqual(self.run_script("ledger-append.sh", "note", "test").returncode, 0)
        path.unlink()
        os.link(self.outside, path)
        self.assertNotEqual(self.run_script("ledger-append.sh", "note", "test").returncode, 0)
        path.unlink()
        os.mkfifo(path)
        self.assertNotEqual(self.run_script("ledger-append.sh", "note", "test").returncode, 0)
        self.assertEqual(self.outside.read_bytes(), b"unchanged")

    def test_ledger_concurrency_and_private_mode(self):
        (self.project / "task_plan.md").write_text("# Plan\n")
        def append(i):
            return self.run_script("ledger-append.sh", "note", str(i), "--agent", "main")
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(append, range(12)))
        self.assertTrue(all(r.returncode == 0 for r in results), results)
        ledger = self.project / "ledger-main.jsonl"
        rows = [json.loads(line) for line in ledger.read_text().splitlines()]
        self.assertEqual([row["tick"] for row in rows], list(range(1, 13)))
        self.assertEqual(ledger.stat().st_mode & 0o777, 0o600)
        self.assertTrue((self.project / ".ledger_lock").is_file())

    def test_failed_named_mode_setup_is_not_published(self):
        self.assertEqual(self.run_script("init-session.sh", "existing").returncode, 0)
        planning = self.project / ".planning"
        pointer = planning / ".active_plan"
        old = pointer.read_bytes()
        old_id = old.decode().strip()
        reject = self.root / "reject-python"
        reject.write_text("#!/bin/sh\nexit 79\n", encoding="utf-8")
        reject.chmod(0o700)
        env = dict(self.env, PWF_TRUSTED_PYTHON=str(reject))
        failed = self.run_script("init-session.sh", "--gated", "new run", env=env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertNotIn(b"PLAN_ID=", failed.stdout)
        self.assertEqual(pointer.read_bytes(), old)
        self.assertEqual([old_id], [p.name for p in planning.iterdir() if p.is_dir()])
        selected = self.run_script("resolve-plan-dir.sh").stdout.decode().strip()
        self.assertEqual(Path(selected).resolve(), planning / old_id)
        result = self.run_script("init-session.sh", "--gated", "new run")
        self.assertEqual(result.returncode, 0, result.stderr)
        plan_id = pointer.read_text().strip()
        self.assertTrue(plan_id.endswith("-new-run"))
        self.assertEqual(len([p for p in planning.iterdir() if p.is_dir()]), 2)
        plan = planning / plan_id
        self.assertEqual((plan / ".mode").read_text().strip(), "autonomous gate")
        self.assertEqual((plan / ".attestation").read_text().strip(),
                         hashlib.sha256((plan / "task_plan.md").read_bytes()).hexdigest())

    def test_failed_named_attestation_preserves_existing_selection(self):
        self.assertEqual(self.run_script("init-session.sh", "existing").returncode, 0)
        planning = self.project / ".planning"
        pointer = planning / ".active_plan"
        old = pointer.read_bytes()
        bundle = self.root / "bundle"
        bundle.mkdir()
        for name in ("init-session.sh", "set-active-plan.sh", "resolve-plan-dir.sh"):
            shutil.copy2(SCRIPTS / name, bundle / name)
        (bundle / "attest-plan.sh").write_text(
            "#!/bin/sh\nprintf 'synthetic attestation failure\\n' >&2\nexit 1\n",
            encoding="utf-8",
        )
        result = subprocess.run(
            ["sh", str(bundle / "init-session.sh"), "--gated", "failed attest"],
            cwd=self.project, env=self.env, capture_output=True, timeout=15,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"synthetic attestation failure", result.stderr)
        self.assertEqual(pointer.read_bytes(), old)
        self.assertEqual([old.decode().strip()],
                         [p.name for p in planning.iterdir() if p.is_dir()])

    def test_named_initializers_never_join_a_concurrent_plan(self):
        def init(_):
            return self.run_script("init-session.sh", "parallel")
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(init, range(2)))
        self.assertTrue(all(p.returncode == 0 for p in results), results)
        plans = sorted((self.project / ".planning").glob("*/task_plan.md"))
        self.assertEqual(len(plans), 2)
        self.assertTrue(plans[1].parent.name.endswith("-parallel-2"))
        self.assertTrue(all((p.parent / "findings.md").is_file() for p in plans))
        self.assertTrue(all((p.parent / "progress.md").is_file() for p in plans))

    def test_mode_and_ledger_accept_logical_project_alias(self):
        alias = self.root / "project-alias"
        alias.symlink_to(self.project, target_is_directory=True)
        def through_alias(script, *args):
            return subprocess.run(
                ["sh", "-c", 'cd "$1" || exit 1; shift; exec sh "$@"', "sh",
                 str(alias), str(SCRIPTS / script), *args],
                cwd=self.root, env=self.env, capture_output=True, timeout=15,
            )
        root = through_alias("init-session.sh", "--autonomous")
        self.assertEqual(root.returncode, 0, root.stderr)
        self.assertEqual((self.project / ".mode").read_text().strip(), "autonomous")
        self.assertTrue((self.project / ".plan-attestation").is_file())
        named = through_alias("init-session.sh", "--gated", "aliased")
        self.assertEqual(named.returncode, 0, named.stderr)
        planning = self.project / ".planning"
        plan_id = (planning / ".active_plan").read_text().strip()
        plan = planning / plan_id
        self.assertTrue((plan / ".attestation").is_file())
        first = through_alias("ledger-append.sh", "note", "logical cwd")
        self.assertEqual(first.returncode, 0, first.stderr)
        env = dict(self.env, PWF_PLAN_ROOT=str(alias), PLAN_ID=plan_id)
        second = self.run_script("ledger-append.sh", "note", "explicit alias", env=env)
        self.assertEqual(second.returncode, 0, second.stderr)
        rows = [json.loads(line) for line in (plan / "ledger-main.jsonl").read_text().splitlines()]
        self.assertEqual([row["tick"] for row in rows], [1, 2])
        self.assertFalse((self.project / "ledger-main.jsonl").exists())

    def test_explicit_python_bin_alias_is_used(self):
        marker = self.root / "python-used"
        wrapper = self.root / "trusted-python"
        wrapper.write_text(
            '#!/bin/sh\nprintf "called\\n" >> "$PWF_TEST_MARKER"\n'
            'exec "$PWF_TEST_PYTHON" "$@"\n', encoding="utf-8",
        )
        wrapper.chmod(0o700)
        env = dict(self.env, PYTHON_BIN=str(wrapper), PWF_TEST_MARKER=str(marker),
                   PWF_TEST_PYTHON=sys.executable)
        env.pop("PWF_TRUSTED_PYTHON", None)
        result = self.run_script("init-session.sh", "--gated", env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(marker.is_file())
        before = marker.read_bytes()
        result = self.run_script("ledger-append.sh", "note", "trusted interpreter", env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertGreater(len(marker.read_bytes()), len(before))
        self.assertTrue((self.project / "ledger-main.jsonl").is_file())

    def test_analytics_template_read_failure_is_retryable(self):
        real_cat = shutil.which("cat")
        self.assertIsNotNone(real_cat)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        shim = bin_dir / "cat"
        shim.write_text(
            '#!/bin/sh\ncase "$1" in *"$PWF_FAIL_TEMPLATE") printf "partial"; exit 1;; esac\n'
            'exec "$PWF_TEST_CAT" "$@"\n', encoding="utf-8",
        )
        shim.chmod(0o700)
        for template, filename in (("analytics_task_plan.md", "task_plan.md"),
                                   ("analytics_findings.md", "findings.md")):
            with self.subTest(template=template):
                cwd = self.root / template
                cwd.mkdir()
                env = dict(self.env, PATH=str(bin_dir) + os.pathsep + self.env["PATH"],
                           PWF_FAIL_TEMPLATE=template, PWF_TEST_CAT=real_cat)
                failed = self.run_script("init-session.sh", "--template", "analytics",
                                         env=env, cwd=cwd)
                self.assertNotEqual(failed.returncode, 0)
                self.assertFalse((cwd / filename).exists())
                retry = self.run_script("init-session.sh", "--template", "analytics", cwd=cwd)
                self.assertEqual(retry.returncode, 0, retry.stderr)
                self.assertEqual((cwd / filename).read_bytes(),
                                 (SCRIPTS.parent / "templates" / template).read_bytes())

    def test_mode_clears_old_markers_before_publication_and_tolerates_unsupported_dir_sync(self):
        # Execute the actual embedded helper, instrumenting only the two
        # syscalls needed to simulate a racing Stop and an unsupported fsync.
        body = (SCRIPTS / "init-session.sh").read_text(encoding="utf-8")
        body = body.split("<<'PWF_MODE_PY'\n", 1)[1].split("\nPWF_MODE_PY", 1)[0]
        for name in (".gate_last_complete", ".gate_last_progress", ".gate_last_ledger"):
            (self.project / name).write_text("old\n")
        (self.project / ".stop_blocks").write_text("3\n")
        (self.project / ".mode").write_text("autonomous\n")
        instrumented = """
import errno, os, stat
from pathlib import Path
replace = os.replace
fsync = os.fsync
def checked_replace(src, dst, **kwargs):
    if dst == ".mode":
        assert Path(".stop_blocks").read_text() == "0\\n"
        assert Path(".nonce").is_file()
        assert not any(Path(".").glob(".gate_last_*"))
    return replace(src, dst, **kwargs)
def checked_fsync(fd):
    if stat.S_ISDIR(os.fstat(fd).st_mode):
        raise OSError(errno.EINVAL, "directory sync unsupported")
    return fsync(fd)
os.replace = checked_replace
os.fsync = checked_fsync
""" + body
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-", ".", "gated"],
            input=instrumented.encode(), cwd=self.project, env=self.env,
            capture_output=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"Directory sync unsupported", result.stderr)
        self.assertEqual((self.project / ".mode").read_text(), "autonomous gate\n")

    def test_full_ledger_can_continue_without_losing_ticks_or_counts(self):
        (self.project / "task_plan.md").write_text("# Plan\n")
        ledger = self.project / "ledger-main.jsonl"
        row = b'{"tick":1,"summary":"'
        suffix = b'","event":"note"}\n'
        payload = row + b"x" * (262144 - len(row) - len(suffix)) + suffix
        ledger.write_bytes(payload)
        failed = self.run_script("ledger-append.sh", "note", "next entry")
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn(b"Capacity:", failed.stderr)
        self.assertIn(b"--agent", failed.stderr)
        self.assertEqual(ledger.read_bytes(), payload)
        before = self.run_script("ledger-summary.sh")
        self.assertIn(b"entries: 1", before.stdout)
        result = self.run_script("ledger-append.sh", "note", "next entry", "--agent", "main-part-2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads((self.project / "ledger-main-part-2.jsonl").read_text())["tick"], 2)
        self.assertEqual(ledger.read_bytes(), payload)
        after = self.run_script("ledger-summary.sh")
        self.assertIn(b"entries: 2", after.stdout)

    def test_tick_exhaustion_does_not_append_invalid_successor(self):
        (self.project / "task_plan.md").write_text("# Plan\n")
        ledger = self.project / "ledger-main.jsonl"
        payload = b'{"tick":9223372036854775806}\n'
        ledger.write_bytes(payload)
        result = self.run_script("ledger-append.sh", "note", "cannot append")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"tick range exhausted", result.stderr)
        self.assertEqual(ledger.read_bytes(), payload)

    def test_portable_fallback_propagates_lock_and_write_failure(self):
        # Exercise the real Windows/MSYS fallback on Linux without changing
        # the platform guard in production or waiting on a five-second lock.
        script = (SCRIPTS / "ledger-append.sh").read_text(encoding="utf-8")
        tail = script[script.index('TS="$(iso_utc)"'):]
        prefix = """
set -u
PLAN_DIR=.
AGENT=main
EVENT=note
SUMMARY=example
PHASE=""
FILES_CSV=""
LEDGER_FILE=ledger-main.jsonl
LOCK_FILE=.ledger_lock
iso_utc() { printf '2026-01-01T00:00:00Z'; }
json_escape() { printf '%s' "$1"; }
max_tick_in_dir() { printf '0'; }
flock() { return "$PWF_TEST_FLOCK_RC"; }
"""
        env = dict(self.env, PWF_TEST_FLOCK_RC="1")
        def fallback(env):
            return subprocess.run(
                ["sh", "-c", prefix + tail], cwd=self.project, env=env,
                capture_output=True, timeout=5,
            )
        path = self.project / "ledger-main.jsonl"
        result = fallback(env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Could not acquire lock or append", result.stderr)
        self.assertFalse(path.exists())
        self.assertNotIn(b"[ledger] tick", result.stdout)
        path.mkdir()
        result = fallback(dict(env, PWF_TEST_FLOCK_RC="0"))
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"[ledger] tick", result.stdout)
        path.rmdir()
        result = fallback(dict(env, PWF_TEST_FLOCK_RC="0"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(path.read_text())["tick"], 1)

    def test_ledger_refuses_ambiguous_plan(self):
        for name in ("a", "b"):
            plan = self.project / ".planning" / name
            plan.mkdir(parents=True)
            (plan / "task_plan.md").write_text("# Plan\n")
        r = self.run_script("ledger-append.sh", "note", "test")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.project / "ledger-main.jsonl").exists())


if __name__ == "__main__":
    unittest.main()
