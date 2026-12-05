"""Witness state transitions use synthetic authenticated-controller responses."""
import json
import os
from pathlib import Path
import subprocess
import sqlite3
import sys
import tempfile
import unittest

WITNESS = Path(__file__).resolve().parents[1] / "checkpoint.py"
REPO = "github.com/example/project"


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Linux non-root witness")
class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state = self.root / "witness"
        self.state.mkdir(mode=0o700)
        self.initial = dict(repo=REPO, id="job", run_id="a" * 64, generation=0, head="b" * 64,
                            previous_head=None, last_action="register", state="draft")

    def tearDown(self):
        self.temp.cleanup()

    def call(self, *args, data=None, ok=True):
        proc = subprocess.run([sys.executable, "-I", "-B", str(WITNESS), "--state-dir", str(self.state),
                               "--repo", REPO, "--id", "job", *args],
                              input=json.dumps(data).encode() if data is not None else b"", capture_output=True, timeout=5)
        self.assertEqual(proc.returncode == 0, ok, proc.stderr.decode())
        return json.loads(proc.stdout) if ok else proc

    def test_monotonic_successor_and_replay(self):
        self.call("enroll", data=self.initial)
        self.call("enroll", data=self.initial, ok=False)
        self.call("reserve", "--action", "approve", "--expect-head", "b" * 64)
        self.call("reserve", "--action", "approve", "--expect-head", "b" * 64, ok=False)
        self.assertEqual(self.call("get")["pending"], "approve")
        new = dict(self.initial, generation=1, head="c" * 64, previous_head="b" * 64, last_action="approve", state="approved")
        for changed in (dict(previous_head="e" * 64), dict(generation=2), dict(run_id="d" * 64), dict(last_action="cancel"), dict(state="completed")):
            self.call("commit", data=dict(new, **changed), ok=False)
        self.assertEqual(self.call("commit", data=new)["generation"], 1)
        self.call("commit", data=new, ok=False)
        self.call("reserve", "--action", "start", "--expect-head", "b" * 64, ok=False)
        self.assertEqual(self.call("reserve", "--action", "start", "--expect-head", "c" * 64)["pending"], "start")

    def test_illegal_transition_and_corrupt_history_refused(self):
        self.call("enroll", data=self.initial)
        self.call("reserve", "--action", "start", "--expect-head", "b" * 64, ok=False)
        self.assertIsNone(self.call("get")["pending"])
        self.call("reserve", "--action", "approve", "--expect-head", "b" * 64)
        new = dict(self.initial, generation=1, head="c" * 64, previous_head="b" * 64,
                   last_action="approve", state="approved")
        self.call("commit", data=new)
        self.assertEqual(self.call("get")["state"], "approved")
        with sqlite3.connect(self.state / "checkpoint.sqlite3") as db:
            db.execute("UPDATE history SET action='start' WHERE generation=1")
        self.call("get", ok=False)
        self.call("reserve", "--action", "start", "--expect-head", "c" * 64, ok=False)

    def test_terminal_witness_refuses_reservations(self):
        self.call("enroll", data=self.initial)
        self.call("reserve", "--action", "cancel", "--expect-head", "b" * 64)
        new = dict(self.initial, generation=1, head="c" * 64, previous_head="b" * 64,
                   last_action="cancel", state="cancelled")
        self.call("commit", data=new)
        self.call("reserve", "--action", "cancel", "--expect-head", "c" * 64, ok=False)
        self.assertEqual(self.call("get")["state"], "cancelled")

    def test_unsafe_database_and_bad_enrollment(self):
        self.call("enroll", data=dict(self.initial, generation=True), ok=False)
        self.call("enroll", data=dict(self.initial, generation=1), ok=False)
        target = self.root / "outside"
        target.write_bytes(b"unchanged")
        (self.state / "checkpoint.sqlite3").symlink_to(target)
        self.call("enroll", data=self.initial, ok=False)
        self.assertEqual(target.read_bytes(), b"unchanged")


class WitnessModelTests(unittest.TestCase):
    def test_seeded_history_model_and_corruption(self):
        import hashlib
        import importlib.util
        import random
        spec = importlib.util.spec_from_file_location("witness_under_test", WITNESS)
        witness = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(witness)
        # Independent, explicit transition oracle. No real state or keys.
        edges = {
            "draft": [("approve", "approved"), ("cancel", "cancelled")],
            "approved": [("start", "executing"), ("cancel", "cancelled")],
            "executing": [("submit", "verifying"), ("block", "blocked"), ("cancel", "cancelled")],
            "verifying": [("verify", "verified"), ("reject", "executing"), ("cancel", "cancelled")],
            "verified": [("complete", "completed"), ("reject", "executing"), ("cancel", "cancelled")],
            "blocked": [("resume", "executing"), ("cancel", "cancelled")],
            "completed": [], "cancelled": [],
        }
        rng = random.Random(9040)
        with sqlite3.connect(":memory:") as db:
            db.row_factory = sqlite3.Row
            db.executescript(witness.SCHEMA)
            for case in range(256):
                job = "case-" + str(case)
                state = "draft"
                actions = ["register"]
                for _ in range(rng.randrange(1, 48)):
                    if not edges[state]:
                        break
                    action, state = rng.choice(edges[state])
                    actions.append(action)
                heads = [hashlib.sha256(f"{job}/{n}".encode()).hexdigest()
                         for n in range(len(actions))]
                db.executemany("INSERT INTO history VALUES (?,?,?,?,?)",
                               [(REPO, job, n, head, action)
                                for n, (head, action) in enumerate(zip(heads, actions))])
                row = dict(repo=REPO, job=job, run_id="a" * 64,
                           generation=len(actions)-1, head=heads[-1], pending=None)
                self.assertEqual(witness.history_state(db, row), state)
                legal = {a for a, _ in edges[state]}
                for action in witness.ACTIONS:
                    if action in legal:
                        self.assertEqual(witness.history_state(db, dict(row, pending=action)), state)
                    else:
                        with self.assertRaises(ValueError):
                            witness.history_state(db, dict(row, pending=action))
                with self.assertRaises(ValueError):
                    witness.history_state(db, dict(row, head="0" * 64))
                n = rng.randrange(len(actions))
                db.execute("UPDATE history SET action='invalid' WHERE repo=? AND job=? AND generation=?",
                           (REPO, job, n))
                with self.assertRaises(ValueError):
                    witness.history_state(db, row)
                db.execute("DELETE FROM history WHERE repo=? AND job=?", (REPO, job))


if __name__ == "__main__":
    unittest.main()
