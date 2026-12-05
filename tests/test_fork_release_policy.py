"""Fork-specific CI and lockfile invariants; not a CVE scanner or trust boundary."""
import base64
import json
from pathlib import Path
import re
import unittest
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = {"tests.yml", "secure-profile.yml"}
ACTIONS = {
    "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
    "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065",
    "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020",
}
LOCKS = (
    ".dsh/packages/dsh-planning-with-files/package-lock.json",
    ".opencode/packages/opencode-planning-with-files/package-lock.json",
    ".pi/skills/planning-with-files/extensions/planning-with-files/package-lock.json",
)


def policy_workflow(doc):
    if set(doc.get("on", {})) - {"push", "pull_request", "workflow_dispatch"}:
        raise ValueError("unexpected workflow trigger")
    if doc.get("permissions") != {"contents": "read"}:
        raise ValueError("workflow token must be read-only")
    for job in doc.get("jobs", {}).values():
        if "uses" in job or "secrets" in job or "environment" in job:
            raise ValueError("reusable workflow, secret forwarding or environment not reviewed")
        if job.get("permissions", {"contents": "read"}) != {"contents": "read"}:
            raise ValueError("job overrides token policy")
        if job.get("runs-on") not in ("ubuntu-latest", "ubuntu-24.04", "ubuntu-22.04",
                                     "windows-latest", "macos-latest", "$"+"{{ matrix.os }}"):
            raise ValueError("unreviewed runner selection")
        if isinstance(job.get("strategy"), dict):
            oses = job["strategy"].get("matrix", {}).get("os", [])
            if not isinstance(oses, list) or set(oses) - {"ubuntu-latest", "windows-latest", "macos-latest"}:
                raise ValueError("unreviewed matrix runner")
        for step in job.get("steps", []):
            if "uses" in step:
                if step["uses"] not in ACTIONS:
                    raise ValueError("action not in reviewed immutable allowlist")
                if step["uses"].startswith("actions/checkout@"):
                    if step.get("with", {}).get("persist-credentials") != "false":
                        raise ValueError("checkout credentials persist")
            if step.get("continue-on-error", "false") != "false":
                raise ValueError("step failure masked")
        if job.get("continue-on-error", "false") != "false":
            raise ValueError("job failure masked")


def verify_lock(data):
    if data.get("lockfileVersion") != 3 or not isinstance(data.get("packages"), dict) or "" not in data["packages"]:
        raise ValueError("unexpected npm lockfile schema")
    for name, package in data["packages"].items():
        if not name:
            continue
        if not isinstance(package, dict) or package.get("link"):
            raise ValueError("unreviewed linked dependency")
        source = urlsplit(package.get("resolved", ""))
        if (source.scheme != "https" or source.netloc != "registry.npmjs.org"
                or not source.path.endswith(".tgz") or source.query or source.fragment):
            raise ValueError("unreviewed dependency origin")
        integrity = package.get("integrity", "")
        if not re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", integrity):
            raise ValueError("missing SHA-512 npm integrity")
        if len(base64.b64decode(integrity[7:], validate=True)) != 64:
            raise ValueError("invalid integrity length")


class ForkReleasePolicyTests(unittest.TestCase):
    def test_workflows_use_reviewed_immutable_actions_and_read_only_tokens(self):
        # The existing upstream test environment installs PyYAML. BaseLoader
        # keeps the YAML 1.1 "on" key and booleans as strings.
        import yaml
        directory = ROOT / ".github/workflows"
        self.assertEqual({p.name for p in directory.iterdir() if p.is_file()}, WORKFLOWS)
        for name in sorted(WORKFLOWS):
            raw = (directory / name).read_text(encoding="utf-8")
            self.assertNotRegex(raw, r"\$\{\{\s*secrets(?:\.|\[)")
            policy_workflow(yaml.load(raw, Loader=yaml.BaseLoader))

    def test_npm_lockfiles_pin_registry_and_integrity(self):
        for path in LOCKS:
            with self.subTest(path=path):
                verify_lock(json.loads((ROOT / path).read_text(encoding="utf-8")))

    def test_policy_rejects_mutated_fixtures(self):
        from copy import deepcopy
        import yaml
        doc = yaml.load((ROOT / ".github/workflows/secure-profile.yml").read_text(encoding="utf-8"),
                        Loader=yaml.BaseLoader)
        for field, value in (("permissions", {"contents": "write"}), ("on", {"pull_request_target": {}})):
            with self.assertRaises(ValueError):
                policy_workflow(dict(doc, **{field: value}))
        bad = deepcopy(doc)
        bad["jobs"]["secure-profile"]["steps"][0]["uses"] = "actions/checkout@v4"
        with self.assertRaises(ValueError):
            policy_workflow(bad)
        bad = deepcopy(doc)
        bad["jobs"]["secure-profile"]["steps"][0]["with"]["persist-credentials"] = "true"
        with self.assertRaises(ValueError):
            policy_workflow(bad)
        bad = deepcopy(doc)
        bad["jobs"]["secure-profile"]["runs-on"] = "self-hosted"
        with self.assertRaises(ValueError):
            policy_workflow(bad)
        lock = json.loads((ROOT / LOCKS[0]).read_text(encoding="utf-8"))
        name = next(k for k in lock["packages"] if k)
        for field, value in (("integrity", ""), ("resolved", "https://example.invalid/a.tgz"), ("link", True)):
            bad = deepcopy(lock)
            bad["packages"][name][field] = value
            with self.assertRaises(ValueError):
                verify_lock(bad)


if __name__ == "__main__":
    unittest.main()
