import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ENGINE = Path(__file__).resolve().parents[1] / "scripts" / "constitution_governance.py"


class ConstitutionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir="/private/tmp" if sys.platform == "darwin" else None)
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
        (self.repo / ".specify" / "memory").mkdir(parents=True)
        self.candidate = Path(self.temp.name) / "candidate.md"
        self.candidate.write_text(
            "# Example Constitution\n\n## Principles\n\n### I. Integrity\n\n"
            "The project MUST validate input because invalid data causes harm.\n\n"
            "## Governance\n\nAmendments require human review.\n\n"
            "**Version**: 0.1.0 | **Ratified**: 2026-12-12 | **Last Amended**: 2026-12-12\n",
            encoding="utf-8",
        )
        self.context = Path(self.temp.name) / "context.json"
        self.context.write_text(json.dumps({
            "schemaVersion": "1.0", "level": 0, "repositoryMode": "ManagedHierarchy",
            "projectName": "Example", "purpose": "Test", "audience": "Developers",
            "ratified": "2026-12-12", "projectFacts": {}
        }), encoding="utf-8")

    def run_engine(self, operation, *extra):
        proc = subprocess.run([sys.executable, str(ENGINE), operation,
            "--repo", str(self.repo), "--context", str(self.context), *extra],
            text=True, capture_output=True)
        if not proc.stdout:
            self.fail(f"validator emitted no JSON: {proc.stderr}")
        return proc, json.loads(proc.stdout)

    def make_parent(self):
        parent_dir = Path(self.temp.name) / "parent-repo"
        parent_dir.mkdir()
        parent = parent_dir / "constitution.md"
        parent.write_bytes(self.candidate.read_bytes())
        subprocess.run(["git", "init", "-q", "-b", "main", str(parent_dir)], check=True)
        subprocess.run(["git", "-C", str(parent_dir), "add", "constitution.md"], check=True)
        subprocess.run(["git", "-C", str(parent_dir), "-c", "user.name=Test",
                        "-c", "user.email=test@example.invalid", "commit", "-qm", "parent"], check=True)
        commit = subprocess.run(["git", "-C", str(parent_dir), "rev-parse", "HEAD"],
                                check=True, text=True, capture_output=True).stdout.strip()
        return parent, commit

    def test_create_preview_is_read_only_then_creates_pair(self):
        args = ("--candidate", str(self.candidate))
        before = sorted(str(p.relative_to(self.repo)) for p in self.repo.rglob("*"))
        p, j = self.run_engine("create", *args)
        self.assertEqual((p.returncode, j["result"]), (0, "Pass"), j)
        self.assertEqual(before, sorted(str(p.relative_to(self.repo)) for p in self.repo.rglob("*")))
        sha = hashlib.sha256(self.candidate.read_bytes()).hexdigest()
        p, j = self.run_engine("create", *args, "--apply", "--approved-sha256", sha)
        self.assertEqual((p.returncode, j["result"]), (0, "Pass"), p.stderr)
        self.assertEqual((self.repo / "constitution.md").read_bytes(),
                         (self.repo / ".specify/memory/constitution.md").read_bytes())
        p, j = self.run_engine("status")
        self.assertEqual((p.returncode, j["result"]), (0, "Pass"), p.stderr)

    def test_existing_one_or_two_files_blocks_create(self):
        (self.repo / "constitution.md").write_bytes(self.candidate.read_bytes())
        p, j = self.run_engine("create", "--candidate", str(self.candidate))
        self.assertEqual(j["result"], "Blocked")
        p, j = self.run_engine("status")
        self.assertEqual(j["result"], "NeedsClarification", j)

    def test_different_mirrors_and_interrupted_operation_are_detected(self):
        (self.repo / "constitution.md").write_bytes(self.candidate.read_bytes())
        (self.repo / ".specify/memory/constitution.md").write_text("different")
        _, j = self.run_engine("review")
        self.assertEqual(j["result"], "NeedsClarification")
        (self.repo / "constitution.md").unlink()
        (self.repo / ".specify/memory/constitution.md").unlink()
        (self.repo / ".specify/.constitution-governance.lock").mkdir()
        sha = hashlib.sha256(self.candidate.read_bytes()).hexdigest()
        _, j = self.run_engine("create", "--candidate", str(self.candidate),
                               "--apply", "--approved-sha256", sha)
        self.assertEqual(j["result"], "NeedsClarification")
        self.assertFalse((self.repo / "constitution.md").exists())

    def test_charter_blocks_create(self):
        (self.repo / ".specify/charter").mkdir()
        (self.repo / ".specify/charter/config.yml").write_text("registry: .charter\n")
        p, j = self.run_engine("create", "--candidate", str(self.candidate))
        self.assertEqual(j["result"], "NeedsClarification")

    def test_hash_and_symlink_are_rejected(self):
        p, j = self.run_engine("create", "--candidate", str(self.candidate),
            "--apply", "--approved-sha256", "0" * 64)
        self.assertEqual(j["result"], "Blocked")
        outside = Path(self.temp.name) / "outside"
        outside.write_text("untouched")
        (self.repo / "constitution.md").symlink_to(outside)
        p, j = self.run_engine("status")
        self.assertEqual(j["result"], "Blocked")
        self.assertEqual(outside.read_text(), "untouched")

    def test_parent_binding_and_update_precondition(self):
        parent, commit = self.make_parent()
        data = json.loads(self.context.read_text())
        data["level"] = 1
        data["parent"] = {"path": str(parent),
            "sha256": hashlib.sha256(parent.read_bytes()).hexdigest(), "commit": commit}
        self.context.write_text(json.dumps(data))
        p, j = self.run_engine("create", "--candidate", str(self.candidate))
        self.assertEqual(j["result"], "Pass", j)
        data["parent"]["sha256"] = "0" * 64
        self.context.write_text(json.dumps(data))
        p, j = self.run_engine("create", "--candidate", str(self.candidate))
        self.assertEqual(j["result"], "Blocked")

    def test_update_requires_old_hash_and_increasing_version(self):
        old = hashlib.sha256(self.candidate.read_bytes()).hexdigest()
        p, j = self.run_engine("create", "--candidate", str(self.candidate),
            "--apply", "--approved-sha256", old)
        self.assertEqual(j["result"], "Pass", p.stderr)
        current = j["rootSha256"]
        self.candidate.write_text(self.candidate.read_text().replace("0.1.0", "0.1.1"))
        new = hashlib.sha256(self.candidate.read_bytes()).hexdigest()
        p, j = self.run_engine("update", "--candidate", str(self.candidate),
            "--apply", "--approved-sha256", new, "--expected-sha256", "0" * 64)
        self.assertEqual(j["result"], "Blocked")
        p, j = self.run_engine("update", "--candidate", str(self.candidate),
            "--apply", "--approved-sha256", new, "--expected-sha256", current)
        self.assertEqual(j["result"], "Pass", p.stderr)

    def test_parent_must_rule_is_inherited(self):
        parent, commit = self.make_parent()
        data = json.loads(self.context.read_text())
        data["level"] = 1
        data["parent"] = {"path": str(parent),
            "sha256": hashlib.sha256(parent.read_bytes()).hexdigest(), "commit": commit}
        self.context.write_text(json.dumps(data))
        self.candidate.write_text(self.candidate.read_text().replace("MUST", "SHOULD"))
        p, j = self.run_engine("create", "--candidate", str(self.candidate))
        self.assertEqual(j["result"], "NeedsClarification", j)

    def test_external_level_two_requires_facts_and_parent(self):
        parent, commit = self.make_parent()
        data = json.loads(self.context.read_text())
        data.update(level=2, repositoryMode="ExternalRegistered", parent={
            "path": str(parent), "sha256": hashlib.sha256(parent.read_bytes()).hexdigest(),
            "commit": commit})
        self.context.write_text(json.dumps(data))
        _, j = self.run_engine("create", "--candidate", str(self.candidate))
        self.assertEqual(j["result"], "NeedsClarification", j)
        data["projectFacts"] = {key: "Explicit project evidence" for key in (
            "runtime", "build", "test", "documentationAndA11y", "security", "agentSurfaces")}
        self.context.write_text(json.dumps(data))
        _, j = self.run_engine("create", "--candidate", str(self.candidate))
        self.assertEqual(j["result"], "Pass", j)

    def test_invalid_context_returns_structured_result(self):
        self.context.write_text("[]")
        _, j = self.run_engine("create", "--candidate", str(self.candidate))
        self.assertEqual(j["result"], "NeedsClarification")

    def test_read_only_modes_leave_repo_and_index_unchanged(self):
        sha = hashlib.sha256(self.candidate.read_bytes()).hexdigest()
        self.run_engine("create", "--candidate", str(self.candidate),
                        "--apply", "--approved-sha256", sha)
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.repo)], check=True)
        before = {str(p.relative_to(self.repo)): p.read_bytes() for p in self.repo.rglob("*") if p.is_file()}
        for operation in ("status", "review"):
            _, j = self.run_engine(operation)
            self.assertEqual(j["result"], "Pass", j)
        after = {str(p.relative_to(self.repo)): p.read_bytes() for p in self.repo.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        index = subprocess.run(["git", "-C", str(self.repo), "diff", "--cached", "--name-only"],
                               check=True, capture_output=True, text=True).stdout
        self.assertEqual(index, "")


if __name__ == "__main__":
    unittest.main()
