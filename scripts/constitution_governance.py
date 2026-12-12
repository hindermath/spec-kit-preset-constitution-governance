#!/usr/bin/env python3
"""Bounded constitution pair lifecycle. Python stdlib is the shared platform engine."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = Path("constitution.md")
MIRROR = Path(".specify/memory/constitution.md")
MARKER = "<!-- constitution-governance: "
SHA = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
VERSION = re.compile(r"\*\*Version\*\*: ([0-9]+)\.([0-9]+)\.([0-9]+) \| \*\*Ratified\*\*: (\d{4}-\d{2}-\d{2}) \| \*\*Last Amended\*\*: (\d{4}-\d{2}-\d{2})")


class Rejected(Exception):
    def __init__(self, result, reason):
        super().__init__(reason)
        self.result = result


def fail(reason, result="Blocked"):
    raise Rejected(result, reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def safe_file(path):
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(mode):
        fail(f"not a regular file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode) or opened.st_ino != path.lstat().st_ino:
                fail(f"file replaced while reading: {path}")
            return stream.read()
    except OSError:
        fail(f"unsafe file: {path}")


def safe_directory(path):
    if path.is_symlink() or not path.is_dir():
        fail(f"unsafe directory: {path}")


def has_link_component(path):
    if ".." in path.parts:
        return True
    for component in (path, *path.parents):
        if component.is_symlink() or (hasattr(component, "is_junction") and component.is_junction()):
            return True
    return False


def context_from(path):
    data = safe_file(path)
    if data is None:
        fail("context file missing")
    try:
        obj = json.loads(data)
    except (UnicodeError, json.JSONDecodeError):
        fail("context is not UTF-8 JSON")
    if not isinstance(obj, dict):
        fail("context must be a JSON object", "NeedsClarification")
    if obj.get("schemaVersion") != "1.0" or obj.get("level") not in (0, 1, 2):
        fail("invalid context schema or level", "NeedsClarification")
    if obj.get("repositoryMode") not in ("ManagedHierarchy", "ExternalRegistered"):
        fail("repository mode missing", "NeedsClarification")
    for key in ("projectName", "purpose", "audience", "ratified"):
        if not isinstance(obj.get(key), str) or not obj[key].strip():
            fail(f"context field missing: {key}", "NeedsClarification")
    try:
        dt.date.fromisoformat(obj["ratified"])
    except ValueError:
        fail("invalid ratification date")
    if obj["level"] > 0:
        parent = obj.get("parent")
        if not isinstance(parent, dict):
            fail("parent binding missing", "NeedsClarification")
        if not isinstance(parent.get("path"), str) or not Path(parent["path"]).is_absolute():
            fail("absolute parent path required", "NeedsClarification")
        if not SHA.fullmatch(str(parent.get("sha256", ""))) or not COMMIT.fullmatch(str(parent.get("commit", ""))):
            fail("parent hash and commit required", "NeedsClarification")
        parent_path = Path(parent["path"])
        if parent_path.name != "constitution.md" or has_link_component(parent_path):
            fail("parent path traverses a symlink")
        parent_bytes = safe_file(parent_path)
        if parent_bytes is None or digest(parent_bytes) != parent["sha256"]:
            fail("parent bytes do not match bound hash")
        try:
            head = subprocess.run(["git", "-C", str(parent_path.parent), "rev-parse", "HEAD"],
                                  text=True, capture_output=True, check=True).stdout.strip()
            committed_blob = subprocess.run(["git", "-C", str(parent_path.parent), "rev-parse",
                                             f"{parent['commit']}:constitution.md"],
                                            text=True, capture_output=True, check=True).stdout.strip()
            worktree_blob = subprocess.run(["git", "-C", str(parent_path.parent), "hash-object",
                                            "--path=constitution.md", "constitution.md"],
                                           text=True, capture_output=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            fail("parent commit is not available in its repository")
        if head != parent["commit"] or committed_blob != worktree_blob:
            fail("parent HEAD or committed bytes do not match binding")
    elif obj.get("parent"):
        fail("level 0 cannot declare a parent")
    if obj["level"] == 2:
        facts = obj.get("projectFacts")
        needed = ("runtime", "build", "test", "documentationAndA11y", "security", "agentSurfaces")
        if not isinstance(facts, dict) or any(not isinstance(facts.get(k), str) or not facts[k].strip() for k in needed):
            fail("level 2 project facts incomplete", "NeedsClarification")
    return obj


def validate_candidate(data, ctx):
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        fail("candidate is not UTF-8")
    if len(data) > 1024 * 1024 or "\x00" in text:
        fail("candidate size or encoding invalid")
    if re.search(r"\[[A-Z][A-Z0-9_]+\]", text):
        fail("unresolved template placeholder")
    if not text.startswith("# ") or "## Governance" not in text or not re.search(r"(?m)^### .+", text):
        fail("constitution sections missing")
    match = VERSION.search(text)
    if not match:
        fail("version or dates missing")
    try:
        dates = [dt.date.fromisoformat(x) for x in match.groups()[3:]]
    except ValueError:
        fail("invalid constitution date")
    if dates[0].isoformat() != ctx["ratified"] or dates[1] < dates[0]:
        fail("constitution dates conflict with context")
    if ctx["level"] > 0:
        try:
            parent_text = safe_file(Path(ctx["parent"]["path"])).decode("utf-8")
        except UnicodeError:
            fail("parent is not UTF-8")
        required = [line.strip() for line in parent_text.splitlines()
                    if re.search(r"\bMUST\b", line)]
        missing = [line for line in required if line not in text]
        if missing:
            fail("candidate omits inherited MUST rules", "NeedsClarification")
    return tuple(int(x) for x in match.groups()[:3])


def marker(ctx):
    binding = {"schemaVersion": "1.0", "level": ctx["level"], "repositoryMode": ctx["repositoryMode"],
               "parent": ctx.get("parent"), "projectName": ctx["projectName"]}
    return (MARKER + json.dumps(binding, sort_keys=True, separators=(",", ":")) + " -->\n").encode()


def pair(repo):
    for folder in (repo, repo / ".specify", repo / ".specify/memory"):
        safe_directory(folder)
    return safe_file(repo / ROOT), safe_file(repo / MIRROR)


def installed_addenda(repo):
    base = repo / ".specify/presets"
    if not base.exists():
        return []
    safe_directory(base)
    found = []
    for item in sorted(base.iterdir()):
        if item.is_symlink():
            fail("symlink preset directory")
        if item.is_dir():
            manifest = safe_file(item / "preset.yml")
            if manifest and b'constitution-template' in manifest:
                found.append(item.name)
    return found


def apply_pair(repo, data, current):
    lock = repo / ".specify/.constitution-governance.lock"
    if lock.exists() or lock.is_symlink():
        fail("prior or concurrent operation requires inspection", "NeedsClarification")
    try:
        lock.mkdir(mode=0o700)
    except FileExistsError:
        fail("concurrent operation", "NeedsClarification")
    staged = []
    replaced = []
    try:
        observed = pair(repo)
        if observed != current:
            fail("files changed after preview")
        for i, relative in enumerate((ROOT, MIRROR)):
            parent = (repo / relative).parent
            safe_directory(parent)
            fd, name = tempfile.mkstemp(prefix=".constitution-governance-", dir=parent)
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            staged.append(Path(name))
        for i, relative in enumerate((ROOT, MIRROR)):
            target = repo / relative
            if current[i] is not None:
                backup = lock / f"backup-{i}"
                backup.write_bytes(current[i])
                os.chmod(backup, 0o600)
            if target.is_symlink() or safe_file(target) != current[i]:
                fail("target changed during apply")
            os.replace(staged[i], target)
            replaced.append(i)
        if pair(repo) != (data, data):
            fail("post-write mirror mismatch")
    except Exception:
        for i in reversed(replaced):
            target = repo / (ROOT, MIRROR)[i]
            if current[i] is None:
                target.unlink(missing_ok=True)
            else:
                os.replace(lock / f"backup-{i}", target)
        raise
    finally:
        for staged_file in staged:
            staged_file.unlink(missing_ok=True)
        shutil.rmtree(lock)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("create", "review", "update", "status"))
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--context", required=True, type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--approved-sha256")
    parser.add_argument("--expected-sha256")
    args = parser.parse_args()
    result = {"schemaVersion": "1.0", "operation": args.operation.title(), "result": "Blocked",
              "changedPaths": [], "plannedPaths": [], "issues": []}
    try:
        if not args.repo.is_absolute() or has_link_component(args.repo):
            fail("absolute, non-symlink repository path required")
        repo = args.repo
        ctx = context_from(args.context)
        result.update(level=ctx["level"], repositoryMode=ctx["repositoryMode"], parent=ctx.get("parent"))
        root, memory = pair(repo)
        result["rootSha256"] = digest(root) if root is not None else None
        result["memorySha256"] = digest(memory) if memory is not None else None
        result["installedAddenda"] = installed_addenda(repo)
        charter = repo / ".specify/charter/config.yml"
        if charter.exists() and args.operation in ("create", "update"):
            fail("active Charter writer detected", "NeedsClarification")
        if args.operation == "create" and (root is not None or memory is not None):
            fail("constitution already exists; use review or update")
        if args.operation != "create" and (root is None or memory is None):
            fail("constitution pair incomplete", "NeedsClarification")
        if root is not None:
            if root != memory:
                fail("constitution mirrors differ", "NeedsClarification")
            validate_candidate(root.split(MARKER.encode())[0], ctx)
            if ctx["level"] and marker(ctx).strip() not in root:
                fail("parent binding missing or drifted", "NeedsClarification")
        if args.operation in ("create", "update"):
            if not args.candidate:
                fail("candidate required")
            candidate = safe_file(args.candidate)
            if candidate is None:
                fail("candidate missing")
            new_version = validate_candidate(candidate, ctx)
            if args.operation == "update":
                old_version = validate_candidate(root.split(MARKER.encode())[0], ctx)
                if new_version <= old_version:
                    fail("version must increase")
            result["candidateSha256"] = digest(candidate)
            result["plannedPaths"] = [str(ROOT), str(MIRROR)]
            if args.apply:
                if not SHA.fullmatch(args.approved_sha256 or "") or args.approved_sha256 != digest(candidate):
                    fail("approved candidate hash mismatch")
                if args.operation == "update" and args.expected_sha256 != digest(root):
                    fail("current constitution hash mismatch")
                if ctx["level"] > 0 and digest(safe_file(Path(ctx["parent"]["path"]))) != ctx["parent"]["sha256"]:
                    fail("parent changed before apply")
                payload = candidate.rstrip(b"\n") + b"\n\n" + marker(ctx)
                apply_pair(repo, payload, (root, memory))
                result["changedPaths"] = result["plannedPaths"]
                result["rootSha256"] = result["memorySha256"] = digest(payload)
        elif args.apply or args.candidate:
            fail("read-only operation accepts neither candidate nor apply")
        result["result"] = "Pass"
    except Rejected as exc:
        result["result"] = exc.result
        result["issues"].append(str(exc))
    except (OSError, ValueError) as exc:
        result["issues"].append(f"I/O or data error: {exc}")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["result"] == "Pass" else 1


if __name__ == "__main__":
    sys.exit(main())
