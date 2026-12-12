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
    if has_link_component(path) or not path.is_dir():
        fail(f"unsafe directory: {path}")
    if os.name != "nt" and path.stat().st_mode & 0o022:
        fail(f"directory allows group or other writes: {path}", "NeedsClarification")


def has_link_component(path):
    if ".." in path.parts:
        return True
    for component in (path, *path.parents):
        if component.is_symlink() or (hasattr(component, "is_junction") and component.is_junction()):
            return True
    return False


def git_value(repo, *args):
    try:
        return subprocess.run(["git", "-C", str(repo), *args], text=True,
                              capture_output=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        fail(f"Git provenance unavailable in {repo}", "NeedsClarification")


def committed_bytes(repo, relative):
    try:
        return subprocess.run(["git", "-C", str(repo), "show", f"HEAD:{relative}"],
                              capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        fail(f"committed source unavailable in {repo}", "NeedsClarification")


def matches_committed(worktree, committed):
    # Windows checkout may convert LF in a Git blob to CRLF in the worktree.
    return worktree == committed or worktree.replace(b"\r\n", b"\n") == committed


def verify_registration(repo, level0_root, obj):
    if level0_root is None or not level0_root.is_absolute() or has_link_component(level0_root):
        fail("trusted Level-0 root must be supplied separately", "NeedsClarification")
    safe_directory(level0_root)
    relative = Path("scripts/config/agentic-workspace-fleet.json")
    registry = level0_root / relative
    if has_link_component(registry):
        fail("Level-0 registry path traverses a symlink", "NeedsClarification")
    registry_bytes = safe_file(registry)
    if registry_bytes is None:
        fail("Level-0 repository registry missing", "NeedsClarification")
    try:
        entries = json.loads(registry_bytes)["targets"]
    except (ValueError, KeyError, TypeError):
        fail("invalid Level-0 repository registry", "NeedsClarification")
    if not isinstance(entries, list):
        fail("invalid Level-0 repository registry", "NeedsClarification")
    if not matches_committed(registry_bytes, committed_bytes(level0_root, relative.as_posix())):
        fail("Level-0 registry has uncommitted changes", "NeedsClarification")
    matching = []
    for row in entries:
        if not isinstance(row, dict) or row.get("active") is not True or row.get("level") != obj["level"]:
            continue
        path = row.get("path")
        if not isinstance(path, str) or Path(path).is_absolute() or ".." in Path(path).parts:
            continue
        suffix = Path(path).parts
        if len(suffix) <= len(repo.parts) and tuple(p.casefold() for p in repo.parts[-len(suffix):]) == tuple(p.casefold() for p in suffix):
            matching.append(row)
    if len(matching) != 1:
        fail("repository level or path is not uniquely registered", "NeedsClarification")
    row = matching[0]
    if git_value(repo, "remote", "get-url", "origin") != row.get("remote"):
        fail("repository origin differs from Level-0 registry", "NeedsClarification")
    if obj["repositoryMode"] == "ExternalRegistered":
        kind = obj.get("externalKind")
        if kind not in ("Fork", "Manual"):
            fail("external repository kind missing", "NeedsClarification")
        if kind == "Fork":
            upstream = obj.get("upstreamUrl")
            if not isinstance(upstream, str) or not upstream or git_value(repo, "remote", "get-url", "upstream") != upstream:
                fail("fork upstream differs from approved context", "NeedsClarification")
    parent_path = Path(obj["parent"]["path"])
    if obj["level"] == 1:
        if parent_path != level0_root / ROOT:
            fail("Level-1 parent must be selected Level-0 constitution", "NeedsClarification")
    else:
        parent_rel = str(Path(row["path"]).parent)
        parent_rows = [item for item in entries if isinstance(item, dict) and item.get("path") == parent_rel
                       and item.get("level") == 1 and item.get("active") is True]
        if len(parent_rows) != 1 or parent_path != repo.parent / ROOT:
            fail("Level-2 parent is not its registered Level-1 repository", "NeedsClarification")
        if git_value(parent_path.parent, "remote", "get-url", "origin") != parent_rows[0].get("remote"):
            fail("Level-1 parent origin differs from registry", "NeedsClarification")
    return {"registryPath": str(registry), "registryCommit": git_value(level0_root, "rev-parse", "HEAD"),
            "registrySha256": digest(registry_bytes), "repositoryId": row.get("id"),
            "registeredRowSha256": digest(json.dumps(row, sort_keys=True, separators=(",", ":")).encode())}


def context_from(path, repo, level0_root):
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
            tracked = subprocess.run(["git", "-C", str(parent_path.parent), "show",
                                      f"{parent['commit']}:constitution.md"],
                                     capture_output=True, check=True).stdout
        except (OSError, subprocess.CalledProcessError):
            fail("parent commit is not available in its repository")
        if head != parent["commit"] or not matches_committed(parent_bytes, tracked):
            fail("parent HEAD or committed bytes do not match binding")
        obj["verifiedRegistration"] = verify_registration(repo, level0_root, obj)
    elif obj.get("parent"):
        fail("level 0 cannot declare a parent")
    if obj["level"] == 2:
        facts = obj.get("projectFacts")
        needed = ("runtime", "build", "test", "documentationAndA11y", "security", "agentSurfaces")
        if not isinstance(facts, dict) or any(not isinstance(facts.get(k), str) or not facts[k].strip() for k in needed):
            fail("level 2 project facts incomplete", "NeedsClarification")
    obj["_contextSha256"] = digest(data)
    return obj


def validate_candidate(data, ctx):
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        fail("candidate is not UTF-8")
    if len(data) > 1024 * 1024 or "\x00" in text or MARKER in text:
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
    active_text = re.sub(r"(?s)<!--.*?-->", "", text)
    active_text = re.sub(r"(?ms)^```.*?^```\s*$", "", active_text)
    active_lines = {line.strip() for line in active_text.splitlines()}
    if ctx["level"] > 0:
        try:
            parent_text = safe_file(Path(ctx["parent"]["path"])).decode("utf-8")
        except UnicodeError:
            fail("parent is not UTF-8")
        required = [line.strip() for line in parent_text.splitlines()
                    if re.search(r"\bMUST\b", line)]
        missing = [line for line in required if line not in active_lines]
        if missing:
            fail("candidate omits inherited MUST rules", "NeedsClarification")
    for addendum in ctx.get("addenda", []):
        if any(line not in active_lines for line in addendum["mustRules"]):
            fail(f"candidate omits MUST rules from {addendum['presetId']}", "NeedsClarification")
    return tuple(int(x) for x in match.groups()[:3])


def marker(ctx):
    parent = ctx.get("parent")
    registration = ctx.get("verifiedRegistration")
    binding = {"schemaVersion": "1.0", "level": ctx["level"], "repositoryMode": ctx["repositoryMode"],
               "parent": {"sha256": parent["sha256"], "commit": parent["commit"]} if parent else None,
               "projectName": ctx["projectName"],
               "registration": {"repositoryId": registration["repositoryId"],
                                "registeredRowSha256": registration["registeredRowSha256"]} if registration else None,
               "addenda": [{"presetId": entry["presetId"], "sha256": entry["sha256"]}
                           for entry in ctx.get("addenda", [])]}
    return (MARKER + json.dumps(binding, sort_keys=True, separators=(",", ":")) + " -->\n").encode()


def pair(repo):
    for folder in (repo, repo / ".specify", repo / ".specify/memory"):
        safe_directory(folder)
    return safe_file(repo / ROOT), safe_file(repo / MIRROR)


def installed_addenda(repo):
    base = repo / ".specify/presets"
    if not base.exists():
        if base.is_symlink() or (hasattr(base, "is_junction") and base.is_junction()):
            fail("unsafe preset directory")
        return []
    safe_directory(base)
    found = []
    for item in sorted(base.iterdir()):
        if item.is_symlink():
            fail("symlink preset directory")
        if item.is_dir():
            manifest = safe_file(item / "preset.yml")
            if not manifest:
                continue
            try:
                manifest_text = manifest.decode("utf-8")
            except UnicodeError:
                fail("installed preset manifest is not UTF-8")
            for block in re.split(r"(?m)^    - type:", manifest_text)[1:]:
                if not re.search(r'(?m)^\s+name: "?constitution-template"?\s*$', block):
                    continue
                match = re.search(r'(?m)^\s+file: "([^"]+)"\s*$', block)
                if not match:
                    fail("constitution addendum path missing")
                relative = Path(match.group(1))
                payload_path = item / relative
                if relative.is_absolute() or ".." in relative.parts or has_link_component(payload_path):
                    fail("unsafe constitution addendum path")
                payload = safe_file(payload_path)
                if payload is None:
                    fail("constitution addendum missing")
                try:
                    normative = [line.strip() for line in payload.decode("utf-8").splitlines()
                                 if re.search(r"\bMUST\b", line)]
                except UnicodeError:
                    fail("constitution addendum is not UTF-8")
                found.append({"presetId": item.name, "sha256": digest(payload), "mustRules": normative})
    return found


def apply_pair(repo, data, current, preflight=None):
    lock = repo / ".specify/.constitution-governance.lock"
    if lock.exists() or lock.is_symlink():
        fail("prior or concurrent operation requires inspection", "NeedsClarification")
    try:
        lock.mkdir(mode=0o700)
    except FileExistsError:
        fail("concurrent operation", "NeedsClarification")
    staged = []
    replaced = []
    cleanup_lock = True
    try:
        observed = pair(repo)
        if observed != current:
            fail("files changed after preview")
        if preflight:
            preflight()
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
            if preflight:
                preflight()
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
        try:
            for i in reversed(replaced):
                target = repo / (ROOT, MIRROR)[i]
                if current[i] is None:
                    target.unlink(missing_ok=True)
                else:
                    os.replace(lock / f"backup-{i}", target)
        except Exception:
            cleanup_lock = False
            raise
        raise
    finally:
        for staged_file in staged:
            staged_file.unlink(missing_ok=True)
        if cleanup_lock:
            shutil.rmtree(lock)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("create", "review", "update", "status"))
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--context", required=True, type=Path)
    parser.add_argument("--level0-root", type=Path,
                        help="Operator-selected trusted Level-0 source checkout, required for levels 1 and 2")
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--approved-sha256")
    parser.add_argument("--approved-preview-sha256")
    parser.add_argument("--expected-sha256")
    args = parser.parse_args()
    result = {"schemaVersion": "1.0", "operation": args.operation.title(), "result": "Blocked",
              "changedPaths": [], "plannedPaths": [], "issues": []}
    try:
        if not args.repo.is_absolute() or has_link_component(args.repo):
            fail("absolute, non-symlink repository path required")
        repo = args.repo
        ctx = context_from(args.context, repo, args.level0_root)
        result.update(level=ctx["level"], repositoryMode=ctx["repositoryMode"], parent=ctx.get("parent"),
                      registration=ctx.get("verifiedRegistration"), contextSha256=ctx["_contextSha256"])
        root, memory = pair(repo)
        result["rootSha256"] = digest(root) if root is not None else None
        result["memorySha256"] = digest(memory) if memory is not None else None
        ctx["addenda"] = installed_addenda(repo)
        result["installedAddenda"] = [{"presetId": entry["presetId"], "sha256": entry["sha256"]}
                                      for entry in ctx["addenda"]]
        charter = repo / ".specify/charter"
        if (charter.exists() or charter.is_symlink()) and args.operation in ("create", "update"):
            fail("active Charter writer detected", "NeedsClarification")
        if args.operation == "create" and (root is not None or memory is not None):
            fail("constitution already exists; use review or update")
        if args.operation != "create" and (root is None or memory is None):
            fail("constitution pair incomplete", "NeedsClarification")
        if root is not None:
            if root != memory:
                fail("constitution mirrors differ", "NeedsClarification")
            if not root.endswith(marker(ctx)):
                fail("constitution provenance missing or drifted", "NeedsClarification")
            validate_candidate(root[:-len(marker(ctx))], ctx)
        if args.operation in ("create", "update"):
            if not args.candidate:
                fail("candidate required")
            candidate = safe_file(args.candidate)
            if candidate is None:
                fail("candidate missing")
            new_version = validate_candidate(candidate, ctx)
            if args.operation == "update":
                old_version = validate_candidate(root[:-len(marker(ctx))], ctx)
                if new_version <= old_version:
                    fail("version must increase")
            result["candidateSha256"] = digest(candidate)
            result["approvalSha256"] = digest((ctx["_contextSha256"] + digest(candidate) +
                                                digest(marker(ctx))).encode("ascii"))
            result["plannedPaths"] = [str(ROOT), str(MIRROR)]
            if args.apply:
                if not SHA.fullmatch(args.approved_sha256 or "") or args.approved_sha256 != digest(candidate):
                    fail("approved candidate hash mismatch")
                if args.approved_preview_sha256 != result["approvalSha256"]:
                    fail("approved preview binding mismatch")
                if args.operation == "update" and args.expected_sha256 != digest(root):
                    fail("current constitution hash mismatch")
                if ctx["level"] > 0 and digest(safe_file(Path(ctx["parent"]["path"]))) != ctx["parent"]["sha256"]:
                    fail("parent changed before apply")
                payload = candidate.rstrip(b"\n") + b"\n\n" + marker(ctx)
                def preflight():
                    observed = context_from(args.context, repo, args.level0_root)
                    if observed != {key: value for key, value in ctx.items() if key != "addenda"}:
                        fail("context or registration changed during apply")
                    if installed_addenda(repo) != ctx["addenda"]:
                        fail("installed addenda changed during apply")
                apply_pair(repo, payload, (root, memory), preflight)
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
