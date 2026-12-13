#!/usr/bin/env python3
"""Build a source SBOM from the exact committed preset tree."""
import datetime as dt
import hashlib
import json
import os
import stat
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.1.1"


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True,
                          capture_output=True).stdout


def main():
    if len(sys.argv) != 1:
        raise SystemExit("usage: build_release_evidence.py")
    commit = git("rev-parse", "HEAD").decode().strip()
    tag = git("describe", "--tags", "--exact-match").decode().strip()
    if os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("GITHUB_REF") != f"refs/tags/v{VERSION}":
        raise SystemExit("release trigger must be the exact v0.1.1 tag")
    if tag != f"v{VERSION}" or git("rev-parse", f"{tag}^{{commit}}").decode().strip() != commit:
        raise SystemExit("HEAD must be the immutable v0.1.1 tag")
    created = dt.datetime.fromtimestamp(int(git("show", "-s", "--format=%ct", "HEAD")),
                                        dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    paths = [p.decode() for p in git("ls-files", "-z").split(b"\0") if p]
    files = []
    relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Package",
                      "relationshipType": "DESCRIBES"}]
    for index, name in enumerate(paths):
        content = git("show", f"HEAD:{name}")
        file_id = f"SPDXRef-File-{index + 1}"
        files.append({"fileName": f"./{name}", "SPDXID": file_id,
                      "checksums": [{"algorithm": "SHA256", "checksumValue": hashlib.sha256(content).hexdigest()}],
                      "licenseConcluded": "NOASSERTION", "copyrightText": "NOASSERTION"})
        relationships.append({"spdxElementId": "SPDXRef-Package", "relatedSpdxElement": file_id,
                              "relationshipType": "CONTAINS"})
    document = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
                "name": f"constitution-governance-v{VERSION}",
                "documentNamespace": f"https://github.com/hindermath/spec-kit-preset-constitution-governance/releases/tag/{tag}#commit-{commit}",
                "creationInfo": {"created": created, "creators": ["Tool: build_release_evidence.py-v1"]},
                "packages": [{"name": "constitution-governance", "SPDXID": "SPDXRef-Package",
                              "versionInfo": VERSION, "downloadLocation": "NOASSERTION",
                              "filesAnalyzed": True, "licenseConcluded": "MIT", "licenseDeclared": "MIT",
                              "copyrightText": "NOASSERTION"}],
                "files": files, "relationships": relationships}
    destination = ROOT / "dist/constitution-governance-v0.1.1.spdx.json"
    for component in (destination, *destination.parents):
        if not component.exists() and not component.is_symlink():
            continue
        attributes = getattr(component.lstat(), "st_file_attributes", 0)
        if (component.is_symlink() or
                (hasattr(component, "is_junction") and component.is_junction()) or
                attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
            raise SystemExit("unsafe release destination")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not destination.parent.is_dir() or destination.exists():
        raise SystemExit("release destination is not an empty regular directory")
    destination.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"SPDX files: {len(files)} at {commit}")


if __name__ == "__main__":
    main()
