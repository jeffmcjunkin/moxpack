#!/usr/bin/env python3
"""Resolve, download, and convert a pinned x64 Windows 11 Insider UUP set.

Uses the public UUP dump JSON API. Payloads are downloaded from Microsoft.
No Windows media, product keys, or temporary download links are committed.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Any
from urllib.parse import urlencode, urlsplit
import xml.etree.ElementTree as ET

API = "https://api.uupdump.net/"
CONVERTER_COMMIT = "dbc65def7a82cd4c4c8b912ac08283d60ecb483b"
CONVERTER_SHA256 = "fde98886a8d0c15de9c685a3b5bd19e66ddbbcde9fda634c7af1aa0720c2b9fc"
CONVERTER_URL = (
    "https://git.uupdump.net/uup-dump/converter/raw/commit/"
    + CONVERTER_COMMIT + "/convert.sh"
)
UUID = re.compile(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}(?:_rev\.\d+)?$")
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.() -]*$")
BUILD = re.compile(r"^\d{5,6}\.\d+$")
HASH = re.compile(r"^[0-9a-f]{64}$")


class MediaError(RuntimeError):
    pass


def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
    """Never invoke a shell: downloaded metadata is data, not command text."""
    try:
        return subprocess.run(command, check=True, **kwargs)
    except FileNotFoundError as exc:
        raise MediaError("Required command is missing: " + command[0]) from exc
    except subprocess.CalledProcessError as exc:
        raise MediaError("Command failed (exit %s): %s" % (exc.returncode, command[0])) from exc


def api(endpoint: str, **params: Any) -> dict[str, Any]:
    url = API + endpoint + "?" + urlencode(params)
    response = run([
        "curl", "--fail", "--silent", "--show-error", "--location",
        "--proto", "=https", "--proto-redir", "=https",
        "--connect-timeout", "20", "--max-time", "180",
        "--retry", "3", "--retry-delay", "3", url,
    ], stdout=subprocess.PIPE)
    try:
        result = json.loads(response.stdout)["response"]
    except (ValueError, KeyError, TypeError) as exc:
        raise MediaError("UUP dump returned an invalid API response") from exc
    if not isinstance(result, dict):
        raise MediaError("UUP dump returned a non-object response")
    if result.get("error"):
        raise MediaError("UUP dump API error: " + str(result["error"]))
    return result


def build_key(value: str) -> tuple[int, ...]:
    if not BUILD.fullmatch(value):
        raise MediaError("Invalid Windows build: " + value)
    return tuple(int(part) for part in value.split("."))


def candidates(response: dict[str, Any]) -> list[dict[str, Any]]:
    """Highest version wins; indexing date is not release/version order.

    The API sometimes represents its sparse list as a JSON object. Feature
    Updates can include complete media plus a newer CU, so retain them. Exclude
    standalone .NET/LCU/OOBE titles and all other architectures.
    """
    builds = response.get("builds", [])
    if isinstance(builds, dict):
        builds = list(builds.values())
    accepted = []
    for item in builds:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title", ""))
        if item.get("arch") != "amd64" or not title.startswith("Windows 11 Insider Preview"):
            continue
        if not BUILD.fullmatch(str(item.get("build", ""))) or not UUID.fullmatch(str(item.get("uuid", ""))):
            continue
        accepted.append(item)
    return sorted(accepted, key=lambda x: (build_key(x["build"]), int(x.get("created", 0))), reverse=True)


def file_manifest(files: Any) -> list[dict[str, Any]]:
    if not isinstance(files, dict) or not files:
        raise MediaError("UUP set has no files")
    result = []
    seen = set()
    for name, props in sorted(files.items()):
        if not SAFE_NAME.fullmatch(name) or name in (".", ".."):
            raise MediaError("Unsafe UUP filename: " + repr(name))
        if name.lower() in seen:
            raise MediaError("Case-insensitive filename collision: " + name)
        seen.add(name.lower())
        sha256 = str(props.get("sha256", "")).lower()
        if not HASH.fullmatch(sha256):
            raise MediaError("UUP metadata has no SHA256 for " + name)
        size = int(props.get("size", 0))
        if size <= 0:
            raise MediaError("Invalid UUP payload size: " + name)
        result.append({"name": name, "size": size, "sha256": sha256})
    return result


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def resolve(output: Path, update_id: str | None = None) -> dict[str, Any]:
    if update_id and not UUID.fullmatch(update_id):
        raise MediaError("--id must be a UUP dump UUID")
    available = candidates(api("listid.php", search="Windows 11 Insider Preview amd64", sortByDate=0))
    if update_id:
        available = [x for x in available if x["uuid"] == update_id]
    if not available:
        raise MediaError("No matching Windows 11 Insider x64 release in UUP dump")
    selected = available[0]
    # Fail if the newest release cannot supply our edition; never silently
    # downgrade to an older working build and label that result 'latest'.
    editions = api("listeditions.php", id=selected["uuid"], lang="en-us")
    if "PROFESSIONAL" not in editions.get("editionList", []):
        raise MediaError("Newest release does not contain the non-evaluation PROFESSIONAL edition")
    detail = api("get.php", id=selected["uuid"], lang="en-us", edition="PROFESSIONAL", noLinks=1)
    if detail.get("arch") != "amd64" or detail.get("build") != selected["build"]:
        raise MediaError("Release metadata disagrees with the UUP file set")
    files = file_manifest(detail.get("files"))
    if not any(f["name"].lower() == "professional_en-us.esd" for f in files):
        raise MediaError("Selected update does not contain complete Professional installation media")
    lock = {
        "schema_version": 1,
        "resolved_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "source": "https://uupdump.net/selectlang.php?id=" + selected["uuid"],
        "api": API,
        "selection": "highest numeric Windows 11 Insider Preview amd64 build",
        "update_id": selected["uuid"],
        "title": selected["title"],
        "build": selected["build"],
        "arch": "amd64", "language": "en-us", "edition": "PROFESSIONAL",
        "files": files,
        "converter": {"url": CONVERTER_URL, "commit": CONVERTER_COMMIT, "sha256": CONVERTER_SHA256},
        "cumulative_updates_integrated_by_linux_converter": False,
        "post_install_updates": [f for f in files if f["name"].lower().endswith(".msu")],
    }
    write_json(output, lock)
    return lock


def load_lock(path: Path) -> dict[str, Any]:
    lock = json.loads(path.read_text(encoding="utf-8"))
    if lock.get("schema_version") != 1 or lock.get("arch") != "amd64" or lock.get("edition") != "PROFESSIONAL" or lock.get("language") != "en-us":
        raise MediaError("Unsupported UUP lock schema/architecture/edition/language")
    if not UUID.fullmatch(str(lock.get("update_id", ""))):
        raise MediaError("Invalid locked update UUID")
    build_key(lock["build"])
    validated = file_manifest({f["name"]: f for f in lock["files"]})
    if validated != lock["files"]:
        raise MediaError("Lock contains duplicate or unsorted filenames")
    return lock


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def verify_payload(path: Path, expected: dict[str, Any]) -> bool:
    return path.is_file() and path.stat().st_size == expected["size"] and sha256(path) == expected["sha256"]


def microsoft_payload_url(value: str) -> str:
    """Only Microsoft payload origins from the API are valid for this helper."""
    parts = urlsplit(value)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("https", "http") or parts.username or parts.password or parts.port not in (None, 80, 443):
        raise MediaError("Invalid UUP payload URL")
    if not any(host == suffix or host.endswith("." + suffix) for suffix in ("microsoft.com", "windowsupdate.com")):
        raise MediaError("UUP payload origin is not Microsoft: " + host)
    return value


def download(lock: dict[str, Any], directory: Path, jobs: int = 4) -> None:
    if jobs < 1 or jobs > 8:
        raise MediaError("Download concurrency must be between 1 and 8")
    directory.mkdir(parents=True, exist_ok=True)
    expected = {f["name"]: f for f in lock["files"]}
    outstanding = [name for name, f in expected.items() if not verify_payload(directory / name, f)]
    if not outstanding:
        print("All %d UUP files already match their SHA256 hashes." % len(expected), file=sys.stderr)
        export_update_bundle(lock, directory)
        return
    live = api("get.php", id=lock["update_id"], lang=lock["language"], edition=lock["edition"], noLinks=0)
    if file_manifest(live.get("files")) != lock["files"]:
        raise MediaError("UUP file set changed since resolution; inspect and explicitly resolve a new lock")
    def fetch(item: tuple[int, str]) -> None:
        index, name = item
        target = directory / name
        partial = directory / (name + ".partial")
        url = microsoft_payload_url(live["files"][name].get("url") or "")
        print("[%d/%d] %s" % (index, len(outstanding), name), file=sys.stderr, flush=True)
        # Some Microsoft delivery URLs are HTTP. We require the SHA256 from
        # the HTTPS UUP API before renaming any download into the payload set.
        run(["curl", "--fail", "--silent", "--show-error", "--location",
             "--proto", "=http,https", "--proto-redir", "=http,https",
             "--connect-timeout", "30", "--retry", "4", "--retry-delay", "3",
             "--output", str(partial), url])
        if not verify_payload(partial, expected[name]):
            raise MediaError("Downloaded size/SHA256 mismatch: " + name)
        partial.replace(target)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for _ in pool.map(fetch, enumerate(outstanding, 1)):
            pass
    export_update_bundle(lock, directory)


def export_update_bundle(lock: dict[str, Any], directory: Path) -> Path:
    """Expose OS MSUs to the shared Windows provisioner, not a second installer."""
    output = directory.parent / "post-install"
    package_dir = output / "packages"
    package_dir.mkdir(parents=True, exist_ok=True)
    packages = []
    for entry in lock["files"]:
        if not entry["name"].lower().endswith(".msu"):
            continue
        match = re.search(r"\b(KB\d+)\b", entry["name"], re.IGNORECASE)
        if not match:
            raise MediaError("Cannot identify KB number for " + entry["name"])
        source = directory / entry["name"]
        target = package_dir / entry["name"]
        if not verify_payload(source, entry):
            raise MediaError("Post-install package has not been downloaded/verified: " + entry["name"])
        if not verify_payload(target, entry):
            if target.exists():
                target.unlink()
            try:
                os.link(source, target)
            except OSError:
                shutil.copyfile(source, target)
        packages.append({"kb": match.group(1).upper(), "path": "packages/" + entry["name"],
                         "sha256": entry["sha256"], "bytes": entry["size"],
                         "source_url": lock["source"], "stage": "final"})
    manifest = {"schema_version": 1, "profile_id": "windows11-insider",
                "expected_build": lock["build"], "minimum_build": lock["build"],
                "windows_update_cutoff": None, "required_kbs": [], "packages": packages}
    write_json(output / "post-install-updates.json", manifest)
    return output


def metadata_image(path: Path) -> dict[str, str]:
    raw = run(["wimlib-imagex", "info", str(path), "--xml"], stdout=subprocess.PIPE).stdout
    try:
        root = ET.fromstring(raw)
        entry = next(x for x in root.findall("IMAGE") if x.attrib.get("INDEX") == "3")
        windows = entry.find("WINDOWS")
        assert windows is not None
        version = windows.find("VERSION")
        assert version is not None
        return {
            "build": str(version.findtext("BUILD")) + "." + str(version.findtext("SPBUILD")),
            "edition": str(windows.findtext("EDITIONID")),
            "architecture": str(windows.findtext("ARCH")),
            "name": str(entry.findtext("NAME")),
        }
    except (ET.ParseError, StopIteration, AssertionError) as exc:
        raise MediaError("Could not read Professional image metadata") from exc


def generated_iso(work: Path) -> Path:
    # Upstream uppercases the entire name, including the .ISO suffix.
    isos = [path for path in work.iterdir() if path.is_file() and path.suffix.lower() == ".iso"]
    if len(isos) != 1:
        raise MediaError("Converter did not produce exactly one ISO")
    return isos[0]


@contextmanager
def conversion_workspace(parent: Path):
    work = Path(tempfile.mkdtemp(prefix="uup-convert-", dir=str(parent)))
    try:
        yield work
    except BaseException:
        print("Conversion workspace retained for diagnosis: " + str(work), file=sys.stderr)
        raise
    else:
        shutil.rmtree(work)


def convert(lock: dict[str, Any], directory: Path, output: Path) -> dict[str, Any]:
    # Python 3.9 can return a relative TemporaryDirectory path. Resolve before
    # setting a subprocess cwd so the converter path remains valid there.
    directory = directory.resolve()
    output = output.resolve()
    required = ["bash", "curl", "aria2c", "cabextract", "wimlib-imagex", "chntpw"]
    missing = [x for x in required if not shutil.which(x)]
    if not (shutil.which("genisoimage") or shutil.which("mkisofs")):
        missing.append("genisoimage or mkisofs")
    if missing:
        raise MediaError("Missing converter dependencies: " + ", ".join(missing) + ". See docs/uup-media.md.")
    for expected in lock["files"]:
        if not verify_payload(directory / expected["name"], expected):
            raise MediaError("Payload missing/corrupt; rerun download: " + expected["name"])
    metadata = metadata_image(directory / "professional_en-us.esd")
    if metadata["architecture"] != "9" or metadata["edition"].lower() != "professional":
        raise MediaError("Metadata image is not x64 Professional")
    if build_key(metadata["build"])[0] != build_key(lock["build"])[0]:
        raise MediaError("Base media and locked target build belong to different build families")
    if output.exists():
        raise MediaError("Refusing to overwrite existing media: " + str(output))
    output.parent.mkdir(parents=True, exist_ok=True)
    # Upstream deletes ISODIR and its output filename. Give it a fresh private
    # workspace so that it cannot remove the caller's existing conversion.
    with conversion_workspace(output.parent) as work:
        converter = work / "convert.sh"
        run(["curl", "--fail", "--silent", "--show-error", "--location",
             "--proto", "=https", "--proto-redir", "=https",
             "--output", str(converter), CONVERTER_URL])
        if sha256(converter) != CONVERTER_SHA256:
            raise MediaError("Pinned UUP converter SHA256 mismatch")
        environment = os.environ.copy()
        # Debian's genisoimage aborts for an install.wim >4 GiB unless this
        # flag is passed. UDF stores the complete size; ISO9660 is only the
        # limited compatibility view. Keep the pinned converter unchanged and
        # scope this compatibility wrapper to its subprocess.
        genisoimage = shutil.which("genisoimage")
        if genisoimage:
            bindir = work / "bin"
            bindir.mkdir()
            wrapper = bindir / "genisoimage"
            wrapper.write_text("#!/bin/sh\nexec " + shlex.quote(genisoimage)
                               + ' -allow-limited-size "$@"\n', encoding="utf-8")
            wrapper.chmod(0o700)
            environment["PATH"] = str(bindir) + os.pathsep + environment.get("PATH", "")
        run(["bash", str(converter), "wim", str(directory.resolve()), "0"], cwd=work, env=environment)
        generated_iso(work).replace(output)
    artifact = {
        "schema_version": 1,
        "source_update_id": lock["update_id"],
        "source_url": lock["source"],
        "target_build": lock["build"],
        "media_build": metadata["build"],
        "edition": "Professional", "source_image_name": metadata["name"],
        "image_name": "Windows 11 Professional",
        "architecture": "amd64", "language": "en-us",
        "iso": str(output.resolve()), "iso_sha256": sha256(output),
        "iso_size": output.stat().st_size,
        "converter_commit": CONVERTER_COMMIT,
        "genisoimage_allow_limited_size": bool(genisoimage),
        "post_install_updates": [dict(f, path=str((directory / f["name"]).resolve()))
                                 for f in lock["files"] if f["name"].lower().endswith(".msu")],
        "note": "Linux/macOS converter does not integrate cumulative updates. Install post_install_updates and verify target_build in the guest.",
    }
    write_json(output.with_suffix(".manifest.json"), artifact)
    return artifact


def existing_iso(iso: Path, output: Path) -> dict[str, Any]:
    """Hash a user-supplied ISO; edition/build remain unverified until install."""
    if not iso.is_file() or iso.suffix.lower() != ".iso":
        raise MediaError("--iso must point to an existing ISO file")
    artifact = {"schema_version": 1, "iso": str(iso.resolve()),
                "iso_sha256": sha256(iso), "iso_size": iso.stat().st_size,
                "origin": "user-supplied", "metadata_verified": False}
    write_json(output, artifact)
    return artifact


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("resolve", help="Pin the newest x64 Insider Professional UUP set")
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--id", help="Use a particular listed Insider UUID instead of latest")
    for command in ("download", "convert"):
        p = sub.add_parser(command)
        p.add_argument("--lock", type=Path, required=True)
        p.add_argument("--directory", type=Path, required=True, help="UUP payload directory")
        if command == "download":
            p.add_argument("--jobs", type=int, default=4, help="Concurrent downloads (1-8, default 4)")
        if command == "convert":
            p.add_argument("--output", type=Path, required=True, help="Destination ISO")
    p = sub.add_parser("existing", help="Record checksum of an existing ISO override")
    p.add_argument("--iso", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "resolve":
            result = resolve(args.output, args.id)
            print(json.dumps({"lock": str(args.output), "build": result["build"],
                              "update_id": result["update_id"], "files": len(result["files"]),
                              "bytes": sum(x["size"] for x in result["files"])}, indent=2))
        elif args.command == "download":
            download(load_lock(args.lock), args.directory, args.jobs)
        elif args.command == "convert":
            print(json.dumps(convert(load_lock(args.lock), args.directory, args.output), indent=2))
        else:
            print(json.dumps(existing_iso(args.iso, args.output), indent=2))
        return 0
    except (MediaError, OSError, ValueError, KeyError) as exc:
        print("uup-media: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
