#!/usr/bin/env python3
"""Export the selected UUP edition's signed, offline inbox-app composition.

The Microsoft CompDB supplies app selection, dependency order, payload hashes,
and signed license XML. The public UUP API supplies Microsoft download URLs.
All bundle resources remain adjacent to their sparse MSIX bundle.
"""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile

import uup_media as media

NS = {"i": "http://schemas.microsoft.com/embedded/2004/10/ImageUpdate"}
APP_COMPDB = "DesktopTargetCompDB_App_Neutral.xml"
EDITION_COMPDB = "DesktopTargetCompDB_professional_en-us.xml"
COMPDBS = {
    "windows11-insider": (APP_COMPDB, EDITION_COMPDB),
    "server2025": ("ServerTargetCompDB_App_Neutral.xml",
                   "ServerTargetCompDB_ServerStandard_en-us.xml"),
}


def extract_member(cab: Path, member: str) -> bytes:
    if shutil.which("cabextract"):
        command = ["cabextract", "-p", "-F", member, str(cab)]
    elif shutil.which("7zz"):
        command = ["7zz", "x", "-so", str(cab), member]
    else:
        raise media.MediaError("Offline app metadata extraction needs cabextract or 7zz")
    return media.run(command, stdout=subprocess.PIPE).stdout


def read_composition(lock: dict, directory: Path) -> tuple[bytes, bytes]:
    profile_id = lock.get("profile_id", "windows11-insider")
    if profile_id not in COMPDBS:
        raise media.MediaError("This profile has no supported separate inbox-app composition: " + profile_id)
    candidates = [f for f in lock["files"] if f["name"].lower().endswith(".aggregatedmetadata.cab")]
    if len(candidates) != 1:
        raise media.MediaError("Expected one locked AggregatedMetadata CAB")
    entry = candidates[0]
    cab = directory / entry["name"]
    if not media.verify_payload(cab, entry):
        raise media.MediaError("Missing/corrupt AggregatedMetadata CAB; run UUP download first")
    documents = []
    with tempfile.TemporaryDirectory(prefix="uup-app-metadata-", dir=directory.parent) as temporary:
        for name in COMPDBS[profile_id]:
            nested = Path(temporary) / (name + ".cab")
            nested.write_bytes(extract_member(cab, name + ".cab"))
            documents.append(extract_member(nested, name))
    return tuple(documents)


def composition(app_xml: bytes, edition_xml: bytes, api_files: dict,
                profile_id: str = "windows11-insider") -> tuple[list[dict], list[dict], dict[str, bytes]]:
    app_root = ET.fromstring(app_xml)
    edition_root = ET.fromstring(edition_xml)
    for root in (app_root, edition_root):
        if root.attrib.get("BuildArch") != "amd64":
            raise media.MediaError("Inbox app CompDB is not amd64")
    if app_root.attrib.get("BuildID") != edition_root.attrib.get("BuildID"):
        raise media.MediaError("Inbox app and edition CompDB builds disagree")
    features = {f.attrib["FeatureID"]: f for f in app_root.findall("i:Features/i:Feature", NS)}
    packages = {p.attrib["ID"]: p for p in app_root.findall("i:Packages/i:Package", NS)}
    wanted = [f.attrib["FeatureID"] for f in edition_root.findall(".//i:Feature", NS)
              if f.attrib.get("Group") == "PreinstalledApps"]
    if not wanted and profile_id == "server2025":
        # Server's full-media CompDB has no app feature references. Its
        # Server_Apps CompDB declares the preinstalled applications directly.
        # Limit this route to the known Standard Desktop Experience profile.
        edition_features = edition_root.findall("i:Features/i:Feature", NS)
        valid = (app_root.attrib.get("Product") == "Server"
                 and edition_root.attrib.get("Product") == "Server"
                 and any(f.attrib.get("FeatureID") == "ServerStandard_en-us"
                         and f.attrib.get("Type") == "DesktopMediaFull"
                         and f.attrib.get("Family") == "Server" for f in edition_features))
        if not valid:
            raise media.MediaError("Expected Server Standard Desktop Experience app composition")
        wanted = [identity for identity, f in features.items()
                  if f.attrib.get("Group") == "PreinstalledApps"
                  and f.attrib.get("Type") != "MSIXFramework"]
    if not wanted:
        raise media.MediaError("Edition CompDB contains no inbox apps")
    ordered, visiting, done = [], set(), set()

    def visit(identity: str) -> None:
        if identity in done:
            return
        if identity in visiting or identity not in features:
            raise media.MediaError("Missing/cyclic inbox app dependency: " + identity)
        visiting.add(identity)
        for dependency in features[identity].findall("i:Dependencies/i:Feature", NS):
            visit(dependency.attrib["FeatureID"])
        visiting.remove(identity)
        done.add(identity)
        ordered.append(identity)

    for identity in wanted:
        visit(identity)
    # The unfiltered Server release includes unrelated FODs whose filenames
    # differ only by case. Validate only the exact names referenced by this
    # signed app CompDB; unrelated OS payloads are not part of this bundle.
    app_names = {PureWindowsPath(p.attrib["Path"]).name
                 for p in app_root.findall("i:Packages/i:Package/i:Payload/i:PayloadItem", NS)}
    available = {f["name"]: f for f in media.file_manifest(
        {name: props for name, props in api_files.items() if name in app_names})}
    payloads, licenses, apps, primary = {}, {}, [], {}

    def framework_dependencies(identity: str) -> list[str]:
        required = set()
        def collect(current: str) -> None:
            for dependency in features[current].findall("i:Dependencies/i:Feature", NS):
                name = dependency.attrib["FeatureID"]
                if features[name].attrib.get("Type") == "MSIXFramework":
                    required.add(name)
                collect(name)
        collect(identity)
        return [name for name in ordered if name in required]

    def package_payload(package_id: str) -> dict:
        package = packages.get(package_id)
        if package is None:
            raise media.MediaError("Missing app package: " + package_id)
        entries = package.findall("i:Payload/i:PayloadItem", NS)
        if len(entries) != 1:
            raise media.MediaError("Expected one app payload for " + package_id)
        entry = entries[0]
        name = PureWindowsPath(entry.attrib["Path"]).name
        digest = base64.b64decode(entry.attrib["PayloadHash"], validate=True).hex()
        expected = {"name": name, "size": int(entry.attrib["PayloadSize"]), "sha256": digest}
        if available.get(name) != expected:
            raise media.MediaError("CompDB/API payload mismatch or missing payload: " + name)
        if name in payloads and payloads[name] != expected:
            raise media.MediaError("App payload name collision: " + name)
        payloads[name] = expected
        return {"path": "apps/" + name, "sha256": digest, "bytes": expected["size"]}

    for identity in ordered:
        feature = features[identity]
        entries = feature.findall("i:Packages/i:Package", NS)
        choices = {}
        for entry in entries:
            reference = package_payload(entry.attrib["ID"])
            kind = entry.attrib.get("PackageType")
            if kind in ("MSIXBundlePackage", "MSIXMainPackage", "MSIXFrameworkPackage"):
                if kind in choices:
                    raise media.MediaError("Ambiguous primary app payload: " + identity)
                choices[kind] = (reference, packages[entry.attrib["ID"]].attrib["Version"])
        selected = next((choices[k] for k in ("MSIXBundlePackage", "MSIXMainPackage", "MSIXFrameworkPackage") if k in choices), None)
        if selected is None:
            raise media.MediaError("Inbox app has no installable package: " + identity)
        primary[identity] = selected[0]
        # DISM reports the provisioned container's version; Appx Main reports
        # the application version. Store is one example where they differ.
        bundled = "MSIXBundlePackage" in choices
        main = choices.get("MSIXMainPackage") if bundled else selected
        version = main[1] if main else None
        app = {"name": identity.rsplit("_", 1)[0], "package_family_name": identity, "version": version,
               "main_version": version, "provisioned_version": selected[1],
               "bundle_version": selected[1] if bundled else None,
               "package_kind": "bundle" if bundled else "main",
               "main_architecture": None,
               "package": selected[0], "dependencies": [primary[name]
               for name in framework_dependencies(identity)]}
        if main:
            app["main_package"] = main[0]
        if feature.attrib.get("Type") == "MSIXFramework":
            # DISM installs frameworks through an application's dependency
            # list, not as independently provisioned applications.
            app["framework"] = True
            app["package_kind"] = "framework"
        license_text = next((c.text for c in feature.findall("i:CustomInformation/i:CustomInfo", NS)
                             if c.attrib.get("Key") == "licensedata"), None)
        if license_text:
            # Preserve signed license contents; never parse/reserialize it.
            license_bytes = license_text.encode("utf-8")
            license_name = identity + ".xml"
            media.file_manifest({license_name: {"size": len(license_bytes), "sha256": hashlib.sha256(license_bytes).hexdigest()}})
            licenses[license_name] = license_bytes
            app["license"] = {"path": "apps/" + license_name, "sha256": hashlib.sha256(license_bytes).hexdigest()}
        elif feature.attrib.get("Type") == "MSIXFramework":
            app["skip_license"] = True
        else:
            raise media.MediaError("Non-framework inbox app has no offline license: " + identity)
        apps.append(app)
    return apps, sorted(payloads.values(), key=lambda p: p["name"]), licenses


def verify_package_versions(output: Path, apps: list[dict]) -> None:
    """Bind both expected versions to the manifests in the locked packages.

    A complete bundle may embed its main packages (Clipchamp), whereas sparse
    bundles reference separately locked main payloads. Both layouts retain
    distinct signed bundle and application identities.
    """
    def document(reference: dict, member: str) -> tuple[ET.Element, set[str]]:
        path = output / reference["path"]
        if not media.verify_payload(path, {"size":reference["bytes"], "sha256":reference["sha256"]}):
            raise media.MediaError("Unverified app version payload: " + reference["path"])
        with zipfile.ZipFile(path) as archive:
            return ET.fromstring(archive.read(member)), set(archive.namelist())

    def require_version(value: str) -> str:
        if not isinstance(value, str) or not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", value):
            raise media.MediaError("App manifest lacks a four-part version")
        return value

    for app in apps:
        bundled = app["package_kind"] == "bundle"
        if (bundled and app.get("bundle_version") != app["provisioned_version"]) or (not bundled and app.get("bundle_version")):
            raise media.MediaError("Inconsistent expected container version: " + app["name"])
        member = "AppxMetadata/AppxBundleManifest.xml" if bundled else "AppxManifest.xml"
        root, members = document(app["package"], member)
        identity = root.find("{*}Identity")
        if (identity is None or identity.get("Name") != app["name"] or
                identity.get("Version") != app["provisioned_version"]):
            raise media.MediaError("CompDB/package identity or version mismatch: " + app["name"])
        require_version(identity.get("Version"))
        if bundled:
            candidates = [p for p in root.findall("{*}Packages/{*}Package") if p.get("Type") == "application"]
            if app.get("main_package"):
                name = PureWindowsPath(app["main_package"]["path"]).name
                candidates = [p for p in candidates if p.get("FileName", "").replace("\\", "/") == name]
            else:
                # Full bundles can embed architecture-specific application
                # packages without separate CompDB MSIXMainPackage entries.
                candidates = [p for p in candidates if p.get("FileName") in members]
                candidates = next(([p for p in candidates if p.get("Architecture") == arch]
                                   for arch in ("x64", "neutral", "x86")
                                   if any(p.get("Architecture") == arch for p in candidates)), [])
            if len(candidates) != 1:
                raise media.MediaError("Ambiguous/missing signed main package: " + app["name"])
            main_identity = candidates[0]
            main_version = require_version(main_identity.get("Version"))
            architecture = main_identity.get("Architecture")
            if app.get("main_package"):
                main_root, _ = document(app["main_package"], "AppxManifest.xml")
                direct = main_root.find("{*}Identity")
                if (direct is None or direct.get("Name") != app["name"] or
                        direct.get("Version") != main_version or
                        direct.get("ProcessorArchitecture") != architecture):
                    raise media.MediaError("Signed bundle/main identity mismatch: " + app["name"])
        else:
            main_version = require_version(identity.get("Version"))
            architecture = identity.get("ProcessorArchitecture")
        if architecture not in ("x64", "x86", "neutral"):
            raise media.MediaError("Unsupported selected inbox application architecture: " + str(architecture))
        if app.get("main_version") and app["main_version"] != main_version:
            raise media.MediaError("CompDB/package main version mismatch: " + app["name"])
        app["main_version"] = app["version"] = main_version
        app["main_architecture"] = architecture


def bundle_sidecars(directory: Path, payloads: list[dict]) -> list[dict]:
    """Verify sparse bundles and materialize their exact relative paths.

    The API flattens payload names, but stub references use AppxMetadata/Stub.
    Signed bundle manifests remain untouched; payload aliases are hard links.
    """
    expected = {p["name"]: p for p in payloads}
    aliases = {}
    for entry in payloads:
        if not entry["name"].lower().endswith((".appxbundle", ".msixbundle")):
            continue
        with zipfile.ZipFile(directory / entry["name"]) as archive:
            members = {name.replace("\\", "/").lower() for name in archive.namelist()}
            root = ET.fromstring(archive.read("AppxMetadata/AppxBundleManifest.xml"))
            for package in root.iter():
                reference = package.attrib.get("FileName", "").replace("\\", "/")
                if not reference or reference.lower() in members:
                    continue
                path = PureWindowsPath(reference)
                if path.is_absolute() or path.drive or ".." in path.parts:
                    raise media.MediaError("Unsafe sparse bundle sidecar: " + reference)
                source = expected.get(path.name)
                if source is None:
                    raise media.MediaError("Sparse bundle references an unavailable payload: " + reference)
                if reference == path.name:
                    continue
                alias = dict(source, name=reference)
                if reference in aliases and aliases[reference] != alias:
                    raise media.MediaError("Sparse bundle sidecar collision: " + reference)
                aliases[reference] = alias
    for entry in aliases.values():
        target = directory / entry["name"]
        if not media.verify_payload(target, entry):
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                target.unlink()
            source = directory / PureWindowsPath(entry["name"]).name
            try:
                os.link(source, target)
            except OSError:
                shutil.copyfile(source, target)
    return sorted(aliases.values(), key=lambda p: p["name"])


def export(lock: dict, directory: Path, output: Path, jobs: int = 4, plan_only: bool = False) -> dict:
    if not 1 <= jobs <= 8:
        raise media.MediaError("Download concurrency must be between 1 and 8")
    app_xml, edition_xml = read_composition(lock, directory)
    # Server APP selection currently exposes frameworks only even though the
    # complete release file set includes its app bundles and resources.
    if lock.get("profile_id") == "server2025":
        live = media.api("get.php", id=lock["update_id"], noLinks=int(plan_only))
    else:
        live = media.api("get.php", id=lock["update_id"], lang="neutral", edition="APP", noLinks=int(plan_only))
    apps, payloads, licenses = composition(app_xml, edition_xml, live.get("files"),
                                         lock.get("profile_id", "windows11-insider"))
    app_dir = output / "apps"
    app_dir.mkdir(parents=True, exist_ok=True)
    profile_id = lock.get("profile_id", "windows11-insider")
    manifest = {"schema_version": 1, "profile_id": profile_id, "apps": apps,
                "update_id": lock["update_id"], "target_build": lock["build"], "source": lock["source"]}
    app_lock = {"schema_version": 1, "profile_id": profile_id, "update_id": lock["update_id"], "files": payloads,
                "app_compdb_sha256": hashlib.sha256(app_xml).hexdigest(),
                "edition_compdb_sha256": hashlib.sha256(edition_xml).hexdigest()}
    media.write_json(output / "inbox-apps.plan.lock.json", app_lock)
    print("Inbox composition: %d apps/frameworks, %d payloads, %d bytes" %
          (len(apps), len(payloads), sum(p["size"] for p in payloads)), flush=True)
    if plan_only:
        media.write_json(output / "inbox-apps.plan.json", manifest)
        return manifest
    outstanding = [p for p in payloads if not media.verify_payload(app_dir / p["name"], p)]

    def fetch(entry: dict) -> None:
        name = entry["name"]
        partial = app_dir / (name + ".partial")
        url = media.microsoft_payload_url(live["files"][name].get("url") or "")
        media.run(["curl", "--fail", "--silent", "--show-error", "--location",
                   "--proto", "=http,https", "--proto-redir", "=http,https",
                   "--connect-timeout", "30", "--max-time", "1800",
                   "--retry", "4", "--retry-delay", "3", "--output", str(partial), url])
        if not media.verify_payload(partial, entry):
            raise media.MediaError("Downloaded inbox app size/SHA256 mismatch: " + name)
        partial.replace(app_dir / name)

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for completed, _ in enumerate(pool.map(fetch, outstanding), 1):
            if completed % 50 == 0 or completed == len(outstanding):
                print("Verified inbox payloads: %d/%d" % (completed, len(outstanding)), flush=True)
    for name, data in licenses.items():
        (app_dir / name).write_bytes(data)
    verify_package_versions(output, apps)
    aliases = bundle_sidecars(app_dir, payloads)
    app_lock["files"] += aliases
    media.write_json(output / "inbox-apps.lock.json", app_lock)
    media.write_json(output / "inbox-apps.json", manifest)
    print("Verified sparse bundle paths; %d exact-path sidecar aliases." % len(aliases), flush=True)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", type=Path, default=Path(".state/uup/lock.json"))
    parser.add_argument("--directory", type=Path, default=Path(".state/uup/UUPs"))
    parser.add_argument("--output", type=Path, default=Path(".state/uup/post-install"))
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--plan-only", action="store_true")
    args = parser.parse_args()
    try:
        export(media.load_lock(args.lock), args.directory, args.output, args.jobs, args.plan_only)
    except (media.MediaError, ValueError, KeyError, OSError, ET.ParseError, zipfile.BadZipFile) as exc:
        print("Inbox app export failed: " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
