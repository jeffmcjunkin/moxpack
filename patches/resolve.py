#!/usr/bin/env python3
"""Resolve and cache a reproducible Microsoft Catalog supplement to Windows Update.

Only Microsoft-owned HTTPS hosts are used. Catalog-published digests are verified
while downloading; the resulting bundle also records SHA-256 for guest checking.
The profile defines ordered prerequisite and final stages. Windows Update still
checks every applicable software component after the pinned baseline is applied.
"""
import argparse
import base64
import datetime
import hashlib
import html
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.parse
import urllib.request
import zipfile

CATALOG = "https://www.catalog.update.microsoft.com/"
RELEASES = "https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info"
PROFILE_FILE = Path(__file__).with_name("catalog.json")


class DownloadIntegrityError(ValueError):
    """A complete transfer did not match Microsoft's published digests."""


def request(url, data=None):
    error = None
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, data=data, headers={
                "User-Agent": "Moxpack/1.0 (Windows image provisioning)",
                "Accept-Language": "en-US,en;q=0.9",
            })
            return urllib.request.urlopen(req, timeout=90)
        except OSError as exc:
            error = exc
            if attempt < 3:
                time.sleep(2 ** attempt)
    raise error


def fetch_text(url, data=None):
    with request(url, data) as response:
        return response.read().decode("utf-8-sig")


def clean_text(value):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", value)).split())


def microsoft_download_url(url):
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    return parsed.scheme == "https" and (
        host in {"download.windowsupdate.com", "download.microsoft.com"}
        or host.endswith(".download.windowsupdate.com")
        or host.endswith(".dl.delivery.mp.microsoft.com")
    ) and not parsed.username and not parsed.password


def catalog_matches(document, title_pattern):
    result = []
    for uid, title in re.findall(r"<a\s+id=['\"]([0-9a-f-]{36})_link['\"][^>]*>(.*?)</a>", document, re.I | re.S):
        title = clean_text(title)
        if re.search(title_pattern, title, re.I):
            result.append({"update_id": uid, "title": title})
    return result


def download_metadata(document):
    rows = {}
    expression = r"downloadInformation\[\d+\]\.files\[(\d+)\]\.([A-Za-z0-9]+)\s*=\s*'((?:\\.|[^'])*)'"
    for index, key, value in re.findall(expression, document):
        # Catalog uses JS-escaped apostrophes and slash escapes in string values.
        value = value.replace("\\'", "'").replace("\\/", "/").replace("\\\\", "\\")
        rows.setdefault(int(index), {})[key] = value
    results = []
    for index in sorted(rows):
        row = rows[index]
        if not row.get("url"):
            continue
        parsed = urllib.parse.urlparse(row["url"])
        if not microsoft_download_url(row["url"]):
            raise ValueError("Catalog returned a download outside the Microsoft HTTPS allowlist: " + row["url"])
        filename = row.get("fileName") or urllib.parse.unquote(Path(parsed.path).name)
        if Path(filename).name != filename or not re.fullmatch(r"[A-Za-z0-9_.-]+\.(msu|cab|exe)", filename, re.I):
            raise ValueError("Unexpected Catalog filename: " + filename)
        row["filename"] = filename
        results.append(row)
    if not results:
        raise ValueError("Microsoft Catalog returned no downloadable package files")
    return results


def latest_release(document, year):
    start = re.search(r"Windows Server " + re.escape(str(year)) + r" \(OS build (\d+)\)</strong>", document)
    if not start:
        raise ValueError("Cannot locate official release history for Server " + str(year))
    table = document[start.end():].split("</table>", 1)[0]
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", table, re.I | re.S):
        cells = [clean_text(cell) for cell in re.findall(r"<td[^>]*>(.*?)</td>", row, re.I | re.S)]
        if len(cells) >= 5 and re.fullmatch(r"\d+\.\d+", cells[3]) and re.fullmatch(r"KB\d+", cells[4]):
            return {"minimum_build": cells[3], "kb": cells[4], "release_date": cells[2], "type": cells[1]}
    raise ValueError("Official release history contains no cumulative-update rows")


def decode_digest(value):
    return base64.b64decode(value, validate=True).hex() if value else None


def cache_file(metadata, destination):
    expected_sha1 = decode_digest(metadata.get("digest", ""))
    expected_sha256 = decode_digest(metadata.get("sha256", ""))
    if not expected_sha1 and not expected_sha256:
        raise ValueError("Catalog supplied no digest for " + metadata["filename"])

    def hashes(path):
        one, two = hashlib.sha1(), hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
                one.update(block)
                two.update(block)
        return one.hexdigest(), two.hexdigest()

    def valid(actual):
        return (not expected_sha1 or actual[0] == expected_sha1) and (not expected_sha256 or actual[1] == expected_sha256)

    if destination.exists():
        actual = hashes(destination)
        if valid(actual):
            return actual[1], destination.stat().st_size
        raise ValueError("Existing cached package failed its Catalog digest: " + str(destination))
    temporary = destination.with_suffix(destination.suffix + ".partial")
    destination.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(3):
        print("Downloading {0} (attempt {1}/3)".format(metadata["filename"], attempt + 1), file=sys.stderr, flush=True)
        try:
            with request(metadata["url"]) as response, temporary.open("wb") as output:
                if not microsoft_download_url(response.geturl()):
                    raise ValueError("Download redirected outside Microsoft HTTPS hosts")
                if getattr(response, "status", 200) != 200:
                    raise OSError("Package download did not return a complete HTTP 200 response")
                content_length = getattr(response, "headers", {}).get("Content-Length")
                expected_size = int(content_length) if content_length else None
                received = 0
                while True:
                    block = response.read(4 * 1024 * 1024)
                    if not block:
                        break
                    output.write(block)
                    received += len(block)
                if expected_size is not None and received != expected_size:
                    raise OSError("Truncated package transfer: received {0} of {1} bytes".format(received, expected_size))
            actual = hashes(temporary)
            if not valid(actual):
                raise DownloadIntegrityError("Downloaded package failed its Catalog digest: {0}; bytes={1}; SHA1 expected={2} actual={3}; SHA256 expected={4} actual={5}".format(metadata["filename"], temporary.stat().st_size, expected_sha1, actual[0], expected_sha256, actual[1]))
            os.replace(str(temporary), str(destination))
            return actual[1], destination.stat().st_size
        except (OSError, DownloadIntegrityError) as exc:
            if attempt == 2:
                raise
            print("Retrying failed package transfer: " + str(exc), file=sys.stderr, flush=True)
            time.sleep(2 ** attempt)
        finally:
            if temporary.exists():
                temporary.unlink()


def pinned_archive_package(package, output, metadata_only=False):
    """Extract one hash-pinned Microsoft payload, never archive paths or code."""
    asset = package['archive']
    filename, member = asset['filename'], asset['member']
    for name in (filename, member):
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', name) or name in ('.', '..'):
            raise ValueError('Invalid pinned archive filename')
    if not filename.lower().endswith('.zip') or not member.lower().endswith('.msu'):
        raise ValueError('Pinned archive must contain one explicit MSU member')
    if not microsoft_download_url(asset['url']):
        raise ValueError('Pinned archive is outside Microsoft HTTPS hosts')
    for key in ('sha256', 'member_sha256'):
        if not re.fullmatch(r'[0-9a-f]{64}', asset[key]):
            raise ValueError('Invalid pinned archive SHA-256')
    for key in ('bytes', 'member_bytes'):
        if type(asset[key]) is not int or not 0 < asset[key] <= 1024 ** 3:
            raise ValueError('Invalid pinned archive size')
    entry = {'kb': package['kb'], 'path': 'packages/' + member,
             'source_url': asset['url'], 'archive_sha256': asset['sha256'],
             'archive_member': member, 'sha256': asset['member_sha256'],
             'bytes': asset['member_bytes'], 'minimum_build': None,
             'stage': package['stage'], 'bootstrap_id': package['bootstrap_id'],
             'kind': 'msu', 'reboot_after': package['reboot_after']}
    if metadata_only:
        return entry
    # Cache the ZIP beside profile bundles, so it is never copied into a seed.
    archive = output.parent / '_archives' / filename
    metadata = {'filename': filename, 'url': asset['url'],
                'sha256': base64.b64encode(bytes.fromhex(asset['sha256'])).decode('ascii')}
    _, size = cache_file(metadata, archive)
    if size != asset['bytes']:
        raise ValueError('Pinned archive size differs')
    destination = output / entry['path']
    if destination.exists() or destination.is_symlink():
        if (destination.is_symlink() or destination.stat().st_size != asset['member_bytes'] or
                hashlib.sha256(destination.read_bytes()).hexdigest() != asset['member_sha256']):
            raise ValueError('Existing extracted archive member differs')
        return entry
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix('.partial')
    created = False
    try:
        with zipfile.ZipFile(archive) as source:
            matches = [info for info in source.infolist() if info.filename == member]
            if len(matches) != 1 or matches[0].file_size != asset['member_bytes']:
                raise ValueError('Pinned archive member is missing, duplicated, or has the wrong size')
            digest, copied = hashlib.sha256(), 0
            with source.open(matches[0]) as stream, temporary.open('xb') as target:
                created = True
                for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
                    copied += len(block)
                    if copied > asset['member_bytes']:
                        raise ValueError('Pinned archive member exceeded its size')
                    digest.update(block)
                    target.write(block)
            if copied != asset['member_bytes'] or digest.hexdigest() != asset['member_sha256']:
                raise ValueError('Pinned archive member SHA-256 differs')
        os.replace(temporary, destination)
    finally:
        if created and temporary.is_file() and not temporary.is_symlink():
            temporary.unlink()
    return entry


def resolve(profile_id, output, refresh=False, metadata_only=False):
    source = json.loads(PROFILE_FILE.read_text(encoding="utf-8"))
    profile = source["profiles"][profile_id]
    if refresh and profile_id in {"server2016", "server2019", "server2022", "server2025"}:
        latest = latest_release(fetch_text(RELEASES), profile_id[6:])
        targets = [item for item in profile['packages']
                   if item.get('stage', 'final') == 'final' and
                   item.get('minimum_build', profile['minimum_build']) and
                   not item.get('installation_kind') and not item.get('platform_version')]
        if len(targets) != 1:
            raise ValueError('Refresh requires exactly one final OS cumulative-update target')
        profile["minimum_build"] = latest["minimum_build"]
        targets[0]["kb"] = latest["kb"]
        if 'minimum_build' in targets[0]:
            targets[0]['minimum_build'] = latest['minimum_build']
        profile["release"] = latest
    bundle = {
        "schema_version": 1,
        "profile_id": profile_id,
        "resolved_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "reviewed_at": source["reviewed_at"],
        "policy": source["policy"],
        "minimum_build": profile["minimum_build"],
        "required_kbs": profile["required_kbs"],
        "public_exception_kbs": profile.get("public_exception_kbs", []),
        "windows_update_cutoff": profile["windows_update_cutoff"],
        "packages": [],
    }
    for package in profile["packages"]:
        stage = package.get("stage", "final")
        if not isinstance(stage, str) or not re.fullmatch(r"[a-z][a-z0-9_-]*", stage):
            raise ValueError("Invalid Catalog stage for " + package["kb"])
        if package.get("minimum_build") is not None and not re.fullmatch(r"\d+\.\d+", str(package["minimum_build"])):
            raise ValueError("Invalid package minimum build for " + package["kb"])
        if 'archive' in package:
            bundle['packages'].append(pinned_archive_package(package, output, metadata_only))
            continue
        matches = catalog_matches(fetch_text(CATALOG + "Search.aspx?" + urllib.parse.urlencode({"q": package.get('query', package["kb"])})), package["title_pattern"])
        if package.get('catalog_update_id'):
            matches = [item for item in matches if item['update_id'] == package['catalog_update_id']]
        if len(matches) != 1:
            raise ValueError("Expected exactly one Catalog match for {0}; found {1}: {2}".format(package["kb"], len(matches), matches))
        match = matches[0]
        body = urllib.parse.urlencode({"updateIDs": json.dumps([{"size": 0, "languages": "", "uidInfo": match["update_id"], "updateID": match["update_id"]}])}).encode("ascii")
        downloads = download_metadata(fetch_text(CATALOG + "DownloadDialog.aspx", body))
        if package.get('download_pattern'):
            downloads = [item for item in downloads if re.fullmatch(package['download_pattern'], item['filename'], re.I)]
            if len(downloads) != 1:
                raise ValueError('Pinned Catalog file selection must match exactly one download')
        # Catalog may include prerequisites/checkpoints alongside the requested CU.
        # Put the requested CU last, preserving the remaining Catalog order.
        downloads.sort(key=lambda item: bool(re.search(r"\b" + package["kb"] + r"-", item["filename"], re.I)))
        for download in downloads:
            kb_match = re.search(r"(kb\d+)", download["filename"], re.I)
            kb = kb_match.group(1).upper() if kb_match else package["kb"]
            package_minimum = profile.get("checkpoint_builds", {}).get(kb)
            if kb == package["kb"]:
                if "minimum_build" in package:
                    package_minimum = package["minimum_build"]
                elif stage == "final" and profile["minimum_build"]:
                    package_minimum = profile["minimum_build"]
            entry = {
                "kb": kb,
                "path": "packages/" + download["filename"],
                "source_url": download["url"],
                "catalog_update_id": match["update_id"],
                "catalog_title": match["title"],
                "catalog_sha1": decode_digest(download.get("digest", "")),
                "catalog_sha256": decode_digest(download.get("sha256", "")),
                "minimum_build": package_minimum,
                "stage": stage,
            }
            if stage == 'bootstrap':
                if len(downloads) != 1:
                    raise ValueError('Bootstrap packages must resolve to exactly one installer')
                entry.update(bootstrap_id=package.get('bootstrap_id', kb),
                             kind=package.get('kind', 'msu'),
                             reboot_after=package.get('reboot_after', True))
            if package.get('platform_version'):
                if not re.fullmatch(r'\d+\.\d+\.\d+\.\d+', package['platform_version']):
                    raise ValueError('Invalid Defender platform version')
                entry['platform_version'] = package['platform_version']
                entry['kind'] = 'defender-platform'
            if package.get('installation_kind'):
                if profile_id != 'server2008r2' or package['installation_kind'] not in ('dotnet-update', 'ie11'):
                    raise ValueError('Unsupported legacy component installation kind')
                entry['installation_kind'] = package['installation_kind']
            if not metadata_only:
                entry["sha256"], entry["bytes"] = cache_file(download, output / entry["path"])
            bundle["packages"].append(entry)
    if metadata_only:
        return bundle
    output.mkdir(parents=True, exist_ok=True)
    target = output / "bundle.json"
    temporary = output / "bundle.json.partial"
    temporary.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    os.replace(str(temporary), str(target))
    return bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=sorted(json.loads(PROFILE_FILE.read_text())["profiles"]), required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--refresh", action="store_true", help="Select the latest OS CU from Microsoft's release history instead of the checked-in snapshot")
    parser.add_argument("--metadata-only", action="store_true", help="Validate Catalog resolution without downloading or writing packages")
    args = parser.parse_args()
    try:
        print(json.dumps(resolve(args.profile, args.output, args.refresh, args.metadata_only), indent=2))
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(1, "Catalog resolution failed: " + str(exc) + "\n")


if __name__ == "__main__":
    main()
