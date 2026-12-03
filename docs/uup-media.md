# Windows 11 Insider media

`tools/uup_media.py` obtains Windows 11 Pro x64 (`PROFESSIONAL`, `en-us`)
installation media from [UUP dump](https://uupdump.net/). It uses their
[public JSON API](https://git.uupdump.net/uup-dump/json-api), and downloads the
payloads from Microsoft's delivery servers. It does not download a third-party
prebuilt Windows ISO or supply an activation entitlement.

The latest build means the **highest numeric Windows 11 Insider Preview x64
build**, including a Feature Update containing complete installation media.
Other architectures, standalone .NET updates, retail builds, and cumulative-only
packages are excluded. A recently re-indexed older build does not replace a newer
build. If the newest selected release lacks the required edition/media, resolution
fails instead of silently falling back to an older release.

## Build media on Linux

Install Python 3.9+, curl and the upstream converter's dependencies. On Debian or
Ubuntu:

```sh
sudo apt-get install python3 curl aria2 cabextract wimtools chntpw genisoimage
```

Then, from the repository root:

```sh
python3 tools/uup_media.py resolve --output .state/uup/lock.json
python3 tools/uup_media.py download --lock .state/uup/lock.json --directory .state/uup/UUPs
python3 tools/uup_media.py convert --lock .state/uup/lock.json --directory .state/uup/UUPs --output .state/uup/windows11-insider.iso
```

Resolution writes a lock with the build UUID, edition, architecture, language,
payload sizes and SHA256 hashes. Downloading re-fetches expiring Microsoft URLs,
requires that the payload manifest still matches the lock, and verifies every
payload before using it. Downloads use four concurrent transfers by default;
`download --jobs 1` through `--jobs 8` controls concurrency. A repeated download
skips verified files. Keep the lock
to rebuild the same release; rerun `resolve` explicitly to select a newer one.
Use `resolve --id UUID` to pin a particular listed Insider release.

Allow at least 30 GiB of working disk space. Conversion uses a pinned, hash-checked
version of the official [multiplatform converter](https://git.uupdump.net/uup-dump/converter)
in its own temporary directory. Existing output ISOs are never overwritten.
Conversion creates both `windows11-insider.iso` and
`windows11-insider.manifest.json` with the ISO's SHA256 and the base/target builds.
On Debian, the helper adds `genisoimage -allow-limited-size` through a scoped
wrapper so installation WIMs larger than 4 GiB can be represented in the ISO's
UDF filesystem. The pinned upstream converter itself is not modified.
If conversion fails, its temporary workspace is retained and its path printed for
diagnosis. Successful conversion removes only its own temporary workspace.

## Updating the installed guest

The upstream Linux/macOS converter **does not integrate cumulative updates**.
The generated ISO can therefore have a lower revision than the locked target.
For example, UUP release 29712.1013 contains 29712.1000 installation
media plus KB5136956. An ISO conversion alone does not establish a fully updated VM.

After downloading, `.state/uup/post-install/post-install-updates.json` and its
`packages/` directory contain the SHA256-verified OS MSUs for the shared Windows
provisioning scripts. The builder must install this bundle, run the normal update
and reboot cycle, then verify the expected target build inside Windows.
Setup/WinRE dynamic-update CABs are retained in the UUP cache but are not blindly
installed as OS cumulative updates.

The manifest uses the same package contract as other profiles:

```json
{
  "schema_version": 1,
  "profile_id": "windows11-insider",
  "expected_build": "29712.1013",
  "minimum_build": "29712.1013",
  "windows_update_cutoff": null,
  "required_kbs": [],
  "packages": [
    {
      "kb": "KB5136956",
      "path": "packages/Windows11.0-KB5136956-x64.msu",
      "sha256": "...",
      "bytes": 68757673,
      "source_url": "https://uupdump.net/selectlang.php?id=096acf58-d51e-463f-8d35-75b9b452800c",
      "stage": "final"
    }
  ]
}
```

## Offline inbox applications

The Linux converter produces OS installation media. Its separate UUP inbox apps
must also be provisioned to get a normal desktop, including Windows Security.
Export the edition's complete default app composition before running Packer:

```sh
python3 tools/uup_apps.py --lock .state/uup/lock.json --directory .state/uup/UUPs --output .state/uup/post-install --jobs 8
```

This reads the SHA256-verified Microsoft AggregatedMetadata CAB, selects the
Professional/en-US CompDB's default apps and dependency closure, and downloads
the corresponding Microsoft payloads. It checks that CompDB and UUP API hashes
and sizes agree. Existing verified downloads are reused. Add `--plan-only` to
inspect the composition without downloading apps. Extraction requires
`cabextract` (Linux) or `7zz` (macOS).

The output includes `inbox-apps.json`, `inbox-apps.lock.json`, and `apps/` with
packages, resources, and original signed offline licenses. Framework packages
without licenses use explicit `skip_license` and `framework=true`; missing licenses for regular apps
are an error. Sparse MSIX bundles require their adjacent sidecar files: copy
**every** payload in the lock, not just the primary package path in the manifest.
The export also verifies each sparse bundle's signed manifest references and
creates nested stub sidecar paths such as `apps/AppxMetadata/Stub/`. These aliases
are included in the lock and must retain their relative directories. Frameworks
are installed through each app's transitive dependency list; DISM does not
support provisioning frameworks as standalone applications.

The Windows provisioner installs full apps for all users before updating and Sysprep,
then verifies provisioned package identities and main-package versions. It does
not trigger per-user Microsoft Store downloads. Settings is part of the OS image.

For build 29712.1013, this is 58 apps/frameworks, 2,757 payloads, approximately
1.99 GB, and 50 signed offline app licenses. The composition is derived afresh
from each locked release rather than maintaining a handpicked app list.

## Existing ISO override

The main builder can use an existing local or Proxmox ISO instead of downloading
UUPs. To record a local ISO checksum separately:

```sh
python3 tools/uup_media.py existing --iso /path/to/windows11.iso --output .state/uup/existing.manifest.json
```

This command makes no claim about the supplied ISO's edition, origin, or build;
those must still pass installation-time checks. It does not label an arbitrary
ISO as the latest UUP release.

macOS conversion is also supported by the upstream converter when its documented
Homebrew dependencies are installed. Linux is the simplest reproducible runner;
there is no need to run the converter on a Proxmox hypervisor.
