# Non-evaluation UUP media

`tools/uup_media.py` obtains Windows 11 Pro x64 (`PROFESSIONAL`, `en-us`)
installation media, plus Windows Server 2022/2025 Standard Desktop Experience,
from [UUP dump](https://uupdump.net/). It uses their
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

Install Python 3.9+, curl 7.71+ and the upstream converter's dependencies. On Debian or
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
skips verified files and resumes interrupted `.partial` files. Keep the lock
to rebuild the same release; rerun `resolve` explicitly to select a newer one.
Use `resolve --id UUID` to pin a particular listed Insider release.

Allow at least 30 GiB of working disk space. Conversion uses a pinned, hash-checked
version of the official [multiplatform converter](https://git.uupdump.net/uup-dump/converter)
in its own temporary directory on the output filesystem, including the upstream
converter's `TMPDIR`; large image work does not consume a shared `/tmp` tmpfs.
Existing output ISOs are never overwritten.
Conversion creates both `windows11-insider.iso` and
`windows11-insider.manifest.json` with the ISO's SHA256 and the base/target builds.
On Debian, the helper adds `genisoimage -allow-limited-size` through a scoped
wrapper so installation WIMs larger than 4 GiB can be represented in the ISO's
UDF filesystem. The pinned upstream converter itself is not modified.
Before ISO creation, the same wrapper repairs Setup boot index 2: it removes
WinRE's inherited `CustomShell` and adds `winpeshl.ini` to launch `wpeinit.exe`
then `sources/setup.exe`. Without this, recent WinRE-derived images can boot
the recovery keyboard screen despite being labeled Windows Setup. The startup
file is read back from the WIM, and index 2 is marked bootable.
Both WIMs also pass `wimlib-imagex verify` resource integrity checks before packing.
If conversion fails, its temporary workspace is retained and its path printed for
diagnosis. Successful conversion removes only its own temporary workspace.

## Windows Server 2022 and 2025

These profiles select real `SERVERSTANDARD` media, with no evaluation conversion.
They pin known complete releases rather than claiming that the media is fully
patched. Existing Catalog patch bundles remain authoritative for the installed
guest's final minimum build.

| Profile | Default UUP UUID | Base image | Complete release |
| --- | --- | --- | --- |
| `server2022` | `20038707-61c3-4a93-ba52-ef3625cd44b7` | 20348.1 | 20348.5870 |
| `server2025` | `5d8b7dca-51fa-476c-8832-717bd618a211` | 26100.1 | 26100.33822 |

```sh
python3 tools/uup_media.py resolve --profile server2022 --output .state/uup-server2022/lock.json
python3 tools/uup_media.py download --lock .state/uup-server2022/lock.json --directory .state/uup-server2022/UUPs --jobs 4
python3 tools/uup_media.py convert --lock .state/uup-server2022/lock.json --directory .state/uup-server2022/UUPs --output .state/uup-server2022/server2022.iso

python3 tools/uup_media.py resolve --profile server2025 --output .state/uup-server2025/lock.json
python3 tools/uup_media.py download --lock .state/uup-server2025/lock.json --directory .state/uup-server2025/UUPs --jobs 4
python3 tools/uup_media.py convert --lock .state/uup-server2025/lock.json --directory .state/uup-server2025/UUPs --output .state/uup-server2025/server2025.iso
python3 tools/uup_apps.py --lock .state/uup-server2025/lock.json --directory .state/uup-server2025/UUPs --output .state/uup-server2025/post-install --jobs 4
```

`resolve --profile ... --id UUID` permits an explicit release override only
within that Server product's build family and x64 architecture, with a complete
non-evaluation Standard metadata ESD. The converter checks the ESD's edition,
architecture, build family, and Desktop Experience installation type.

Server 2022 has no separate inbox-app bundle. Server 2025's Server App CompDB
declares four preinstalled apps (App Installer, Feedback Hub, Windows Security,
Terminal) and their framework dependencies. Its edition CompDB does not repeat
the app references, so the exporter uses those Server preinstalled features.
The UUP API's filtered APP view omits these app bundles; the exporter matches
their exact CompDB hashes against the complete release file set instead.
The resulting supplement contains only inbox apps, never a replacement Catalog
patch manifest. Configure `media.server2025.post_install_bundle` to its output.

## Repairing previously generated Setup media

Existing UUP ISOs created before the boot startup correction can be repacked
without downloading UUPs or recompressing `install.wim`:

```sh
python3 tools/uup_media.py repair-boot --iso .state/uup/windows11-insider.iso --output .state/uup/windows11-insider-setup.iso
```

This requires `7z` or `7zz` in addition to the conversion tools. It extracts the
complete UDF filesystem (preserving files larger than 4 GiB), changes only the
Setup startup in `boot.wim`, hashes `install.wim` before/after, and creates a new
bootable ISO with a new checksum manifest. Keep the source until the replacement
has successfully booted Windows Setup.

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

The Windows provisioner installs full apps for all users before updating and Sysprep.
Windows Insider uses Microsoft's native signed-license import, full package
staging with all resources, and all-user provisioning APIs. It checks the staged
package family against the CompDB before provisioning. This avoids an observed
DISM issue on builds 29712.1000 and 29712.1013: DISM drops a scale resource during
online staging and then fails when provisioning that resource. Server 2025
continues to use DISM. Neither route requests per-user installation/registration
or alters signed payloads. Windows may retain newer signed packages of the same
family during provisioning. Native operations have bounded waits
and retain deployment activity IDs in the receipt. See Microsoft's
[staging options](https://learn.microsoft.com/en-us/uwp/api/windows.management.deployment.stagepackageoptions),
[license import](https://learn.microsoft.com/en-us/uwp/api/windows.applicationmodel.store.licensemanagement.licensemanager.addlicenseasync),
and [all-user provisioning API](https://learn.microsoft.com/en-us/uwp/api/windows.management.deployment.packagemanager.provisionpackageforallusersasync).
Regenerate Insider manifests made before `package_family_name` was recorded.
Bundle versions and main application versions are separate signed identities:
for example, Store's bundle can be `2026.1113.647.0` while its x64 main package is
`22604.1400.0.0`. The exporter records `provisioned_version`, `bundle_version`,
`main_version`, and `main_architecture`, checking the identities in the locked
bundle/main manifests. Full bundles with embedded main packages are supported.
The legacy `version` field remains an alias for `main_version`.

Installation and final audit both verify the provisioned container using
`Get-AppxProvisionedPackage`, the application using `Get-AppxPackage -AllUsers
-PackageTypeFilter Main`, and bundled containers using `-PackageTypeFilter Bundle`.
Each version must meet its own expected minimum; the provisioned and deployed
bundle versions must also match. Receipts preserve both identities. Regenerate
older app manifests before building; an ambiguous single-version manifest is
not accepted. This follows Microsoft's separate [provisioned image](https://learn.microsoft.com/en-us/powershell/module/dism/get-appxprovisionedpackage?view=windowsserver2025-ps)
and [all-user package APIs](https://learn.microsoft.com/en-us/powershell/module/appx/get-appxpackage?view=windows-11).
For a neutral standalone source package, a strictly newer x64 replacement is
accepted only with the exact package family, a trusted Windows signature kind,
`IsDevelopmentMode=false`, `Status=Ok`, and matching actual provisioned/main
versions. Equal-version replacements, x86/ARM packages, unsigned or development
packages, and different publishers are rejected. Receipts retain the source
identity and explain the actual architecture upgrade, including a valid
`AppxSignature.p7x` certificate whose signer matches the package publisher.
Microsoft's
[architecture update rules](https://learn.microsoft.com/en-us/windows/msix/desktop/managing-your-msix-deployment-targetdevices)
permit newer versions to change architecture; its
[signature enumeration](https://learn.microsoft.com/en-us/uwp/api/windows.applicationmodel.packagesignaturekind)
defines `Developer` as a trusted non-Store production signature, distinct from
development mode. The exact download initiator of a retained newer package is
not inferred from those identity checks. Settings is part of the OS image.

For build 29712.1013, this is 58 apps/frameworks, 2,757 payloads, approximately
1.99 GB, and 50 signed offline app licenses. The composition is derived afresh
from each locked release rather than maintaining a handpicked app list.

## Windows 11 template defaults and sealing

The Insider profile creates no virtual TPM. Its unattended Windows PE command
sets only `LabConfig\BypassTPMCheck=1`; CPU, RAM, storage, and Secure Boot checks
are unchanged. UEFI Secure Boot remains enabled and is checked inside Windows.
The initial and final answer files set Microsoft's
[PreventDeviceEncryption](https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/microsoft-windows-securestartup-filterdriver-preventdeviceencryption)
setting. Bootstrap also writes and verifies the persistent DWORD
`HKLM\SYSTEM\CurrentControlSet\Control\BitLocker\PreventDeviceEncryption=1`.
This opts out of automatic device encryption while leaving BitLocker available
for an administrator to enable deliberately. Final audit and clone verification
require the expected TPM/Secure Boot/automatic-encryption state; the clone must
also have a fully decrypted OS volume with protection off.

Windows 11 can automatically prepare BitLocker encryption even while protection
is suspended. Sysprep rejects an encrypted OS volume. Immediately before sealing,
the client profile uses Microsoft's supported
[Disable-BitLocker](https://learn.microsoft.com/en-us/powershell/module/bitlocker/disable-bitlocker)
on the verified Windows volume, waits up to 30 minutes, and requires
`FullyDecrypted`, zero percent encrypted, and protection `Off`. The before/after
states are recorded in `encryption-preparation.json` and the seal receipt, with
another check immediately before Sysprep. This fallback touches only the verified
OS volume; the automatic-encryption opt-out is configured separately as described
above. The separate Sysprep exit-code and generalized-image-state gates
remain mandatory, since a provider failure can occur despite exit code zero.

## Existing ISO override

An existing ISO must be staged as a Proxmox ISO volume before the main builder
can use it. To record a local ISO checksum separately:

```sh
python3 tools/uup_media.py existing --iso /path/to/windows11.iso --output .state/uup/existing.manifest.json
```

This command writes only a checksum artifact. It does not stage the ISO, update
the build configuration, create a post-install bundle, or establish its edition,
origin, or build. Stage the local ISO with the [media helper](media-staging.md):

```sh
python3 tools/stage_iso.py --profile windows11-insider \
  --source /path/to/windows11.iso --ssh-target root@pve.example.com
```

The Insider profile still requires a matching `post_install_bundle` and the
inbox-app bundle described above. For media that already contains those apps,
set `media.windows11-insider.inbox_apps_embedded=true` explicitly. Without
`inbox-apps.json`, this opt-in omits the app-specific version audit. Retain that
manifest when app verification is required. The checksum-only `existing` command supplies
neither bundle and does not identify an arbitrary ISO as the latest UUP release.

macOS conversion is also supported by the upstream converter when its documented
Homebrew dependencies are installed. Linux is the simplest reproducible runner;
there is no need to run the converter on a Proxmox hypervisor.
