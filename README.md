# Moxpack: unattended, patched Windows templates for Proxmox

A standalone fork of [Orange-Cyberdefense/moxpack](https://github.com/Orange-Cyberdefense/moxpack).
It installs Windows from ISO without console interaction, applies public Microsoft
updates, verifies the result, and produces reusable Proxmox templates. It has no
runtime dependency on another project.

Supported x64 profiles:

| Profile | Default edition |
| --- | --- |
| `server2008r2` | Server 2008 R2 Standard SP1, full GUI |
| `server2012r2` | Server 2012 R2 Standard with Update, full GUI |
| `server2016` | Server 2016 Standard, Desktop Experience |
| `server2019` | Server 2019 Standard, Desktop Experience |
| `server2022` | Server 2022 Standard, Desktop Experience |
| `server2025` | Server 2025 Standard, Desktop Experience |
| `windows11-insider` | Latest Windows 11 Insider Professional from UUP dump |

Every profile uses English (United States), **US keyboard only**, and Windows
**Pacific Standard Time** (US/Pacific, including automatic daylight-saving changes).
Server 2003 R2 Enterprise x64 requires a separate NT5 installer path and a private
key matching its media channel; it is still undergoing VM validation. Neither legacy
path requires a kernel debugger.
See the [legacy media and servicing workflow](docs/legacy-windows.md).

The Insider profile omits a virtual TPM and exempts only the installer's TPM
check. Secure Boot remains enabled. Automatic BitLocker device encryption is
disabled by default, with the settings and decrypted OS volume verified in the
smoke clone. BitLocker remains available for an administrator to configure later.

## Quick start

Use a Linux build runner that can reach both the Proxmox API and the guests'
DHCP addresses. The runner needs Python 3.9+, Packer 1.14+, and `xorriso` or
`genisoimage`. Packer plugins are pinned and installed by `init`. No Ansible or
Python packages are required for the supported Windows workflow.
The Server 2003 R2 path specifically requires `xorriso`, `7z`/`7zz`, Clang and LLD
for its private media preparation and native R2 detection helper; see
[legacy setup](docs/legacy-windows.md).

Reserve disk space for the downloaded media and package caches, retained build
evidence, and Packer's temporary seed copies. If the runner and Proxmox ISO store
share a filesystem, a 3.5 GiB seed can occupy roughly 14 GiB during staging and
upload, in addition to the media/cache. Budget this separately for concurrent
builds; the default `build all` runs profiles sequentially. UUP conversion has
its own [working-space requirements](docs/uup-media.md).
For long POSIX run paths, Packer uses a short private symlink under `/tmp` for its Unix sockets; temporary file contents remain on the run filesystem.

```sh
git clone https://github.com/jeffmcjunkin/moxpack.git
cd moxpack
```

Choose one access setup route. The [Proxmox setup helper](docs/proxmox-setup.md)
creates a scoped build account, token, pool and private configuration over SSH.
After using that helper, use its configuration and saved token directly.

If you already have a suitable build account and token, create the configuration
with this alternative route:

```sh
./moxpack.sh configure
# Edit .state/config.json for your Proxmox node, storage, and network.
export PROXMOX_API_TOKEN='your-token-secret'
```

After either route, [stage the media](docs/media-staging.md) and configure the
required media bundles for the profiles you intend to build. Then run:

```sh
./moxpack.sh init
./moxpack.sh build server2008r2 server2012r2 server2016 server2019 \
  server2022 server2025 windows11-insider
```

This example selects the seven validated profiles. `build all` also selects
Server 2003 R2 and requires its
[legacy media and key configuration](docs/legacy-windows.md).
Server 2003 R2 is still undergoing VM validation.

Build one profile with `./moxpack.sh build server2025`, list profiles with
`./moxpack.sh profiles`, and inspect deployed templates with `./moxpack.sh status`.
The WinRM profiles require access from the build runner to guest TCP 5986;
Server 2003 R2 uses the Proxmox guest agent. Guests need DHCP, DNS, and outbound
access to their configured update service during provisioning.

For Server 2008 R2 and later and Windows 11, the `media` entries in
`.state/config.json` identify existing Proxmox ISO volume IDs and SHA-256 hashes.
Supply the exact WIM image name with `image_name` when
using media whose edition names differ from the defaults. Media, licenses,
credentials, generated seed ISOs, and logs are never committed to this repository.
The [media staging helper](docs/media-staging.md) uploads licensed ISOs, downloads
the pinned VirtIO drivers, verifies destination hashes, and fills in these entries.

## Licensing and media

The supported final images must be **non-evaluation editions**. Server 2008 R2
and later and Windows 11 profiles include Microsoft's public generic KMS client
setup keys; these select the edition and **do not provide a Windows license or
activation**. Use your legitimate KMS or MAK entitlement. A per-media `product_key`
override stays in your private config. Server 2003 R2 instead requires a private
`product_key_file` matching its edition, architecture, and media channel; see
the [NT5 media and key instructions](docs/legacy-windows.md#server-2003-r2).

Server 2012 R2 media must include the April 2014 Update (KB2919355). Its drivers
are pinned separately from modern Windows. Installation images and VirtIO media
must match their configured hashes. The modern driver ISO is 0.1.285; 2012 R2
uses 0.1.215. The build checks guest driver installation and agent health.

For Insider media, follow [the automated UUP workflow](docs/uup-media.md).
The helper selects the highest available Windows 11 Insider x64 build with a
complete OS payload, locks the UUP UUID and SHA-256 digests, downloads the payloads
from Microsoft, and converts them into an ISO. Linux conversion does not integrate
cumulative updates: its post-install bundle is applied inside Windows and the
final build number is verified. Keep the lock to reproduce the same image later.

The UUP helper also obtains non-evaluation Server 2022 and 2025 Standard media.
For Server 2012 R2, 2016, and 2019, the optional
[official evaluation-media and conversion workflow](docs/evaluation-conversion.md)
downloads Microsoft's installers and configures supported edition conversion.
Conversion requires explicit opt-in; the final audit still rejects evaluation
editions. Neither media path supplies activation or a license.

## What “updated” means

The normal build refreshes the current OS cumulative update from Microsoft's
release history, runs Windows/Microsoft Update repeatedly with reboots, applies
Catalog-only public fixes, then scans again. Server 2012 R2 and 2016 install their
pinned servicing prerequisites and final OS baseline before scanning, avoiding
superseded OS updates. Server 2016 also services its original evaluation media
before edition conversion. Its original Defender platform is upgraded through
Microsoft's required intermediate version before current security intelligence
is installed; each platform transition is verified after a normal reboot.
The scan includes nonsecurity updates and
installed Microsoft component updates. It excludes OS-generation upgrades and
uses separately pinned virtual-device drivers.

Server 2012 R2 targets the ordinary public support baseline through October 10,
2023, plus explicitly configured public exceptions. It does not enroll in paid
ESU. The audit records excluded offers; it never labels an ESU baseline as installed.
See [patch policy and manifests](patches/README.md) for details and prerequisites.

Pass `--locked` to use the checked-in servicing snapshot instead of resolving a
newer cumulative update. Successful builds retain the exact downloaded package
manifest and hashes under `.state/runs/` for reproducibility.

## Verification and output

The build fails if Windows is the wrong generation or architecture, remains an
evaluation edition, has outstanding in-scope updates, requires another reboot,
has the wrong regional settings, or lacks a running QEMU guest agent. It exports
an audit containing the OS build, installed KBs, enabled features, kernel hash,
licensing state, and update-scan results before Sysprep.
It then performs one normal reboot and repeats the full audit before sealing,
so late driver-file replacements must finish. Both audit snapshots are retained.

The generated password is retained in the run's private `credentials.json`.
Generated answer files and seed media also contain it during the build and are
removed after successful clone verification. Failed runs retain those private
inputs for diagnosis.
Temporary installer autologon is removed. Sysprep must finish and Windows must
shut down before Packer converts the VM into a template. A disposable linked clone
then verifies that unattended first boot completes with the expected settings.
If first boot queues driver-file replacements, verification records the exact
rename queue and permits one ordinary clone reboot after all other checks pass.
It must observe a new boot and then pass the complete audit with no pending
reboot. The sealed master stays unchanged.
The temporary build HTTPS listener, firewall rule, and certificate/private key
are removed during sealing; clone verification uses the QEMU guest agent.

Generated files live in `.state/`, which is ignored by Git. Use a private backup
location for that directory: generated answer files necessarily contain the VM's
initial administrator password. Build logs redact the API token and VM password.

The builder refuses to overwrite an existing VMID. Failed builds retain their VM
for inspection; inspect the run log and VM before deleting or selecting another
ID. Existing unrelated VMs, networks, templates, and storage are not modified.

For reuse across nodes, see [template distribution](docs/distribution.md). Build
and patch once, then distribute the verified image and its audit together.

## Development

```sh
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s patches -p 'test_*.py' -v
pwsh -NoLogo -NoProfile -File tests/test_windows_policy.ps1
packer fmt -check windows
```

The original upstream recipes remain under `templates/` for reference. The
supported entry point is `moxpack.sh`, which uses `profiles/`, `windows/`, and
`scripts/windows/`; old evaluation/security-only recipes are not selected by it.

GPL-3.0; see [LICENSE](LICENSE). Upstream attribution and history are preserved.
