# Legacy Windows builds

The Server 2008 R2 SP1 Standard and Server 2003 R2 Enterprise x64 SP2 profiles
have passed fully unattended installation, public updating with normal reboots,
sealing, and fresh-clone verification. The Server 2003 R2 acceptance run used
matching Volume License media and key. Neither path needs a kernel debugger.

## Original media and public updates

Use original Microsoft service-pack media with a verified historical identity.
An archive is a transport source, not evidence that a modified image is patched
correctly. The build applies individually verified Microsoft packages and retains
their identities, hashes, installation results, and post-reboot evidence.

The Server 2008 R2 profile selects `Windows Server 2008 R2 SERVERSTANDARD` from
x64 SP1 media. The original English `en_windows_server_2008_r2_with_sp1_x64_dvd_617601.iso`
has SHA-256 `dfd9890881b7e832a927c38310fb415b7ea62ac5a896671f2ce2a111998f0df8`
and historical SHA-1 `d3fd7bf85ee1d5bdd72de5b2c69a7b470733cd0a`.
It uses SeaBIOS, SATA storage, and the separately pinned Fedora VirtIO 0.1.173
driver media. Stage these with `tools/stage_iso.py --profile server2008r2 ...`
and `--virtio legacy2008`; see [media staging](media-staging.md).

An edition-matching setup key is required. The final answer reuses it in
[Shell-Setup's specialize pass](https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/microsoft-windows-shell-setup-productkey)
so a clone can complete OOBE without an interactive product-key prompt.
[Applying this key is separate from proving activation](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-product-keys-and-activation-auth-phases).

The stock PowerShell 2 bootstrap applies the servicing stack and
[SP1 convenience rollup](https://support.microsoft.com/help/3125574), the
[SHA-2 prerequisites](https://support.microsoft.com/help/4474419), .NET Framework
4.8, and [WMF 5.1](https://www.microsoft.com/en-us/download/details.aspx?id=54616).
A scheduled startup task resumes after each recorded normal reboot. It refuses
to replay an installer whose outcome is uncertain. Only after the runtime
prerequisites pass does the normal Packer/WinRM workflow begin.

Internet Explorer 11's [offline prerequisites](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/browsers/installation/prerequisite-updates-for-ie-11)
and English installer run in separate stages with reboot and version checks.
The final OS target is the publicly available
[KB4539601](https://support.microsoft.com/help/4539601) rollup, kernel build
7601.24545, plus the [January 2020 .NET updates](https://devblogs.microsoft.com/dotnet/net-framework-january-security-and-quality-rollup/).
Windows Update then checks other applicable public software. The ordinary public
cutoff is January 14, 2020; explicitly reviewed public exceptions remain allowed.
Paid ESU enrollment and entitlement bypasses are not part of this workflow.

Before sealing, the Server 2008 R2 path applies the
[documented WMF 5.1 Sysprep prerequisite](https://learn.microsoft.com/en-us/archive/blogs/brandonlinton/sysprep-fails-if-installing-windows-management-framework-5-1):
it initializes `HKLM\SOFTWARE\Microsoft\Windows\StreamProvider\LastFullPayloadTime`
to DWORD zero and records the prior value and verified readback. This lets the
unchanged `Sysprep_Generalize_MiStreamProv` provider perform its cleanup.
The build still requires native Sysprep success, the generalized OOBE image
state, and a separate clone with a new machine SID and completed cleanup.

## Server 2003 R2

This release uses `WINNT.SIF` and matching deployment tools for Sysprep, rather
than the newer XML setup path. Both original installation CDs are required:
CD1 installs the operating system and CD2 supplies R2 components. SP2 media
avoids reinstalling the service pack, but is not itself a final patch baseline.

Supply a private installation-key file matching the selected edition,
architecture, and retail/volume/OEM media channel. Newer Windows Server generic
KMS setup keys do not apply. The key and generated installation media remain in
private ignored storage, and are redacted from ordinary build output.

The automated profile targets **Enterprise x64 SP2**, with separate original
media pins for **retail/MSDN** and **Volume License** in `patches/nt5.json`.
Select `retail` or `volume` to match the key's type in Visual Studio. The x64
product entry is separate from the entry without `x64` in its name. Setup must
receive a key matching the actual media; renaming an ISO does not change its
channel. Microsoft documents these [media and key matching requirements](https://learn.microsoft.com/en-us/troubleshoot/windows-server/licensing-and-activation/change-volume-licensing-product-key).

The volume CD1 is `en_win_srv_2003_r2_enterprise_x64_with_sp2_vl_cd1_x13-48614.iso`;
the retail CD1 is `en_win_srv_2003_r2_enterprise_x64_with_sp2_cd1_x13-06188.iso`.
Their matching SP2 CD2 images contain identical bytes, checked against the same
hash. Other editions and channels need a separately reviewed media profile.

The source and clone audits retain the raw
[Windows Product Activation](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/licwmiprov/win32-windowsproductactivation)
values. Microsoft's non-evaluation sentinel is documented as the largest
unsigned value (`0xffffffff`). Original SP2 x64 `LICWMI.dll` forwards the native
period values unchanged; the pinned Volume License installation reports
`0x7fffffff` for both periods and no activation required. That exact combination
is also accepted, only for volume media with one activation instance. Finite
evaluation periods, other values, and incomplete evidence are rejected.

On the Linux runner, install `xorriso`, `7z`/`7zz`, Clang and LLD (`clang` and
`lld-link` on `PATH`), then set `media.server2003r2` in your private configuration
(normally `.state/config.json`). The following entry belongs inside `media`:

```json
"server2003r2": {
  "edition": "Enterprise",
  "channel": "volume",
  "cd1_path": "/private/en_win_srv_2003_r2_enterprise_x64_with_sp2_vl_cd1_x13-48614.iso",
  "cd2_path": "/private/en_win_srv_2003_r2_enterprise_x64_with_sp2_vl_cd2_x13-68588.iso",
  "product_key_file": "/private/server2003r2-key.txt"
}
```

The key file must belong to the runner's account and have mode `0600` or narrower.
Relative paths resolve against the configuration file. `./moxpack.sh build
server2003r2` verifies both discs, obtains pinned official Fedora drivers and
agent media, expands the matching Microsoft deployment tools, and makes a
private installation DVD. The remaster preserves and independently verifies the
original BIOS boot image and all original files. Packer installs it using IDE
storage and an inbox Intel e1000 driver. No console setup steps are expected.

The separate NT5 provisioner uses the QEMU guest agent and Windows Script Host;
it does not require installing PowerShell or enabling WinRM on Server 2003.
Clang and LLD run only on the build host to compile the native driver installer
and small R2 detection helper
from repository source. The build retains its source, toolchain and executable
hashes and checks its NT5-compatible imports. R2 completion requires a successful
original Disc 2 installer receipt, a later boot, the expected setup registry
values, and Microsoft's native R2 system metric. The source audit and fresh clone
both retain and verify that evidence.

Original SP2 media lacks the certificate roots needed by the pinned Fedora
serial driver. Preparation pins the genuine VeriSign G5 and Thawte timestamp
roots and extracts the exact Red Hat publisher certificate from the pinned
driver catalog. The native installer adds those roots to LocalMachine ROOT and
the publisher to TrustedPublisher. Their bytes, store roles, source and helper
build hashes are retained. The Thawte download has one exact Microsoft HTTP
endpoint exception, bound to its published certificate hash and size; other
downloads retain the HTTPS allowlist.

The installer uses native
[driver signature verification](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/using-setupapi-to-verify-driver-authenticode-signatures)
and installs only the declared hardware ID through
[UpdateDriverForPlugAndPlayDevices](https://learn.microsoft.com/en-us/windows/win32/api/newdev/nf-newdev-updatedriverforplugandplaydevicesw)
with NONINTERACTIVE. Windows retains its signature policy; any required UI or
failed verification stops the build. A normal reboot must precede measurement
of the installed driver version and healthy device state, followed by R2 and
QGA installation and their existing reboot. Every source and clone audit runs
the pinned helper again in read-only verification mode: it checks the existing
certificate stores, the source catalog members and the installed SYS signature.
The measured installed OEM INF and SYS must exactly match the pinned source
SHA-256 hashes and sizes. The raw WMI `IsSigned` boolean is retained separately:
the original NT5 provider reported false for this native Authenticode-trusted
driver, so that flag alone is not the trust decision. Verification must complete
on the audited boot; the original installation receipt cannot substitute for it.
The audit and clone also bind the original driver receipt, exact certificate
roles, helper hash and separate reboot order.
Pre-logon setup uses the original native registry tool to suppress CD1's
interactive CD2 launcher. Bootstrap requires successful captured ADD, QUERY and
wrapper exit codes as well as the typed marker readback; a marker left by the
interactive launcher cannot substitute for successful pre-logon setup. The
explicit R2 installer and completion checks remain mandatory. Pre-logon and
bootstrap output is retained under `C:\Moxpack\private` for failures before QGA
is available.

Disc 2 travels through OEM Setup in a stored ZIP archive because NT5 otherwise
expands its compressed source files while copying them. Bootstrap verifies the
archive and its complete original member inventory, extracts into a fresh
staging directory, and checks every file's original size and SHA-256 before
installation. The source and clone audits retain the archive-bound
`r2-payload.json` extraction receipt.

Payload hashing uses the pinned x64 console executable from the official
[7-Zip Extra release](https://www.7-zip.org/download.html). Its archive and
executable are checked against SHA-256 pins during media preparation; the guest
independently verifies the hashing executable before using it. The original
license accompanies it. This keeps full payload verification practical on the
older script engine without installing a desktop application.
[Legacy Update](https://legacyupdate.net/help/compatibility) provides the update
service compatibility layer; actual updates remain Microsoft packages. The
installer version and hash are pinned, and it runs with documented
[`/S /norestart` flags](https://legacyupdate.net/help/flags). The guest records
the manifest-bound prerequisite sequence before its first online scan:
Legacy Update, then Windows Installer 4.5 **KB942288-v4**, then **KB3072630**,
then Internet Explorer 8 **KB944036**,
with a separately observed normal reboot after each installer. Microsoft
[requires Installer 4.5 before manually installing KB3072630 on Server 2003](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2015/ms15-074),
and [requires a reboot to finish installing 4.5](https://support.microsoft.com/en-us/kb/942288).
The two MSI packages are pinned to their original Microsoft Catalog bytes. Both native
and WOW64 `msi.dll` must reach the expected version after each prerequisite;
the final source and clone audits retain the measured versions and require
at least `4.5.6002.23731` in both locations. These prerequisites do not replace
the complete Windows Update scan and installation loop.

IE8 uses the pinned original Microsoft
[`IE8-WindowsServer2003-x64-ENU.exe`](https://download.microsoft.com/download/7/5/4/754D6601-662D-4E39-9788-6F90D8E5C097/IE8-WindowsServer2003-x64-ENU.exe)
with `/quiet /norestart /update-no`, documented by that package's embedded
`iesetup.exe` help. This avoids the observed WUA IE8 handler failure when
`ForceQuiet` is required. Microsoft's original
[IE8 deployment guide](https://web.archive.org/web/20120623223646id_/http://technet.microsoft.com/en-us/library/cc985359.aspx)
identifies this Server 2003 x64 installer. After its separate normal reboot,
the SYSTEM continuation waits at most ten minutes for Microsoft's setup work:
both native and WOW64 `iexplore.exe` and IE registry versions must equal
`8.0.6001.18702`, and neither registry view may retain `IEPendingReboot` or
`InstallStarted`. No interactive sign-in or manual marker removal is used.
Final source and clone audits require IE8 versions at least that baseline,
completed setup and unchanged source/clone component evidence. The original
installer uses `ie8` as its hotfix registry name, so only this declared
component is excluded from automatic QFE requirements; all other required KBs
and the complete Windows Update convergence audit remain mandatory.

Every update pass sets and reads back Microsoft's
[`IUpdateInstaller2.ForceQuiet`](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iupdateinstaller2-put_forcequiet)
and disables source prompts before scanning. Receipts retain both settings and
each offer's `CanRequestUserInput` flag. That flag means an update can request
input; supported quiet mode can still install it unattended. If an update cannot
honor quiet mode, its failure remains fatal. The build requires successful
aggregate and individual installation results and never retries interactively.
Public eligibility and hidden-update checks remain separate requirements.

Each Windows Update pass has an eight-hour limit, and the host servicing
session has a 24-hour default limit. These are maximum bounds, not expected
durations or a guarantee of convergence. Actions never extend the original
session deadline. Legacy Update [describes slow initial Server 2003 scans](https://legacyupdate.net/help/performance),
and its maintainer has [reported scans exceeding three hours](https://github.com/LegacyUpdate/LegacyUpdate/issues/226).
The prerequisite chain addresses the documented Installer dependency; a fresh
build must establish its actual scan time and full patch result.

The guest records
update identities, results and excluded offers, reboots normally, and repeats
scans to convergence. The ordinary cutoff is July 14, 2015, supplemented by the
explicit public fixes in Microsoft's [June 2017 older-platform guidance](https://support.microsoft.com/help/4025687)
and [May 2019 update](https://support.microsoft.com/help/4500331). Installation of
the last published fix alone is insufficient to establish the patch baseline.

The build must pass its complete audit, another normal reboot and audit, and
then matching NT5 Sysprep. A separate clone must prove a new machine SID,
completed Mini-Setup, retained patch state, and removal of private answer files.
Powering off the source alone is insufficient. Successful clone verification
also removes the private installation DVD from Proxmox storage and the run
directory. Failed runs retain their private evidence for diagnosis. Keep about
8 GiB free on the runner for the additional NT5 media work.

Existing profile VM IDs remain unchanged. With the default base 9200,
Server 2008 R2 uses 9212 and Server 2003 R2 uses 9213.
Use separate free smoke-clone IDs when running builds concurrently.
