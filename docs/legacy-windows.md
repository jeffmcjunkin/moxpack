# Legacy Windows builds

Server 2008 R2 integration is undergoing VM validation. Server 2003 R2's NT5
installer path is under development. Neither path needs a kernel debugger.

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

## Server 2003 R2

This release uses `WINNT.SIF` and matching deployment tools for Sysprep, rather
than the newer XML setup path. Both original installation CDs are required:
CD1 installs the operating system and CD2 supplies R2 components. SP2 media
avoids reinstalling the service pack, but is not itself a final patch baseline.

Supply a private installation-key file matching the selected edition,
architecture, and retail/volume/OEM media channel. Newer Windows Server generic
KMS setup keys do not apply. The key and generated installation media remain in
private ignored storage, and are redacted from ordinary build output.

Existing profile VM IDs remain unchanged. With the default base 9200,
Server 2008 R2 uses 9212; 9213 is reserved for the planned Server 2003 R2 profile.
Use separate free smoke-clone IDs when running builds concurrently.
