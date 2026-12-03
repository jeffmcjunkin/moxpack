# Public Windows patch bundles

The normal Windows Update loop is necessary but does not include every public
out-of-band release. `resolve.py` resolves the additional packages in
`catalog.json` against the Microsoft Update Catalog and writes a portable bundle:

```sh
python3 patches/resolve.py --profile server2025 --output .state/patches/server2025 --refresh
```

It uses only Python's standard library. `--refresh` selects the latest cumulative
update from [Microsoft's Windows Server release history](https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info)
for Server 2016, 2019, 2022, or 2025. Omit that flag to reproduce the checked-in
servicing snapshot. `--metadata-only` checks resolution without downloading or
writing files. Package downloads are checked against the digests supplied by the
Catalog over HTTPS, cached, and assigned SHA-256 hashes for guest-side checking.
The resolver fails on ambiguous product/architecture matches or corrupt files.
The guest's Windows servicing stack verifies each package's embedded signature.

Server 2012 R2 installs the pinned KB5030329 servicing stack and KB5031419 final
public rollup after initialization/conversion and its reboot, before the first
Windows Update scan. This avoids replaying years of superseded updates. Other
profiles run Windows Update first to obtain servicing prerequisites, then install
the bundle, reboot, and scan/install again. Every profile still performs the full
applicable-software scan and final verification. The 2025
Catalog entry can contain both checkpoint and target MSUs. The bundle preserves
both and records known checkpoint builds so an already-satisfied checkpoint is
not reinstalled. Installing a new cumulative update does not replace the scan for
.NET and other installed Microsoft components.

Microsoft documents no prerequisite or required restart for
[KB5030329](https://support.microsoft.com/en-us/topic/kb5030329-servicing-stack-update-for-windows-server-2012-r2-september-12-2023-b02ff217-7778-4eaf-9d17-0b42593dd531),
and recommends installing it before
[KB5031419](https://support.microsoft.com/en-us/servicing/os/windows-8-1/2023/10/october-10-2023-kb5031419-monthly-rollup).

The first-party installer and audit use these rules:

- Scan applicable, nonhidden **software** updates. All update classifications,
  including nonsecurity fixes, are included. Virtual drivers are pinned elsewhere.
- Exclude the **Upgrades** classification to preserve the requested Windows
  release. Windows Server 2019/2022 can otherwise be offered Server 2025 itself.
- For Server 2012 R2, the ordinary public-update boundary is October 10, 2023.
  Monthly updates use their release month in the title, so republishing an old
  update does not incorrectly exclude it. The last deployment timestamp alone
  cannot prove an undated update's original release date: ambiguous post-EOS
  updates fail the build and need a source-backed `public_exception_kbs` entry.
  Explicitly reviewed bundle packages and independently serviced definition/MSRT
  updates are included. Required public packages are checked separately. This
  fork does not enroll in paid ESU or bypass entitlement.
- Use Server 2012 R2 media containing the April 2014 Update (KB2919355), either
  licensed non-evaluation media or the explicitly opted-in supported edition
  conversion described in `docs/evaluation-conversion.md`. The guest fails early
  with a clear message if this prerequisite is
  absent. KB5030329 and KB5031419 provide the documented servicing-stack/final
  ordinary monthly-rollup baseline; the subsequent scan covers other components.
- Insider build-specific MSUs and expected build numbers come from the UUP media
  tool. Its `post-install-updates.json` uses the same bundle schema.

`Test-WindowsImage.ps1` writes `C:\ProgramData\Moxpack\audit.json`. It requires a
successful Windows Update scan with no remaining in-scope updates, the requested
Windows generation and minimum patch build, required KBs, a non-evaluation x64
edition, US locale/keyboard, Pacific timezone, running QGA, and no pending reboot.
It records exclusions, installed KBs, features, kernel hash, and license state.
Activation state is recorded separately from the non-evaluation edition check:
installation with a generic KMS client setup key does not activate Windows.

The audit is downloaded before sealing. `Seal-WindowsImage.ps1` refuses a failed
audit, changed build, pending reboot, missing answer file, or enabled autologon;
then removes bootstrap autologon state and invokes Sysprep. The build runner must
also boot a disposable clone to verify the post-Sysprep result.

Run resolver tests with:

```sh
python3 -m unittest discover -s patches -p 'test_*.py' -v
```
