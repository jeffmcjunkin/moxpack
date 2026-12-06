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
Windows Update scan. This avoids replaying years of superseded updates. Server
2016 also has a `preconversion` stage, described below. Server 2008 R2 applies
its offline bootstrap prerequisites before scanning. Server 2003 R2 uses a
separate manifest-bound prerequisite sequence before its first scan; see the
[legacy servicing workflow](../docs/legacy-windows.md). The remaining profiles
run Windows Update first to obtain servicing prerequisites, then install the
bundle, reboot, and scan/install again. Every profile still performs the full
applicable-software scan and final verification. The 2025
Catalog entry can contain both checkpoint and target MSUs. The bundle preserves
both and records known checkpoint builds so an already-satisfied checkpoint is
not reinstalled. Installing a new cumulative update does not replace the scan for
.NET and other installed Microsoft components.

Microsoft documents no prerequisite or required restart for
[KB5030329](https://support.microsoft.com/en-us/topic/kb5030329-servicing-stack-update-for-windows-server-2012-r2-september-12-2023-b02ff217-7778-4eaf-9d17-0b42593dd531),
and recommends installing it before
[KB5031419](https://support.microsoft.com/en-us/servicing/os/windows-8-1/2023/10/october-10-2023-kb5031419-monthly-rollup).

Server 2016 installs KB4132216, KB5131083, and KB5062560 in that order before
edition conversion. The original evaluation media at build 14393.693 returned
DISM error 1168 when exporting the target edition's terms. After this supported
servicing baseline, the same key-free GetEula operation succeeded on 14393.8246.
The historical stack precedes later servicing components; Microsoft documents
it as a prerequisite for the [November 2018 stack](https://support.microsoft.com/en-gb/servicing/os/windows/ssu/2018/11/servicing-stack-update-for-windows-server-2016-and-windows-10-version-1607-november-13-2018).
[KB5131083](https://support.microsoft.com/en-us/servicing/os/windows/ssu/2026/11/kb5131083-windows-10-1607-ssu)
is the reviewed current stack, and the [July 2025 CU](https://support.microsoft.com/en-us/servicing/os/windows-10/2025/07/july-8-2025-kb5062560-os-build-14393-8246)
is a documented prerequisite for the [current CU](https://support.microsoft.com/en-us/servicing/os/windows-10/2026/11/kb5131291-windows-10-1607-security-update).
Allow servicing to finish all reboots before conversion: the large update from
the original media can reboot again after management services first return.
This baseline does not lower the final required build or replace Windows Update.
Server 2016 Catalog installation uses the
[QEMU guest agent's local process API](https://www.qemu.org/docs/master/interop/qemu-ga-ref.html#command-guest-exec)
as SYSTEM. The equivalent Packer/WinRM procedure rolled the CU back when the
per-user registry installer could not open Administrator's hive, including a
controlled retry with already-installed servicing stacks. QGA-only diagnostic
servicing succeeded; this identifies a control-path difference, without proving
the precise Windows profile-lifecycle cause. The helper captures WinRM's service
configuration and state, disables and stops it during servicing, then restores
the captured settings after an ordinary reboot and strict persisted-update
verification. It also attempts bounded restoration after failure and records any
restoration error. It never replays an ambiguously executed installation.
After reconnecting Administrator, the preconversion path records that session's
readiness state and performs one normal reboot to finish inbox printer setup,
then strictly verifies the persisted baseline again before edition conversion.
Edition conversion and user-locale configuration still run as Administrator.
No user hive, profile policy, licensing files, or servicing permissions are
manually changed.

Packages without `stage` belong only to `final`. Invoking the installer with
`-Stage preconversion` selects only that stage. Explicit package `minimum_build`
values preserve the baseline boundary independently of the final required build;
an already satisfied KB or cumulative build is skipped. The independent servicing
stacks have no OS-build shortcut: they require installed-KB evidence, and a
not-applicable result remains fatal. Each pass writes `catalog-<stage>-receipt.json`; the
final pass also writes the compatible `catalog-receipt.json`. `--refresh` changes
the final CU while preserving the reviewed prerequisite stages and their build
boundaries. Review those pins when updating the servicing recipe.

After the Server 2016 baseline reboot, the same installer runs with
`-Stage preconversion -VerifyOnly` before conversion. This checks that servicing
has settled and that each prerequisite remains installed or superseded, with any
declared minimum build actually reached. It fails a rolled-back CU even if its
earlier WUSA receipt said success. The separate
`catalog-preconversion-verification.json` records this check and preserves the
original installation receipt.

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
