# Official evaluation sources and explicit edition conversion

The default build path stages an existing licensed, non-evaluation ISO. When
supported edition conversion is explicitly intended, the optional helper obtains
English x64 evaluation media directly from Microsoft's Evaluation Center:

```sh
python3 tools/eval_media.py server2012r2 server2016 server2019 --output .state/media
```

It needs Python 3, curl, 7-Zip (`7z`) and wimlib (`wimlib-imagex`). Downloads run in up
to three concurrent jobs; use `--jobs 1` to limit bandwidth. The helper never
creates VMs, uploads media, changes the main configuration, or activates Windows.

Sources are the official download pages for [Server 2012 R2](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2012-r2),
[Server 2016](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2016)
and [Server 2019](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2019).
The helper verifies the expected English ISO link remains on its source page,
follows only Microsoft HTTPS redirects, and records the resolved URL and HTTP
headers. ETags are treated only as opaque version identifiers and sent back in
`If-Match` requests. These older Evaluation Center pages do not publish an
independent SHA256 checksum. The helper checks the HTTP Content-Length, computes
complete-file SHA256/SHA1 hashes twice to check read stability, and pins those hashes in an acquisition receipt
for subsequent reuse and staging. A computed receipt is not a Microsoft-published
digest; the evidence records that distinction explicitly.

Interrupted downloads retain a private partial file and source fingerprint. A
rerun resumes only when URL, expected size and ETag still match. Downloads have
three bounded attempts and a one-hour limit per attempt. Existing complete ISOs
are rehashed before reuse. A corrupt complete transfer is never published as an
ISO when a pinned receipt is available. WIM verification must also succeed before
media is reported ready. No unofficial mirrors are used.

The helper extracts `sources/install.wim` into its own disk-backed scratch
directory, verifies WIM integrity, and records every image's name, index, edition,
architecture, language and version. It selects only `ServerStandardEval`, x64,
en-US, and the Desktop installation type. Server 2012 R2 additionally requires
KB2919355 servicing-package manifests inside that selected image; the guest
bootstrap subsequently requires the update to be installed. The ISO is rehashed
after WIM inspection before ready evidence or conversion snippets are published.

To also prepare the supported conversion configuration, explicitly accept the
license terms:

```sh
python3 tools/eval_media.py server2012r2 server2016 server2019 \
  --output .state/media --accept-eula
```

For each profile this produces:

- `<profile>-eval-en-us-x64.iso`, with checked source length and computed SHA256.
- `<profile>-eval-en-us-x64.iso.hashes.json`, the pinned acquisition receipt.
- `<profile>.source.json`, the source page, redirect chain and HTTP headers.
- `<profile>.evidence.json`, exact ISO hashes and selected WIM metadata.
- `<profile>.wim.xml` and `<profile>.wim-verify.log`, inspection evidence.
- `<profile>.media-config.json`, a private fragment to merge into your chosen
  configuration after staging the ISO on the selected node.
- `<profile>.conversion-key.txt`, the profile's matching GVLK, stored separately
  with mode 0600. No product key is printed by the helper.

The snippets name the intended Proxmox ISO volume; `--iso-storage STORAGE` changes
the storage label. They do not upload the file or select a build node. Use the
normal [media staging workflow](media-staging.md), retain the snippet's exact
`image_name`, and merge its `evaluation` and `conversion` fields into the selected
profile. Keep private key paths accessible from the machine running `build.py`.

During the unattended installation, evaluation media installs without a
non-evaluation setup key. The initialization script then queries DISM's current
edition and allowed target editions. Only an advertised `ServerStandard` target
can be selected; conversion on a domain controller is rejected. The script first
uses DISM `/GetEula` to export and hash the target edition's license terms. If
that fails, it stops before any product-key mutation. It then calls
`DISM /Online /Set-Edition:ServerStandard /ProductKey:<private-key> /AcceptEula
/NoRestart`, records the result without the key, removes the temporary guest key
file and lets Packer reboot. Its private DISM diagnostic logs redact the exact
supplied key on both success and failure. Final verification rejects any remaining evaluation
edition. This follows Microsoft's documented [edition-conversion procedure](https://learn.microsoft.com/en-us/windows-server/get-started/upgrade-conversion-options)
and the archived [Server 2012 R2 conversion procedure](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn303416%28v%3Dws.11%29).

The profile keys are Microsoft's published [Generic Volume License Keys](https://learn.microsoft.com/en-us/windows-server/get-started/kms-client-activation-keys).
A GVLK selects the KMS client licensing channel; it does not itself activate
Windows or supply a license entitlement. Conversion and activation are separate.
No activation command, public KMS service or activation bypass is used. The
normal image audit records the actual licensing status independently of the
non-evaluation edition check.

An acquisition on 2026-12-03 produced these complete-file receipts from the
official sources above. All three ISOs passed repeated hash reads and WIM
resource verification. These are observed hashes, not a claim that Microsoft
published an independent checksum list.

| Profile | Selected WIM image (index 2) | WIM build | Bytes | Computed SHA256 |
| --- | --- | --- | ---: | --- |
| `server2012r2` | `Windows Server 2012 R2 SERVERSTANDARD` | `9600.17031` | 4,542,291,968 | `6612b5b1f53e845aacdf96e974bb119a3d9b4dcb5b82e65804ab7e534dc7b4d5` |
| `server2016` | `Windows Server 2016 SERVERSTANDARD` | `14393.0` | 6,972,221,440 | `1ce702a578a3cb1ac3d14873980838590f06d5b7101c5daaccbac9d73f1fb50f` |
| `server2019` | `Windows Server 2019 SERVERSTANDARD` | `17763.3650` | 5,652,088,832 | `6dae072e7f78f4ccab74a45341de0d6e2d45c39be25f1f5920a2ab4f51d7bcbb` |

The selected images are all `ServerStandardEval`, Desktop, x64, and en-US.
The Server 2012 R2 image contains the KB2919355 servicing-package manifests.
The build still checks the installed prerequisite and the final non-evaluation,
patched guest independently.
