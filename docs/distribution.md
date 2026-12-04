# Distributing templates across a Proxmox cluster

Keep a versioned master for each successful build, including its `audit.json`,
`clone-audit.json`, input manifest and package manifest. Never update a master in
place while linked clones use it. Build a replacement with a new VMID and retain
the old master until its clones are retired.

For Server 2003 R2, also retain the original private run directory, including
`service-nt5.json`, `driver-install.json`, `r2-payload.json`, `r2-install.json`, both source audits,
the inventory and Windows Update evidence,
and `nt5/manifest.json` with its retained rendered overlay. Keep these files
unchanged: restored copies use the original evidence and record their new
Proxmox location separately.
Each fresh NT5 clone independently rechecks the installed driver's native
catalog trust, exact INF/SYS bytes and device health on its own boot. Preserve
the raw WMI signature observation and fresh verification in its clone audit.

## Shared VM storage

If every node can access the same VM storage, keep one template per OS on that
storage and create clones on the desired node. This avoids a separate copy of
each master on every node. A linked clone stays on the base image's storage; a
full clone is independent and can use a different compatible storage.

Proxmox's cross-node clone target requires the source disks to be on shared
storage accessible to the target. An identically named `local-lvm` storage on two
nodes is still two independent storage devices. See the official
[copy and clone documentation](https://github.com/proxmox/pve-docs/blob/master/qm.adoc#copies-and-clones).

## Local VM storage on each node

Create one backup of the verified, stopped master and restore it to each node
using a different cluster-wide VMID. Use Proxmox Backup Server when available:
its deduplicated backup chunks are useful for successive image versions. A
compressed `vzdump` archive on shared NFS is a straightforward alternative.
Both preserve VM configuration along with disks, including EFI and TPM state.
See the official [backup and restore documentation](https://github.com/proxmox/pve-docs/blob/master/vzdump.adoc).

Example commands, run on the respective Proxmox nodes after replacing every
placeholder:

```sh
# Source node: back up the stopped, verified template to existing backup storage.
vzdump SOURCE_VMID --storage BACKUP_STORAGE --mode stop --compress zstd

# Target node: restore the resulting archive to an unused VMID and local disks.
# ARCHIVE is an accessible archive path or a backup storage volume identifier.
qmrestore ARCHIVE TARGET_VMID --storage TARGET_STORAGE --unique 1
qm set TARGET_VMID --name moxpack-PROFILE-BUILD-NODE
qm config TARGET_VMID
```

Use an exact repository profile ID for `PROFILE`, such as `server2016`,
`server2003r2`, or `windows11-insider`, and preserve matching profile tags.
A template backup normally restores as a template. Confirm `template: 1` in the
restored configuration; if absent, convert the stopped restored VM with
`qm template TARGET_VMID`. Do not boot the master itself. Validate first boot on
each new CPU/storage configuration with the appropriate disposable clone
verifier below before creating working clones locally.

If the archive storage is not shared, transfer the completed archive once to
each target and verify its SHA-256 before restoring. Preserve the original
`vzdump-qemu-...vma.zst` filename: `qmrestore` uses its naming pattern to identify
the backup format. Do not copy live disk files
or hand-copy VM configuration into `/etc/pve`; Proxmox should allocate disk
identifiers and register the restored guest.

Plan capacity using actual allocated disk data, backup size and expected clone
growth. Keep templates and backups private: they contain installed Windows and
the generated initial administrator credentials. This public repository contains
only the build tooling, not images or credentials.

Storage replication serves VM availability; it is not a replacement for a
catalog of independently addressable templates on every node.

### Restore without target archive staging

The archive-storage workflow above remains the default. When target root space
is limited, stream a completed `.vma.zst` archive whose SHA-256 and full VMA
integrity have already been verified. Check the target's `qmrestore help` for
stdin support: the [CLI accepts `-`](https://github.com/proxmox/qemu-server/blob/master/src/PVE/CLI/qmrestore.pm),
and the installed `PVE/QemuServer.pm` [restore implementation](https://github.com/proxmox/qemu-server/blob/master/src/PVE/QemuServer.pm)
feeds stdin to the VMA extractor. Decompress the stream before `qmrestore`,
whose stdin expects raw VMA.

Run from the host holding the verified archive, replacing every placeholder and
confirming the target VMID is unused:

```sh
ssh root@TARGET_NODE \
  'bash -o pipefail -c "zstd -dc | qmrestore - TARGET_VMID --storage TARGET_STORAGE --unique 1 --start 0"' \
  < "ARCHIVE"
```

Require a zero SSH exit status; `pipefail` also makes decoder or restore failures
fail the command. On failure, retain logs and inspect the owned partial restore
before cleanup and a fresh retry. Confirm the restored master is a stopped
template, preserve the original audit and seal unchanged, and run the fresh-clone
verification below, including the original audit hash, new SID and cleanup gates.

## Verify each restored template

Run the appropriate verifier from a checkout with API access to the target
cluster. In `PRIVATE_TARGET_CONFIG`, set `proxmox_node` to the restored template's
owning node and `smoke_vmid` to an unused cluster-wide VMID outside the configured
template IDs. Its API credentials must permit cloning that template and creating,
starting, inspecting and deleting the disposable clone, with access to the
configured storage and `proxmox_pool` (default `moxpack`). Both verifiers create
the disposable clone on the template's owning node; they do not select another
node for cross-node verification.

Replace all placeholders below. Use a new private output path for each check,
retain the original build evidence, and require both `passed: true` and
`clone_removed: true` in the resulting receipt before accepting the copy.

### Server 2008 R2 and later, and Windows 11 Insider

```sh
python3 tools/verify_clone.py \
  --config PRIVATE_TARGET_CONFIG \
  --template TARGET_VMID \
  --output NEW_PRIVATE_VERIFICATION_JSON
```

This checks the clone's actual runtime against its embedded source audit and
seal. Also compare the embedded audit's SHA-256 with the unchanged `audit.json`
from the original successful build to establish that it came from the intended
master. `SOURCE_AUDIT_JSON` is that original downloaded file, with its original
bytes and encoding:

```sh
python3 - SOURCE_AUDIT_JSON NEW_PRIVATE_VERIFICATION_JSON <<'PY'
import hashlib
import json
import sys
from pathlib import Path

expected = hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest()
receipt = json.loads(Path(sys.argv[2]).read_text())
if receipt.get('passed') is not True or receipt.get('clone_removed') is not True:
    raise SystemExit('Restored clone verification or cleanup did not pass')
if receipt.get('guest', {}).get('audit_sha256') != expected:
    raise SystemExit('Restored clone does not match the original audit')
print('Verified original audit and restored clone')
PY
```

### Server 2003 R2

```sh
python3 tools/verify_nt5_clone.py \
  --config PRIVATE_TARGET_CONFIG \
  --template TARGET_VMID \
  --source-run ORIGINAL_PRIVATE_RUN \
  --origin-node ORIGINAL_NODE \
  --origin-vmid ORIGINAL_VMID \
  --output NEW_PRIVATE_VERIFICATION_JSON
```

`ORIGINAL_NODE` and `ORIGINAL_VMID` must match `node` and `vmid` in the untouched
original `service-nt5.json`. `ORIGINAL_PRIVATE_RUN` may be a retained copy of the
original artifacts with the same contents and directory layout. It can remain on
one verification runner; each Proxmox node does not need its own copy. Do not
rewrite the journal or manifests to describe the restored template.

The verifier binds the clone to the original audit, Windows Update and seal
receipt bytes, and still checks the new SID, actual runtime, first-boot cleanup,
unchanged stopped destination template and disposable clone ownership. Its
receipt records `origin.node`, `origin.vmid`, the exact original journal's
`origin.journal_sha256`, and the restored template's `destination` identity.

The initial build workflow is unchanged: without `--source-run`, evidence comes
from the output directory; without the paired origin options, the source journal
must match the configured node and `--template`. Supply both origin options when
the restored template has a different node or VMID.
