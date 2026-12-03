# Distributing templates across a Proxmox cluster

Keep a versioned master for each successful build, including its `audit.json`,
`clone-audit.json`, input manifest and package manifest. Never update a master in
place while linked clones use it. Build a replacement with a new VMID and retain
the old master until its clones are retired.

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
qm set TARGET_VMID --name moxpack-OS-BUILD-NODE
qm config TARGET_VMID
```

A template backup normally restores as a template. Confirm `template: 1` in the
restored configuration; if absent, convert the stopped restored VM with
`qm template TARGET_VMID`. Do not boot the master itself. Create a disposable
clone to validate first boot on each new CPU/storage configuration, then create
working clones locally. The repository's `tools/verify_clone.py` accepts a
private config selecting that node and the restored template VMID.

If the archive storage is not shared, transfer the completed archive once to
each target and verify its SHA-256 before restoring. Do not copy live disk files
or hand-copy VM configuration into `/etc/pve`; Proxmox should allocate disk
identifiers and register the restored guest.

Plan capacity using actual allocated disk data, backup size and expected clone
growth. Keep templates and backups private: they contain installed Windows and
the generated initial administrator credentials. This public repository contains
only the build tooling, not images or credentials.

Storage replication serves VM availability; it is not a replacement for a
catalog of independently addressable templates on every node.
