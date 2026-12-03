# Stage installation media

After [setting up private Proxmox access](proxmox-setup.md), use this helper instead of uploading ISOs through the UI. Run it where the ISO and private configuration are available. Python 3 and SSH are required locally; the Proxmox node needs Python 3, `pvesh`, and `pvesm`. Use existing root SSH access, or passwordless sudo with `--sudo`, and establish trusted SSH host keys first.

```sh
python3 tools/stage_iso.py --profile server2025 \
  --source /path/to/licensed-server2025.iso \
  --ssh-target root@pve.example.com
```

Repeat for each Windows profile. Add `--sha256 EXPECTED_SHA256` to verify against a separately obtained checksum, and `--image-name 'Windows Server 2025 SERVERDATACENTER'` when the media's exact image name differs from the profile default. The helper does not download Windows Server media, convert evaluation editions, or establish licensing entitlement. UUP-generated Windows 11 media can be staged with `--profile windows11-insider`; its [post-install update bundle](uup-media.md) is still required by the build configuration.

The pinned VirtIO images can be downloaded and staged directly:

```sh
python3 tools/stage_iso.py --virtio modern --ssh-target root@pve.example.com
python3 tools/stage_iso.py --virtio legacy --ssh-target root@pve.example.com
```

These download only from the official [Fedora VirtIO archive](https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/archive-virtio/), retain verified downloads in `.state/media/`, and require the SHA-256 values pinned in `config.example.json`. `--source` can supply a previously downloaded VirtIO ISO; the same pin is enforced. A blocked or incomplete download fails verification instead of being staged.

Use `--config /path/to/config.json` for another private configuration and `--jump root@bastion.example.com` for a jump host. The final SSH endpoint must be the configuration's `proxmox_node`; reaching another cluster node is rejected. The selected `proxmox_iso_storage_pool` must be active and support ISO content there.

Add `--known-hosts /path/to/verified-known-hosts` to use an existing host-key file for the destination without editing your managed SSH files. `StrictHostKeyChecking=yes` remains enabled; obtain and verify the keys through an already trusted connection first. When using `--jump`, SSH's separate connection to the bastion uses that host's normal SSH configuration and trust settings.

The helper computes the source SHA-256, transfers to its own temporary file, verifies the upload, and publishes a content-named ISO without replacing existing files. An identical existing ISO is reused; conflicting content or symlinks are rejected. Only after verifying the destination does it atomically update the selected `media` or `virtio` entry in the private configuration, with file mode `0600`. Other media entries and credentials are preserved and are never printed. An interrupted transfer cannot publish partial media; abrupt SSH termination may leave a `.moxpack-upload-*.part` file for later inspection.
