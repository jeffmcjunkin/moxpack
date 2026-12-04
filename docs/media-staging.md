# Stage installation media

After [setting up private Proxmox access](proxmox-setup.md), use this helper instead of uploading ISOs through the UI. Run it where the ISO and private configuration are available. Python 3 and SSH are required locally; the Proxmox node needs Python 3, `pvesh`, and `pvesm`. Use existing root SSH access, or passwordless sudo with `--sudo`, and establish trusted SSH host keys first.

```sh
python3 tools/stage_iso.py --profile server2025 \
  --source /path/to/licensed-server2025.iso \
  --ssh-target root@pve.example.com
```

Repeat for the Server 2008 R2 and later profiles, and Windows 11, that you plan to build.
Server 2003 R2 instead uses [two local CDs and a private key file](legacy-windows.md);
`stage_iso.py` deliberately rejects that profile.

Add `--sha256 EXPECTED_SHA256` to verify against a separately obtained checksum.
Use `--image-name` when the matching edition's exact WIM image name differs from
the profile default, such as `--image-name 'Windows Server 2025 ServerStandard'`
for UUP-generated Standard media. This option does not change the installation
key; selecting another edition also requires its matching private
`media.PROFILE.product_key` configuration. The helper does not download Windows
Server media, convert evaluation editions, or establish licensing entitlement.
UUP-generated Windows 11 media can be staged with `--profile windows11-insider`;
its [post-install update and inbox-app configuration](uup-media.md) is still required.

The pinned VirtIO images can be downloaded and staged directly:

```sh
python3 tools/stage_iso.py --virtio modern --ssh-target root@pve.example.com
python3 tools/stage_iso.py --virtio legacy --ssh-target root@pve.example.com
```

`modern` serves Server 2016 and later and Windows 11; `legacy` serves Server
2012 R2. Server 2008 R2 requires its separate pinned driver image:

```sh
python3 tools/stage_iso.py --virtio legacy2008 --ssh-target root@pve.example.com
```

These download only from the official [Fedora VirtIO archive](https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/archive-virtio/), retain verified downloads in `.state/media/`, and require the SHA-256 values pinned in `config.example.json`. `--source` can supply a previously downloaded VirtIO ISO; the same pin is enforced. A blocked or incomplete download fails verification instead of being staged. Server 2003 R2 obtains its pinned drivers during its separate private media preparation.

Use `--config /path/to/config.json` for another private configuration and `--jump root@bastion.example.com` for a jump host. The final SSH endpoint must be the configuration's `proxmox_node`; reaching another cluster node is rejected. The selected `proxmox_iso_storage_pool` must be active and support ISO content there.

Add `--known-hosts /path/to/verified-known-hosts` to use an existing host-key file for the destination without editing your managed SSH files. `StrictHostKeyChecking=yes` remains enabled; obtain and verify the keys through an already trusted connection first. When using `--jump`, SSH's separate connection to the bastion uses that host's normal SSH configuration and trust settings.

The helper computes the source SHA-256, transfers to its own temporary file, verifies the upload, and publishes a content-named ISO without replacing existing files. An identical existing ISO is reused; conflicting content or symlinks are rejected. Only after verifying the destination does it atomically update the selected `media` or `virtio` entry in the private configuration, with file mode `0600`. Other media entries and credentials are preserved and are never printed. An interrupted transfer cannot publish partial media; abrupt SSH termination may leave a `.moxpack-upload-*.part` file for later inspection.
