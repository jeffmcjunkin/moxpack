# Proxmox setup

Run this optional helper once from the machine where Packer will run. It creates a dedicated Proxmox user, resource pool and privilege-separated API token, and writes configuration under the repository's ignored `.state/` directory. It does not install software, change networking, create VMs, or alter existing accounts.

The build runner needs network access to the Proxmox HTTPS API and to the guests' WinRM HTTPS port 5986. The selected bridge should supply DHCP and outbound access to Microsoft update services. An SSH jump host gets the setup command to Proxmox; it does not automatically route Packer or WinRM through SSH.

Use an existing root SSH login, or a user with passwordless sudo and `--sudo`. Establish and verify SSH host-key trust normally first: the helper uses strict host-key checking and non-interactive authentication.

```bash
python3 tools/setup_proxmox.py \
  --ssh-target root@pve.example.com \
  --api-url https://pve.example.com:8006/api2/json \
  --node pve \
  --storage local-lvm \
  --iso-storage local \
  --bridge vmbr0
```

Add `--dry-run` to inspect the exact permission plan without changes. For a cluster reachable through another host, add `--jump root@bastion.example.com`. The SSH endpoint can be any node in the same cluster; `--node` selects the actual build node.

TLS certificate verification stays enabled. Install the cluster CA in the runner's trust store or use a trusted certificate. `--insecure` explicitly opts out of API certificate verification for a private setup. It does not change SSH host-key verification.

The helper verifies that the node is online, the selected storages support their intended content, and the bridge is active. It chooses six consecutive unused cluster VMIDs starting at 10000, or checks an explicit `--vmid-base`. This is an availability check, not an ID reservation; the build command must check for collisions again before creating each VM.

## Permissions

The same scopes are granted to the dedicated user and its privilege-separated token:

| Scope | Built-in roles | Purpose |
|---|---|---|
| `/` | `PVEAuditor` | Discover nodes, storage and VM state. |
| `/pool/moxpack` | `PVEVMAdmin`, `PVEPoolAdmin` | Build, inspect, stop and manage VMs inside the dedicated pool. |
| `/storage/<iso-storage>` | `PVEDatastoreAdmin` | Upload and manage installer/seed ISOs in the selected storage. |
| `/storage/<disk-storage>` | `PVEDatastoreUser` | Allocate VM disks in the selected storage. |
| `/sdn/zones/localnetwork` | `PVESDNUser` | Attach VM network interfaces to local bridges. |

The helper does not grant `Administrator` or `PVEAdmin`. Storage management permissions apply to the chosen storage, so choose an ISO storage appropriate for this build account. Custom scopes can be provisioned manually instead; the rest of Moxpack only needs a compatible private configuration.

## Private output

- `.state/config.json` contains the settings expected by `tools/build.py` and points to the token file.
- `.state/proxmox-api.token` contains the token value, with mode `0600`. It is never printed.
- `.state/proxmox-setup-receipt.json` records the account, pool and token identifier without the token value.
- `.state/` has mode `0700`. Use `--state-dir` to choose another private location, such as `/opt/moxpack/.state` when the repository lives under `/opt/moxpack`.

The generated configuration retains the media entries from `config.example.json`. Fill in the actual ISO volume IDs and SHA-256 hashes before building. No installation media or Windows licensing entitlement is supplied by this helper.

Existing users, pools, configuration files and token files cause setup to stop before mutations. It never silently adopts an account or replaces a token. Choose distinct `--user`, `--pool`, `--token-id` and `--state-dir` values for another independent installation.

If a command fails after setup has begun, inspect the private receipt and the new dedicated account/pool. Already-created resources are deliberately left intact, and any saved token remains in its private file. Revoke the newly created token and remove only the newly created account/pool if you choose to restart setup. Do not remove a pool that has since acquired VMs.

The permission and token behavior follows the [Proxmox user-management documentation](https://github.com/proxmox/pve-docs/blob/master/pveum.adoc) and [CLI reference](https://github.com/proxmox/pve-docs/blob/master/generated/pveum.1-synopsis.adoc).
