packer {
  required_version = ">= 1.14.0"
  required_plugins {
    proxmox = {
      version = "= 1.2.4"
      source  = "github.com/hashicorp/proxmox"
    }
  }
}

locals {
  service_command = "python3 '${replace("${path.root}/../tools/service_nt5.py", "'", "'\\''")}' --api-url '${replace(var.proxmox_api_url, "'", "'\\''")}' --token-id '${replace(var.proxmox_api_token_id, "'", "'\\''")}' --node '${replace(var.proxmox_node, "'", "'\\''")}' --vm-id ${var.vm_id} --vm-name '${replace(var.vm_name, "'", "'\\''")}' --manifest '${replace(var.nt5_manifest, "'", "'\\''")}' --bootstrap-manifest '${replace(var.nt5_bootstrap_manifest, "'", "'\\''")}' --output '${replace(var.artifact_dir, "'", "'\\''")}' ${var.proxmox_skip_tls_verify ? "--insecure" : ""}"
}

source "proxmox-iso" "windows" {
  proxmox_url              = var.proxmox_api_url
  username                 = var.proxmox_api_token_id
  token                    = var.proxmox_api_token_secret
  insecure_skip_tls_verify = var.proxmox_skip_tls_verify
  node                     = var.proxmox_node
  pool                     = var.proxmox_pool
  vm_id                    = var.vm_id
  vm_name                  = var.vm_name
  template_description     = "Moxpack server2003r2; public updates; en-US; Pacific Standard Time. See the build and clone audits for exact evidence."
  tags                     = "moxpack;server2003r2"
  cores                    = var.vm_cpu_cores
  memory                   = var.vm_memory
  cpu_type                 = "kvm64"
  os                       = "w2k3"
  machine                  = "pc"
  bios                     = "seabios"
  qemu_agent               = true
  onboot                   = false
  task_timeout             = "30m"
  disks {
    type         = "ide"
    storage_pool = var.proxmox_storage_pool
    format       = var.proxmox_storage_format
    disk_size    = var.vm_disk_size
  }
  network_adapters {
    model    = "e1000"
    bridge   = var.network_bridge
    vlan_tag = var.vlan_tag
  }
  boot_iso {
    type             = "ide"
    index            = 2
    iso_url          = var.iso_url
    iso_checksum     = var.iso_checksum
    iso_storage_pool = var.proxmox_iso_storage_pool
    unmount          = true
  }
  boot         = "order=ide0;ide2"
  boot_wait    = "2s"
  boot_command = ["<enter><wait1><enter><wait1><enter><wait1><enter><wait1><enter>"]
  communicator = "none"
}

build {
  sources = ["source.proxmox-iso.windows"]
  # This host process owns update/reboot convergence and waits for reseal
  # shutdown. Acceptance additionally requires the disposable clone proof.
  provisioner "shell-local" {
    environment_vars = ["PROXMOX_API_TOKEN=${var.proxmox_api_token_secret}"]
    inline           = [local.service_command]
  }
}
