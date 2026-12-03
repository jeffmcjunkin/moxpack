packer {
  required_version = ">= 1.14.0"
  required_plugins {
    proxmox = {
      version = "= 1.2.4"
      source  = "github.com/hashicorp/proxmox"
    }
    windows-update = {
      version = "= 0.18.6"
      source  = "github.com/rgl/windows-update"
    }
  }
}

locals {
  # Feature upgrades are a different Windows generation, not missing patches.
  update_filters = [
    "include:(& { param($u) . 'C:/ProgramData/Moxpack/scripts/UpdatePolicy.ps1'; Test-MoxpackUpdateIncluded -Update $u -ProfileId '${var.profile_id}' -ManifestPath 'C:/ProgramData/Moxpack/patches/bundle.json' } $_)"
  ]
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
  template_description     = "Moxpack ${var.profile_id}; verified public updates; en-US; Pacific Standard Time. See the build audit for exact package versions."
  tags                     = "moxpack;${var.profile_id}"
  cores                    = var.vm_cpu_cores
  memory                   = var.vm_memory
  cpu_type                 = "host"
  os                       = var.os
  machine                  = var.machine
  bios                     = var.bios
  qemu_agent               = true
  onboot                   = false
  task_timeout             = "30m"

  dynamic "efi_config" {
    for_each = var.bios == "ovmf" ? [1] : []
    content {
      efi_storage_pool  = var.proxmox_storage_pool
      efi_format        = var.proxmox_storage_format
      efi_type          = "4m"
      pre_enrolled_keys = true
    }
  }
  dynamic "tpm_config" {
    for_each = var.tpm ? [1] : []
    content {
      tpm_storage_pool = var.proxmox_storage_pool
      tpm_version      = "v2.0"
    }
  }

  disks {
    type         = "sata"
    storage_pool = var.proxmox_storage_pool
    format       = var.proxmox_storage_format
    disk_size    = var.vm_disk_size
    discard      = true
    ssd          = true
  }
  network_adapters {
    model    = "virtio"
    bridge   = var.network_bridge
    vlan_tag = var.vlan_tag
  }
  boot_iso {
    type         = "sata"
    index        = 1
    iso_file     = var.iso_file
    iso_checksum = var.iso_checksum
    unmount      = true
  }
  additional_iso_files {
    type             = "sata"
    index            = 2
    iso_storage_pool = var.proxmox_iso_storage_pool
    cd_label         = "MOXPACK"
    cd_files         = ["${var.seed_dir}/*"]
    unmount          = true
  }
  additional_iso_files {
    type         = "sata"
    index        = 3
    iso_file     = var.virtio_iso_file
    iso_checksum = var.virtio_iso_checksum
    unmount      = true
  }
  # Empty disk falls back to the installer; subsequent reboots boot Windows.
  boot         = "order=sata0;sata1"
  boot_wait    = "2s"
  boot_command = ["<enter><wait1><enter><wait1><enter><wait1><enter><wait1><enter><wait1><enter><wait1><enter><wait1><enter>"]

  communicator   = "winrm"
  winrm_username = "Administrator"
  winrm_password = var.vm_password
  winrm_use_ssl  = true
  winrm_insecure = true # Initial guest certificate is generated at first boot.
  winrm_port     = 5986
  winrm_timeout  = "90m"

}

build {
  sources = ["source.proxmox-iso.windows"]

  # Finish driver/MSI servicing before DISM changes the installed edition.
  provisioner "windows-restart" {
    restart_timeout = "30m"
  }
  # Original 2016 evaluation media needs its servicing prerequisites before
  # supported edition conversion can export the target edition's license.
  provisioner "powershell" {
    except            = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    elevated_user     = var.profile_id == "server2016" ? "SYSTEM" : "Administrator"
    elevated_password = var.profile_id == "server2016" ? "" : var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-CatalogUpdates.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -Stage preconversion"
    ]
  }
  provisioner "windows-restart" {
    except          = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    restart_timeout = "45m"
    # CBS can return WinRM briefly before initiating a second servicing reboot.
    check_registry = true
  }
  # A successful installer exit can still be followed by a rollback at boot.
  # Verify the serviced baseline before diagnosing or attempting conversion.
  provisioner "powershell" {
    except            = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-CatalogUpdates.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -Stage preconversion -VerifyOnly"
    ]
  }
  provisioner "powershell" {
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Initialize-Windows.ps1' -ProfileId '${var.profile_id}'"
    ]
  }
  provisioner "windows-restart" {
    restart_timeout = "30m"
  }
  # These profiles carry their complete prerequisite chain. Apply the final
  # baseline first so Windows Update need not replay superseded OS updates.
  provisioner "powershell" {
    except            = contains(["server2012r2", "server2016"], var.profile_id) ? [] : ["proxmox-iso.windows"]
    elevated_user     = var.profile_id == "server2016" ? "SYSTEM" : "Administrator"
    elevated_password = var.profile_id == "server2016" ? "" : var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-CatalogUpdates.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json'"
    ]
  }
  provisioner "windows-restart" {
    except          = contains(["server2012r2", "server2016"], var.profile_id) ? [] : ["proxmox-iso.windows"]
    restart_timeout = "45m"
    check_registry  = true
  }
  provisioner "windows-update" {
    search_criteria = "IsInstalled=0 and IsHidden=0 and Type='Software'"
    filters         = local.update_filters
    update_limit    = 30
  }
  provisioner "powershell" {
    elevated_user     = var.profile_id == "server2016" ? "SYSTEM" : "Administrator"
    elevated_password = var.profile_id == "server2016" ? "" : var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-CatalogUpdates.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json'"
    ]
  }
  provisioner "windows-restart" {
    restart_timeout = "45m"
  }
  provisioner "windows-update" {
    search_criteria = "IsInstalled=0 and IsHidden=0 and Type='Software'"
    filters         = local.update_filters
    update_limit    = 30
  }
  provisioner "windows-restart" {
    restart_timeout = "30m"
  }
  provisioner "powershell" {
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Test-WindowsImage.ps1' -ProfileId '${var.profile_id}' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -ExpectedBuild '${var.expected_build}'"
    ]
  }
  provisioner "file" {
    direction   = "download"
    source      = "C:/ProgramData/Moxpack/audit.json"
    destination = "${var.artifact_dir}/audit-before-final-reboot.json"
  }
  # Windows can queue one-time printer-driver replacements after the first
  # successful audit. Consume them with one normal reboot, then require the
  # complete audit again before the unchanged strict sealing preflight.
  provisioner "windows-restart" {
    restart_command = "shutdown.exe /r /t 0"
    restart_timeout = "30m"
    check_registry  = true
  }
  provisioner "powershell" {
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Test-WindowsImage.ps1' -ProfileId '${var.profile_id}' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -ExpectedBuild '${var.expected_build}'"
    ]
  }
  provisioner "file" {
    direction   = "download"
    source      = "C:/ProgramData/Moxpack/audit.json"
    destination = "${var.artifact_dir}/audit.json"
  }
  provisioner "powershell" {
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Seal-WindowsImage.ps1' -UnattendPath 'C:\\ProgramData\\Moxpack\\final-unattend.xml' -Schedule"
    ]
  }
  # The Proxmox builder has no shutdown_command option: without this gate its
  # final stop/template steps could interrupt Sysprep. A scheduled guest task
  # outlives the WinRM session while this process verifies the guest powers off.
  provisioner "shell-local" {
    environment_vars = ["PROXMOX_API_TOKEN=${var.proxmox_api_token_secret}"]
    inline = [
      "python3 '${path.root}/../tools/build.py' wait-stopped --api-url '${replace(var.proxmox_api_url, "'", "'\\''")}' --token-id '${replace(var.proxmox_api_token_id, "'", "'\\''")}' --node '${replace(var.proxmox_node, "'", "'\\''")}' --vm-id ${var.vm_id} ${var.proxmox_skip_tls_verify ? "--insecure" : ""}"
    ]
  }
}
