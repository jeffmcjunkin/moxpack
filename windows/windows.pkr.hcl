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
  catalog_service_command = "python3 '${replace("${path.root}/../tools/service_catalog.py", "'", "'\\''")}' --api-url '${replace(var.proxmox_api_url, "'", "'\\''")}' --token-id '${replace(var.proxmox_api_token_id, "'", "'\\''")}' --node '${replace(var.proxmox_node, "'", "'\\''")}' --vm-id ${var.vm_id} --vm-name '${replace(var.vm_name, "'", "'\\''")}' ${var.proxmox_skip_tls_verify ? "--insecure" : ""}"
  # Feature upgrades are a different Windows generation, not missing patches.
  # Server 2008 R2 rejects task arguments with environment expansion beyond
  # 1023 characters. Positional policy arguments keep the pinned plugin below
  # that limit while preserving the same policy and manifest.
  update_filters = var.profile_id == "server2008r2" ? [
    "include:(& { param($u) . 'C:/ProgramData/Moxpack/scripts/UpdatePolicy.ps1'; Test-MoxpackUpdateIncluded $u '${var.profile_id}' 'C:/ProgramData/Moxpack/patches/bundle.json' } $_)"
    ] : [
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
  winrm_timeout  = var.profile_id == "server2008r2" ? "180m" : "90m"

}

build {
  sources = ["source.proxmox-iso.windows"]

  # Finish driver/MSI servicing before DISM changes the installed edition.
  provisioner "windows-restart" {
    restart_timeout = "30m"
  }
  # Original 2016 evaluation media needs its servicing prerequisites before
  # supported edition conversion can export the target edition's license.
  # The QGA helper quiesces WinRM through servicing boots, verifies the persisted
  # packages, and restores the original service configuration before returning.
  provisioner "shell-local" {
    except           = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    environment_vars = ["PROXMOX_API_TOKEN=${var.proxmox_api_token_secret}"]
    inline = [
      "${local.catalog_service_command} --stage preconversion --output '${replace("${var.artifact_dir}/qga-catalog-preconversion.json", "'", "'\\''")}'"
    ]
  }
  # Reconnecting Administrator can finish one-time inbox printer setup. Capture
  # that session's state before one normal reboot, then recheck the baseline.
  provisioner "powershell" {
    except            = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    inline = [
      ". 'C:\\ProgramData\\Moxpack\\scripts\\Common.ps1'; $rename = Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue; Write-MoxpackJson @{ build=(Get-MoxpackBuild); pending_reboot=@(Get-MoxpackPendingReboot); pending_file_renames=@($rename.PendingFileRenameOperations); observed_at=[DateTime]::UtcNow.ToString('o') } 'C:\\ProgramData\\Moxpack\\catalog-preconversion-reconnect.json'"
    ]
  }
  provisioner "windows-restart" {
    except          = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    restart_command = "shutdown.exe /r /t 0"
    restart_timeout = "30m"
    check_registry  = true
  }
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
  provisioner "shell-local" {
    except           = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    environment_vars = ["PROXMOX_API_TOKEN=${var.proxmox_api_token_secret}"]
    inline = [
      "${local.catalog_service_command} --stage final --output '${replace("${var.artifact_dir}/qga-catalog-final-before-wu.json", "'", "'\\''")}'"
    ]
  }
  # Install legacy browser prerequisites and IE11 before applying the final
  # public rollup, then verify the actual component after each normal reboot.
  provisioner "powershell" {
    except            = var.profile_id == "server2008r2" ? [] : ["proxmox-iso.windows"]
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-CatalogUpdates.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -Stage components-prerequisites"
    ]
  }
  provisioner "windows-restart" {
    except          = var.profile_id == "server2008r2" ? [] : ["proxmox-iso.windows"]
    restart_command = "shutdown.exe /r /t 0"
    restart_timeout = "30m"
    check_registry  = true
  }
  provisioner "powershell" {
    except            = var.profile_id == "server2008r2" ? [] : ["proxmox-iso.windows"]
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-CatalogUpdates.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -Stage components-prerequisites -VerifyOnly"
    ]
  }
  # KB2670838 introduces a D3D11 branch after the convenience rollup.
  # Apply its KB2834140 correction in a separate, reboot-verified stage.
  provisioner "powershell" {
    except            = var.profile_id == "server2008r2" ? [] : ["proxmox-iso.windows"]
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-CatalogUpdates.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -Stage components-graphics"
    ]
  }
  provisioner "windows-restart" {
    except          = var.profile_id == "server2008r2" ? [] : ["proxmox-iso.windows"]
    restart_command = "shutdown.exe /r /t 0"
    restart_timeout = "30m"
    check_registry  = true
  }
  provisioner "powershell" {
    except            = var.profile_id == "server2008r2" ? [] : ["proxmox-iso.windows"]
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-CatalogUpdates.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -Stage components-graphics -VerifyOnly"
    ]
  }
  provisioner "powershell" {
    except            = var.profile_id == "server2008r2" ? [] : ["proxmox-iso.windows"]
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-CatalogUpdates.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -Stage components"
    ]
  }
  provisioner "windows-restart" {
    except          = var.profile_id == "server2008r2" ? [] : ["proxmox-iso.windows"]
    restart_command = "shutdown.exe /r /t 0"
    restart_timeout = "30m"
    check_registry  = true
  }
  provisioner "powershell" {
    except            = var.profile_id == "server2008r2" ? [] : ["proxmox-iso.windows"]
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-CatalogUpdates.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -Stage components -VerifyOnly"
    ]
  }
  provisioner "powershell" {
    except            = contains(["server2008r2", "server2012r2"], var.profile_id) ? [] : ["proxmox-iso.windows"]
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-CatalogUpdates.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json'"
    ]
  }
  provisioner "windows-restart" {
    except          = contains(["server2008r2", "server2012r2"], var.profile_id) ? [] : ["proxmox-iso.windows"]
    restart_timeout = "45m"
    check_registry  = true
  }
  # Original Server 2016 Defender needs its supported intermediate platform
  # before current security intelligence can be installed successfully.
  provisioner "powershell" {
    except            = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-DefenderPlatform.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -Stage defender-bootstrap"
    ]
  }
  provisioner "windows-restart" {
    except          = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    restart_command = "shutdown.exe /r /t 0"
    restart_timeout = "30m"
    check_registry  = true
  }
  provisioner "powershell" {
    except            = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-DefenderPlatform.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -Stage defender-bootstrap -VerifyOnly"
    ]
  }
  provisioner "powershell" {
    except            = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-DefenderPlatform.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -Stage defender-platform"
    ]
  }
  provisioner "windows-restart" {
    except          = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    restart_command = "shutdown.exe /r /t 0"
    restart_timeout = "30m"
    check_registry  = true
  }
  provisioner "powershell" {
    except            = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-DefenderPlatform.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json' -Stage defender-platform -VerifyOnly"
    ]
  }
  provisioner "windows-update" {
    search_criteria = "IsInstalled=0 and IsHidden=0 and Type='Software'"
    filters         = local.update_filters
    update_limit    = 30
  }
  provisioner "powershell" {
    except            = var.profile_id == "server2016" ? ["proxmox-iso.windows"] : []
    elevated_user     = "Administrator"
    elevated_password = var.vm_password
    valid_exit_codes  = [0, 3010]
    inline = [
      "& 'C:\\ProgramData\\Moxpack\\scripts\\Install-CatalogUpdates.ps1' -ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json'"
    ]
  }
  provisioner "shell-local" {
    except           = var.profile_id == "server2016" ? [] : ["proxmox-iso.windows"]
    environment_vars = ["PROXMOX_API_TOKEN=${var.proxmox_api_token_secret}"]
    inline = [
      "${local.catalog_service_command} --stage final --output '${replace("${var.artifact_dir}/qga-catalog-final-after-wu.json", "'", "'\\''")}'"
    ]
  }
  provisioner "windows-restart" {
    except          = var.profile_id == "server2016" ? ["proxmox-iso.windows"] : []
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
