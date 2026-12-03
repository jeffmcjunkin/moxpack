variable "proxmox_api_url" { type = string }
variable "proxmox_api_token_id" { type = string }
variable "proxmox_api_token_secret" {
  type      = string
  sensitive = true
  default   = env("PROXMOX_API_TOKEN")
}
variable "proxmox_node" { type = string }
variable "proxmox_pool" { type = string }
variable "proxmox_storage_pool" { type = string }
variable "proxmox_storage_format" {
  type    = string
  default = "raw"
}
variable "proxmox_iso_storage_pool" {
  type    = string
  default = "local"
}
variable "proxmox_skip_tls_verify" {
  type    = bool
  default = false
}
variable "network_bridge" { type = string }
variable "vlan_tag" {
  type    = string
  default = ""
}
variable "vm_id" { type = number }
variable "vm_name" { type = string }
variable "vm_password" {
  type      = string
  sensitive = true
  default   = env("MOXPACK_VM_PASSWORD")
  validation {
    condition     = length(var.vm_password) >= 14
    error_message = "MOXPACK_VM_PASSWORD must contain at least 14 characters."
  }
}
variable "vm_cpu_cores" {
  type    = number
  default = 4
}
variable "vm_memory" {
  type    = number
  default = 8192
}
variable "vm_disk_size" {
  type    = string
  default = "80G"
}
variable "profile_id" { type = string }
variable "expected_build" {
  type    = string
  default = ""
}
variable "seed_dir" { type = string }
variable "artifact_dir" { type = string }
variable "iso_file" { type = string }
variable "iso_checksum" { type = string }
variable "virtio_iso_file" { type = string }
variable "virtio_iso_checksum" { type = string }
variable "bios" {
  type    = string
  default = "ovmf"
  validation {
    condition     = contains(["ovmf", "seabios"], var.bios)
    error_message = "BIOS must be ovmf or seabios."
  }
}
variable "machine" {
  type    = string
  default = "q35"
}
variable "os" {
  type    = string
  default = "win11"
}
variable "tpm" {
  type    = bool
  default = false
}
variable "update_cutoff" {
  type    = string
  default = ""
}
