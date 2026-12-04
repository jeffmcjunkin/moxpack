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
variable "proxmox_storage_format" { type = string }
variable "proxmox_iso_storage_pool" { type = string }
variable "proxmox_skip_tls_verify" { type = bool }
variable "network_bridge" { type = string }
variable "vlan_tag" { type = string }
variable "vm_id" { type = number }
variable "vm_name" { type = string }
variable "vm_cpu_cores" { type = number }
variable "vm_memory" { type = number }
variable "vm_disk_size" { type = string }
variable "artifact_dir" { type = string }
variable "nt5_manifest" { type = string }
variable "nt5_bootstrap_manifest" { type = string }
variable "iso_url" { type = string }
variable "iso_checksum" { type = string }
