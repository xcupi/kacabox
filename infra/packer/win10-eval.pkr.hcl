packer {
  required_plugins {
    qemu = {
      version = ">= 1.1.0"
      source  = "github.com/hashicorp/qemu"
    }
  }
}

variable "iso_url" {
  type = string
}

variable "output_dir" {
  type    = string
  default = "/var/lib/libvirt/images/kacabox-win10"
}

source "qemu" "kacabox_win10" {
  iso_url          = var.iso_url
  iso_checksum     = "none"
  output_directory = var.output_dir
  vm_name          = "kacabox-win10-x64.qcow2"
  format           = "qcow2"
  disk_size        = "90G"       # Realistic >80GB disk to defeat anti-sandbox disk-size checks
  memory           = 8192        # 8 GB RAM
  cpus             = 4
  accelerator      = "kvm"
  headless         = true
  cd_files = [
    "./autounattend/Autounattend.xml",
    "./scripts/harden-win.ps1",
    "../telemetry/kacabox_guest_agent.py"
  ]
  cd_label         = "KACABOX"
  communicator     = "winrm"
  winrm_username   = "Analyst"
  winrm_password   = "KacaBoxGuest!2026"
  winrm_timeout    = "45m"
  shutdown_command = "shutdown /s /t 10 /f"

  # Anti-Evasion QEMU hardening: spoof SMBIOS/CPU/BIOS vendor & hide KVM hypervisor bit
  qemuargs = [
    ["-cpu", "host,kvm=off,-hypervisor,hv_vendor_id=GenuineIntel"],
    ["-smbios", "type=0,vendor=Dell Inc.,version=2.14.0,date=04/12/2025"],
    ["-smbios", "type=1,manufacturer=Dell Inc.,product=OptiPlex 7090,serial=KBX70908841"],
    ["-smbios", "type=2,manufacturer=Dell Inc.,product=0K240Y"],
    ["-vnc", "127.0.0.1:1"]
  ]
}

build {
  sources = ["source.qemu.kacabox_win10"]

  provisioner "powershell" {
    script = "./scripts/harden-win.ps1"
  }
}
