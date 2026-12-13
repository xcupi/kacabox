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
  default = "/var/lib/libvirt/images/kacabox-ubuntu24"
}

source "qemu" "kacabox_ubuntu24" {
  iso_url          = var.iso_url
  iso_checksum     = "none"
  output_directory = var.output_dir
  vm_name          = "kacabox-ubuntu24-x64.qcow2"
  format           = "qcow2"
  disk_size        = "60G"
  memory           = 4096
  cpus             = 2
  accelerator      = "kvm"
  headless         = true
  cd_files = [
    "./cloud-init/user-data",
    "./cloud-init/meta-data",
    "../telemetry/kacabox_guest_agent.py"
  ]
  cd_label         = "cidata"
  ssh_username     = "analyst"
  ssh_password     = "KacaBoxGuest!2026"
  ssh_timeout      = "30m"
  shutdown_command = "echo 'KacaBoxGuest!2026' | sudo -S shutdown -P now"

  qemuargs = [
    ["-cpu", "host,kvm=off,-hypervisor"],
    ["-smbios", "type=1,manufacturer=LENOVO,product=ThinkStation P350,serial=KBXUBU2401"],
    ["-vnc", "127.0.0.1:2"]
  ]
}

build {
  sources = ["source.qemu.kacabox_ubuntu24"]

  provisioner "shell" {
    inline = [
      "sudo apt-get update -qq",
      "sudo apt-get install -y -qq auditd strace python3 python3-pip curl ca-certificates",
      "sudo systemctl enable auditd",
      "mkdir -p ~/Documents && echo 'Internal Linux Server Notes' > ~/Documents/notes.txt"
    ]
  }
}
