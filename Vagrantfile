# -*- mode: ruby -*-
# vi: set ft=ruby :
#
# AD Pentest Lab — DC01 + WS01 + WS02
# Isolated host-only network. FOR ISOLATED LAB / TRAINING USE ONLY.
#
# Requires: VirtualBox, Vagrant, the vagrant-reload plugin
#   vagrant plugin install vagrant-reload
#
# Boxes used are community-maintained Windows evaluation images.
# Swap the box names/versions below if they've moved on Vagrant Cloud.

DOMAIN      = "vulnlab.local"
NETBIOS     = "VULNLAB"
DC_IP       = "192.168.56.10"
WS01_IP     = "192.168.56.21"
WS02_IP     = "192.168.56.22"
SAFE_MODE_PW = "R3c0veryP@ss123!"   # DSRM password, lab-only
DA_PASSWORD  = "P@ssw0rd123!"       # Administrator password, lab-only, intentionally weak

Vagrant.configure("2") do |config|

  # ---------------- Domain Controller ----------------
  config.vm.define "DC01" do |dc|
    dc.vm.box = "gusztavvargadr/windows-server-2022-standard"
    dc.vm.hostname = "DC01"
    dc.vm.network "private_network", ip: DC_IP, netmask: "255.255.255.0"

    dc.vm.provider "virtualbox" do |vb|
      vb.name = "AD-LAB-DC01"
      vb.memory = 4096
      vb.cpus = 2
    end

    dc.vm.provision "shell", path: "scripts/01-set-static-dns.ps1", args: [DC_IP, DC_IP]

    dc.vm.provision "shell", path: "scripts/02-promote-dc.ps1",
      args: [DOMAIN, NETBIOS, DA_PASSWORD, SAFE_MODE_PW]

    # Reboot required after dcpromo
    dc.vm.provision :reload

    dc.vm.provision "shell", path: "scripts/03-populate-vulnerable-ad.ps1",
      args: [DOMAIN, DA_PASSWORD]

    dc.vm.provision "shell", path: "scripts/04-weaken-dc-services.ps1"
  end

  # ---------------- Workstation 1 ----------------
  config.vm.define "WS01" do |ws|
    ws.vm.box = "gusztavvargadr/windows-10"
    ws.vm.hostname = "WS01"
    ws.vm.network "private_network", ip: WS01_IP, netmask: "255.255.255.0"

    ws.vm.provider "virtualbox" do |vb|
      vb.name = "AD-LAB-WS01"
      vb.memory = 2560
      vb.cpus = 2
    end

    ws.vm.provision "shell", path: "scripts/01-set-static-dns.ps1", args: [WS01_IP, DC_IP]
    ws.vm.provision "shell", path: "scripts/05-join-domain.ps1", args: [DOMAIN, DA_PASSWORD]
    ws.vm.provision :reload
    ws.vm.provision "shell", path: "scripts/06-weaken-workstation.ps1"
  end

  # ---------------- Workstation 2 ----------------
  config.vm.define "WS02" do |ws|
    ws.vm.box = "gusztavvargadr/windows-10"
    ws.vm.hostname = "WS02"
    ws.vm.network "private_network", ip: WS02_IP, netmask: "255.255.255.0"

    ws.vm.provider "virtualbox" do |vb|
      vb.name = "AD-LAB-WS02"
      vb.memory = 2560
      vb.cpus = 2
    end

    ws.vm.provision "shell", path: "scripts/01-set-static-dns.ps1", args: [WS02_IP, DC_IP]
    ws.vm.provision "shell", path: "scripts/05-join-domain.ps1", args: [DOMAIN, DA_PASSWORD]
    ws.vm.provision :reload
    ws.vm.provision "shell", path: "scripts/06-weaken-workstation.ps1"
  end
end
