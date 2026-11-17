terraform {
  required_version = ">= 1.6.0"
  required_providers {
    digitalocean = {
      source  = "digitalocean/digitalocean"
      version = "~> 2.107"
    }
  }
}

provider "digitalocean" {
  token = var.do_token
}

resource "digitalocean_droplet" "daybreak_validator" {
  name       = var.name
  image      = "ubuntu-24-04-x64"
  region     = var.region
  size       = var.size
  monitoring = true
  ipv6       = true
  backups    = var.enable_backups
  tags       = ["daybreak-validator"]
  ssh_keys   = var.bootstrap_ssh_key_ids

  user_data = templatefile("${path.module}/cloud-init.sh.tftpl", {
    admin_public_key  = var.admin_public_key
    runner_public_key = var.runner_public_key
    admin_cidr        = var.admin_cidr
    runner_cidr       = var.runner_cidr
    daybreak_ref      = var.daybreak_ref
  })
}

resource "digitalocean_firewall" "daybreak_validator" {
  name        = "${var.name}-firewall"
  droplet_ids = [digitalocean_droplet.daybreak_validator.id]

  inbound_rule {
    protocol         = "tcp"
    port_range       = "22"
    source_addresses = distinct([var.admin_cidr, var.runner_cidr])
  }

  # Host-only bootstrap/patching/image retrieval plus DNS/NTP.
  # Submitted PoC containers independently enforce --network=none.
  outbound_rule {
    protocol              = "tcp"
    port_range            = "80"
    destination_addresses = ["0.0.0.0/0", "::/0"]
  }
  outbound_rule {
    protocol              = "tcp"
    port_range            = "443"
    destination_addresses = ["0.0.0.0/0", "::/0"]
  }
  outbound_rule {
    protocol              = "tcp"
    port_range            = "53"
    destination_addresses = ["0.0.0.0/0", "::/0"]
  }
  outbound_rule {
    protocol              = "udp"
    port_range            = "53"
    destination_addresses = ["0.0.0.0/0", "::/0"]
  }
  outbound_rule {
    protocol              = "udp"
    port_range            = "123"
    destination_addresses = ["0.0.0.0/0", "::/0"]
  }
}

output "validator_ipv4" {
  value = digitalocean_droplet.daybreak_validator.ipv4_address
}

output "validator_ipv6" {
  value = digitalocean_droplet.daybreak_validator.ipv6_address
}
