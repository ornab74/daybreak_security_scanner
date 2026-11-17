variable "do_token" {
  type      = string
  sensitive = true
}

variable "name" {
  type    = string
  default = "daybreak-gvisor-validator"
}

variable "region" {
  type    = string
  default = "nyc3"
}

variable "size" {
  type    = string
  default = "s-2vcpu-4gb"
}

variable "enable_backups" {
  type    = bool
  default = false
}

variable "bootstrap_ssh_key_ids" {
  description = "DigitalOcean SSH key IDs/fingerprints used only for initial provisioning."
  type        = list(string)
  default     = []
}

variable "admin_public_key" {
  description = "OpenSSH public key for the daybreak-admin account."
  type        = string
  sensitive   = true
}

variable "runner_public_key" {
  description = "Separate OpenSSH public key restricted to the fixed validation command."
  type        = string
  sensitive   = true
}

variable "admin_cidr" {
  description = "Single trusted administrator address as /32 or /128."
  type        = string
  validation {
    condition = can(cidrhost(var.admin_cidr, 0)) && (
      endswith(var.admin_cidr, "/32") || endswith(var.admin_cidr, "/128")
    )
    error_message = "admin_cidr must be one explicit IPv4 /32 or IPv6 /128 address."
  }
}

variable "runner_cidr" {
  description = "Single submitter address as /32 or /128."
  type        = string
  validation {
    condition = can(cidrhost(var.runner_cidr, 0)) && (
      endswith(var.runner_cidr, "/32") || endswith(var.runner_cidr, "/128")
    )
    error_message = "runner_cidr must be one explicit IPv4 /32 or IPv6 /128 address."
  }
}

variable "daybreak_ref" {
  description = "Immutable 40-hex commit containing the validation-node implementation."
  type        = string
  validation {
    condition     = can(regex("^[0-9a-f]{40}$", var.daybreak_ref))
    error_message = "daybreak_ref must be an immutable 40-character lowercase Git commit SHA."
  }
}
