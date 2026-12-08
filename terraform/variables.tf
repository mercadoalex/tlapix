# -----------------------------------------------------------------------------
# General
# -----------------------------------------------------------------------------

variable "aws_region" {
  description = "AWS region to deploy into"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Project name used for resource naming"
  type        = string
  default     = "tlapix"
}

variable "environment" {
  description = "Environment name (demo, staging, prod)"
  type        = string
  default     = "demo"
}

# -----------------------------------------------------------------------------
# Networking
# -----------------------------------------------------------------------------

variable "vpc_cidr" {
  description = "CIDR block for the VPC"
  type        = string
  default     = "10.0.0.0/16"
}

variable "public_subnet_cidr" {
  description = "CIDR block for the public subnet"
  type        = string
  default     = "10.0.1.0/24"
}

variable "allowed_ssh_cidrs" {
  description = "CIDR blocks allowed to SSH into the instance (for example [\"203.0.113.7/32\"]). Required: there is no default, and open-to-the-world ranges are rejected."
  type        = list(string)

  validation {
    condition     = length(var.allowed_ssh_cidrs) > 0 && !contains(var.allowed_ssh_cidrs, "0.0.0.0/0") && !contains(var.allowed_ssh_cidrs, "::/0")
    error_message = "allowed_ssh_cidrs must list at least one CIDR and must not include 0.0.0.0/0 or ::/0."
  }
}

variable "allowed_web_cidrs" {
  description = "CIDR blocks allowed to access the Web UI, Prometheus and Pebble. Required: there is no default, and open-to-the-world ranges are rejected."
  type        = list(string)

  validation {
    condition     = length(var.allowed_web_cidrs) > 0 && !contains(var.allowed_web_cidrs, "0.0.0.0/0") && !contains(var.allowed_web_cidrs, "::/0")
    error_message = "allowed_web_cidrs must list at least one CIDR and must not include 0.0.0.0/0 or ::/0."
  }
}

# -----------------------------------------------------------------------------
# Compute
# -----------------------------------------------------------------------------

variable "instance_type" {
  description = "EC2 instance type (t3.large recommended for Rust compilation)"
  type        = string
  default     = "t3.large"
}

variable "use_spot_instance" {
  description = "Use a spot instance to reduce costs (~70% cheaper)"
  type        = bool
  default     = true
}

variable "spot_max_price" {
  description = "Maximum hourly price for spot instance (empty = on-demand price)"
  type        = string
  default     = ""
}

variable "root_volume_size" {
  description = "Root EBS volume size in GB"
  type        = number
  default     = 30
}

variable "key_pair_name" {
  description = "Name of an existing EC2 key pair for SSH access (leave empty to create one)"
  type        = string
  default     = ""
}

# -----------------------------------------------------------------------------
# TLS Simulation
# -----------------------------------------------------------------------------

variable "tls_server_count" {
  description = "Number of TLS servers to simulate (each with different cert properties)"
  type        = number
  default     = 4
}

variable "enable_pebble_acme" {
  description = "Enable Pebble (local ACME server) for renewal demos"
  type        = bool
  default     = true
}
