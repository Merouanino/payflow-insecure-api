# infra/main.tf — PayFlow GCP Infrastructure (CONTAINS DELIBERATE MISCONFIGURATIONS)

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

# 1. GCS Bucket for merchant invoices & payment exports
resource "google_storage_bucket" "payflow_invoices" {
  name                        = "payflow-fintech-invoices-prod"
  location                    = "EU"
  force_destroy               = true
  uniform_bucket_level_access = false
}

resource "google_storage_bucket_iam_member" "public_invoices" {
  bucket = google_storage_bucket.payflow_invoices.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

# 2. VPC Firewall rules
resource "google_compute_firewall" "allow_ssh_and_db_world" {
  name    = "payflow-allow-admin-world"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22", "5432"]
  }

  source_ranges = ["0.0.0.0/0"]
}

# 3. Cloud SQL PostgreSQL instance for PayFlow transactions
resource "google_sql_database_instance" "payflow_db" {
  name             = "payflow-postgres-prod"
  database_version = "POSTGRES_15"
  region           = "europe-west1"

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled = true
      require_ssl  = false

      authorized_networks {
        name  = "open-internet"
        value = "0.0.0.0/0"
      }
    }

    backup_configuration {
      enabled = false
    }
  }
}
