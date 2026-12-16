# infra/main.tf — Infrastructure GCP de PayFlow, durcie et vérifiée avec Checkov

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

provider "google" {
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

# 1. Stockage des factures : bucket privé, versionné et journalisé
resource "google_storage_bucket" "payflow_invoices" {
  name                        = "payflow-fintech-invoices-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  logging {
    log_bucket = google_storage_bucket.payflow_logs.name
  }
}

# Bucket qui reçoit les journaux d'accès du bucket de factures
# nosemgrep: terraform.gcp.security.gcp-cloud-storage-logging.gcp-cloud-storage-logging
resource "google_storage_bucket" "payflow_logs" {
  # checkov:skip=CKV_GCP_62:Bucket de destination des journaux, le journaliser lui-même créerait une boucle
  name                        = "payflow-fintech-logs-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

# Autorise le service de journalisation de Google à écrire dans ce bucket
resource "google_storage_bucket_iam_member" "logs_writer" {
  bucket = google_storage_bucket.payflow_logs.name
  role   = "roles/storage.objectCreator"
  member = "group:cloud-storage-analytics@google.com"
}

# 2. Réseau privé : la base de données n'a pas d'adresse publique
resource "google_compute_network" "payflow_vpc" {
  name                    = "payflow-vpc"
  auto_create_subnetworks = false
}

# Plage d'adresses internes réservée à Cloud SQL
resource "google_compute_global_address" "sql_range" {
  name          = "payflow-sql-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.payflow_vpc.id
}

# Relie notre réseau privé à celui où Google héberge Cloud SQL
resource "google_service_networking_connection" "sql_connection" {
  network                 = google_compute_network.payflow_vpc.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.sql_range.name]
}

# SSH seulement via IAP (tunnel authentifié de Google). Le port 5432 n'est plus ouvert.
resource "google_compute_firewall" "allow_ssh_iap" {
  name    = "payflow-allow-ssh-iap"
  network = google_compute_network.payflow_vpc.name

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["35.235.240.0/20"]
  target_tags   = ["ssh-iap"]
}

# 3. Base PostgreSQL : IP privée, SSL obligatoire, sauvegardée et journalisée
resource "google_sql_database_instance" "payflow_db" {
  name             = "payflow-postgres-prod"
  database_version = "POSTGRES_18"
  region           = "europe-west1"
  depends_on       = [google_service_networking_connection.sql_connection]

  settings {
    tier    = "db-f1-micro"
    edition = "ENTERPRISE"

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.payflow_vpc.id
      ssl_mode        = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }

    # Journaux : connexions
    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    database_flags {
      name  = "log_hostname"
      value = "on"
    }

    # Journaux : activité et performances
    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }
    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }
    database_flags {
      name  = "log_duration"
      value = "on"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }

    # Journaux : erreurs
    database_flags {
      name  = "log_min_messages"
      value = "error"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }

    # Audit avec l'extension pgAudit
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
    database_flags {
      name  = "pgaudit.log"
      value = "ddl"
    }
  }
}