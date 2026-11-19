locals {
  services = [
    "artifactregistry.googleapis.com",
    "cloudscheduler.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "storage.googleapis.com",
  ]
  image = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.patchpal.repository_id}/patchpal:${var.image_tag}"
}

resource "google_project_service" "services" {
  for_each           = toset(local.services)
  service            = each.value
  disable_on_destroy = false
}

resource "google_artifact_registry_repository" "patchpal" {
  repository_id = "patchpal"
  location      = var.region
  format        = "DOCKER"
  description   = "PatchPal container images"
  depends_on    = [google_project_service.services]
}

resource "google_secret_manager_secret" "gemini_api_key" {
  secret_id = "patchpal-gemini-api-key"

  replication {
    auto {}
  }

  depends_on = [google_project_service.services]
}

resource "google_storage_bucket" "reports" {
  name                        = "${var.project_id}-patchpal-reports"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  lifecycle_rule {
    condition {
      age = 90
    }
    action {
      type = "Delete"
    }
  }
}
