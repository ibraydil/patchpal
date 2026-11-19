resource "google_cloud_run_v2_job" "scan" {
  name                = "patchpal-scan"
  location            = var.region
  deletion_protection = false

  template {
    task_count = 1

    template {
      service_account       = google_service_account.job.email
      execution_environment = "EXECUTION_ENVIRONMENT_GEN2"
      timeout               = "1800s"
      max_retries           = 1

      containers {
        image   = local.image
        command = ["sh", "-c"]
        args = [
          "git clone --depth 1 \"$REPOSITORY_URL\" /tmp/repo && patchpal scan /tmp/repo --output /reports/patchpal-report-$(date +%F).md",
        ]

        env {
          name  = "REPOSITORY_URL"
          value = var.repository_url
        }

        env {
          name  = "PATCHPAL_LLM"
          value = "adk"
        }

        env {
          name = "GEMINI_API_KEY"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.gemini_api_key.secret_id
              version = "latest"
            }
          }
        }

        resources {
          limits = {
            cpu    = "1"
            memory = "1Gi"
          }
        }

        volume_mounts {
          name       = "reports"
          mount_path = "/reports"
        }
      }

      volumes {
        name = "reports"
        gcs {
          bucket        = google_storage_bucket.reports.name
          read_only     = false
          mount_options = ["uid=10001", "gid=10001"]
        }
      }
    }
  }

  depends_on = [google_secret_manager_secret_iam_member.job_reads_gemini_key]
}

resource "google_cloud_scheduler_job" "scan" {
  name      = "patchpal-scan"
  region    = var.region
  schedule  = var.schedule
  time_zone = var.time_zone

  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/${google_cloud_run_v2_job.scan.id}:run"

    oauth_token {
      service_account_email = google_service_account.scheduler.email
    }
  }

  depends_on = [google_cloud_run_v2_job_iam_member.scheduler_runs_job]
}
