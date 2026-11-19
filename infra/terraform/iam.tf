resource "google_service_account" "job" {
  account_id   = "patchpal-job"
  display_name = "PatchPal scan job"
}

resource "google_service_account" "scheduler" {
  account_id   = "patchpal-scheduler"
  display_name = "PatchPal scheduler"
}

resource "google_secret_manager_secret_iam_member" "job_reads_gemini_key" {
  secret_id = google_secret_manager_secret.gemini_api_key.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.job.email}"
}

resource "google_storage_bucket_iam_member" "job_writes_reports" {
  bucket = google_storage_bucket.reports.name
  role   = "roles/storage.objectUser"
  member = "serviceAccount:${google_service_account.job.email}"
}

resource "google_cloud_run_v2_job_iam_member" "scheduler_runs_job" {
  name     = google_cloud_run_v2_job.scan.name
  location = google_cloud_run_v2_job.scan.location
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.scheduler.email}"
}
