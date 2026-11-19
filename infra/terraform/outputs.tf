output "image" {
  description = "Image path to push the PatchPal image to."
  value       = local.image
}

output "job_name" {
  description = "Cloud Run job that runs the scan."
  value       = google_cloud_run_v2_job.scan.name
}

output "reports_bucket" {
  description = "Bucket where reports are written."
  value       = google_storage_bucket.reports.name
}

output "gemini_secret" {
  description = "Secret to add the Gemini API key to."
  value       = google_secret_manager_secret.gemini_api_key.secret_id
}
