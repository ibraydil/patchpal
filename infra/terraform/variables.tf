variable "project_id" {
  description = "Google Cloud project ID."
  type        = string
}

variable "region" {
  description = "Region for Artifact Registry, Cloud Run and Cloud Scheduler."
  type        = string
  default     = "europe-west1"
}

variable "image_tag" {
  description = "Tag of the PatchPal image pushed to Artifact Registry."
  type        = string
  default     = "latest"
}

variable "repository_url" {
  description = "Public Git repository that the job scans."
  type        = string
}

variable "schedule" {
  description = "Cron schedule for the scan."
  type        = string
  default     = "0 6 * * 1"
}

variable "time_zone" {
  description = "Time zone for the schedule."
  type        = string
  default     = "Etc/UTC"
}
