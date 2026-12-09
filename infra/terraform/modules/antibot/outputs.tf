output "namespace" {
  description = "Namespace of the release."
  value       = local.namespace
}

output "release_name" {
  description = "Helm release name."
  value       = helm_release.antibot.name
}

output "release_status" {
  description = "Helm release status."
  value       = helm_release.antibot.status
}

output "secret_name" {
  description = "Name of the application Secret (keys are the AB_* variable names)."
  value       = kubernetes_secret_v1.app.metadata[0].name
}

output "edge_service" {
  description = "Name of the edge Service (TCP 443, UDP 443, TCP 80). Read its external address with kubectl get svc."
  value       = "${strcontains(var.release_name, "antibot") ? var.release_name : "${var.release_name}-antibot"}-edge"
}
