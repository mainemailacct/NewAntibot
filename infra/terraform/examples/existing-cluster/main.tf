# Installs ANTIBOT on a cluster you already have. Cloud-specific cluster creation is out of scope.
provider "kubernetes" {
  config_path    = var.kubeconfig_path
  config_context = var.kube_context
}

provider "helm" {
  kubernetes {
    config_path    = var.kubeconfig_path
    config_context = var.kube_context
  }
}

module "antibot" {
  source = "../../modules/antibot"

  namespace = "antibot"

  # Local checkout of this repository. For a published chart use:
  #   chart = { repository = "oci://ghcr.io/YOUR-ORG/antibot/charts", version = "0.1.0" }
  chart     = { path = "${path.module}/../../../helm/antibot" }
  image_tag = var.image_tag

  postgres_url        = var.postgres_url
  redis_url           = var.redis_url
  nats_url            = var.nats_url
  clickhouse_url      = var.clickhouse_url
  clickhouse_password = var.clickhouse_password

  public_base_url = "https://antibot.example.com"
  default_hosts   = "antibot.example.com"
  dashboard_url   = "https://dashboard.example.com"

  # A certificate for default_hosts (cert-manager, your CA, or a self-signed one for a first test).
  edge_tls_secret_name = var.edge_tls_secret_name

  acme = {
    enabled = true
    email   = "ops@example.com"
    agree   = true
  }

  # Cloud load balancer settings, for example an internal or a NLB annotation.
  edge_service = {
    type        = "LoadBalancer"
    annotations = {}
  }

  values = {
    edge = {
      autoscaling = { minReplicas = 3, maxReplicas = 12 }
    }
  }
}

output "edge_service" {
  value = module.antibot.edge_service
}

output "namespace" {
  value = module.antibot.namespace
}
