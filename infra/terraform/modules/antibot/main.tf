locals {
  generate_acme_key = var.acme.enabled && var.acme_storage_key == null
  tls_from_pem      = var.edge_tls_cert_pem != null && var.edge_tls_key_pem != null
  tls_secret_name   = local.tls_from_pem ? "${var.release_name}-edge-tls" : var.edge_tls_secret_name
  secret_name       = "${var.release_name}-secrets"
  namespace         = var.create_namespace ? kubernetes_namespace_v1.this[0].metadata[0].name : var.namespace

  # Empty repositories keep the chart defaults.
  edge_image      = { for k, v in { repository = var.image_repositories.edge } : k => v if v != "" }
  api_image       = { for k, v in { repository = var.image_repositories.api } : k => v if v != "" }
  dashboard_image = { for k, v in { repository = var.image_repositories.dashboard } : k => v if v != "" }

  app_secret = merge(
    {
      AB_IP_HASH_KEY         = coalesce(var.ip_hash_key, random_password.ip_hash_key.result)
      AB_TOKEN_KEY           = coalesce(var.token_key, random_password.token_key.result)
      AB_SESSION_SECRET      = coalesce(var.session_secret, random_password.session_secret.result)
      AB_POOL_KEY            = coalesce(var.pool_key, random_password.pool_key.result)
      AB_CAPTCHA_KEY         = coalesce(var.captcha_key, random_password.captcha_key.result)
      AB_DATABASE_URL        = var.postgres_url
      AB_REDIS_URL           = var.redis_url
      AB_NATS_URL            = var.nats_url
      AB_CLICKHOUSE_URL      = var.clickhouse_url
      AB_CLICKHOUSE_PASSWORD = var.clickhouse_password
    },
    var.fp_hash_key == null ? {} : { AB_FP_HASH_KEY = var.fp_hash_key },
    var.acme.enabled ? { AB_ACME_STORAGE_KEY = var.acme_storage_key != null ? var.acme_storage_key : random_password.acme_storage_key[0].result } : {},
    var.extra_secrets,
  )

  chart_values = {
    existingSecret = local.secret_name
    image = {
      pullSecrets = [for s in var.image_pull_secrets : { name = s }]
      tag         = var.image_tag
    }
    config = merge(
      {
        env            = "prod"
        publicBaseUrl  = var.public_base_url
        defaultHosts   = var.default_hosts
        allowedOrigins = var.dashboard_url
        acmeEnabled    = var.acme.enabled ? "1" : "0"
        acmeAgree      = var.acme.agree ? "1" : "0"
        acmeEmail      = var.acme.email
        acmeCa         = var.acme.ca
        devDebug       = "0"
        authStub       = "0"
        hibpEnabled    = "1"
      },
      var.config,
    )
    externalServices = {
      clickhouse = {
        database = var.clickhouse_database
        user     = var.clickhouse_user
      }
    }
    edge = {
      image   = local.edge_image
      tls     = { existingSecret = local.tls_secret_name }
      service = { type = var.edge_service.type, annotations = var.edge_service.annotations, externalTrafficPolicy = "Local" }
    }
    api       = { image = local.api_image }
    dashboard = { image = local.dashboard_image }
    migration = { mode = var.migration_mode }
    networkPolicy = {
      enabled = var.network_policy_enabled
    }
    observability = {
      otel = { endpoint = var.otlp_endpoint }
    }
  }
}

resource "kubernetes_namespace_v1" "this" {
  count = var.create_namespace ? 1 : 0

  metadata {
    name = var.namespace
  }
}

resource "random_password" "ip_hash_key" {
  length  = 48
  special = false
}

resource "random_password" "token_key" {
  length  = 48
  special = false
}

resource "random_password" "session_secret" {
  length  = 48
  special = false
}

resource "random_password" "pool_key" {
  length  = 48
  special = false
}

resource "random_password" "captcha_key" {
  length  = 48
  special = false
}

resource "random_password" "acme_storage_key" {
  count   = local.generate_acme_key ? 1 : 0
  length  = 48
  special = false
}

# The application Secret: the chart reads every key from it (existingSecret).
resource "kubernetes_secret_v1" "app" {
  metadata {
    name      = local.secret_name
    namespace = local.namespace
  }

  data = local.app_secret
}

resource "kubernetes_secret_v1" "edge_tls" {
  count = local.tls_from_pem ? 1 : 0

  metadata {
    name      = local.tls_secret_name
    namespace = local.namespace
  }

  type = "kubernetes.io/tls"
  data = {
    "tls.crt" = var.edge_tls_cert_pem
    "tls.key" = var.edge_tls_key_pem
  }
}

resource "helm_release" "antibot" {
  name       = var.release_name
  namespace  = local.namespace
  chart      = var.chart.path != null ? var.chart.path : var.chart.name
  repository = var.chart.repository
  version    = var.chart.version

  timeout         = var.helm_timeout
  wait            = true
  atomic          = true
  cleanup_on_fail = true

  values = [
    yamlencode(local.chart_values),
    yamlencode(var.values),
  ]

  depends_on = [
    kubernetes_secret_v1.app,
    kubernetes_secret_v1.edge_tls,
  ]

  lifecycle {
    precondition {
      condition     = local.tls_secret_name != ""
      error_message = "Set edge_tls_secret_name or edge_tls_cert_pem and edge_tls_key_pem: the edge needs a default certificate."
    }
  }
}
