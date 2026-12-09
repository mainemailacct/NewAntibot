variable "namespace" {
  description = "Kubernetes namespace of the release."
  type        = string
  default     = "antibot"
}

variable "create_namespace" {
  description = "Create the namespace (otherwise it must already exist)."
  type        = bool
  default     = true
}

variable "release_name" {
  description = "Helm release name."
  type        = string
  default     = "antibot"
}

variable "chart" {
  description = <<-EOT
    Where the chart comes from. Local checkout: { path = "../../../helm/antibot" }.
    Registry: { repository = "oci://ghcr.io/YOUR-ORG/antibot/charts", name = "antibot", version = "0.1.0" }.
  EOT
  type = object({
    path       = optional(string)
    repository = optional(string)
    name       = optional(string, "antibot")
    version    = optional(string)
  })

  validation {
    condition     = (var.chart.path != null) != (var.chart.repository != null)
    error_message = "Set exactly one of chart.path or chart.repository."
  }
}

variable "image_tag" {
  description = "Tag of all ANTIBOT images (empty = chart appVersion)."
  type        = string
  default     = ""
}

variable "image_repositories" {
  description = "Per-component image repositories (empty = chart defaults, ghcr.io/YOUR-ORG/antibot/<component>)."
  type = object({
    edge      = optional(string, "")
    api       = optional(string, "")
    dashboard = optional(string, "")
  })
  default = {}
}

variable "image_pull_secrets" {
  description = "Names of existing image pull Secrets."
  type        = list(string)
  default     = []
}

# ------------------------------------------------------------------------------------------------ external services
variable "postgres_url" {
  description = "Postgres connection URL, for example postgres://user:pass@host:5432/antibot?sslmode=require."
  type        = string
  sensitive   = true
}

variable "redis_url" {
  description = "Redis URL (redis:// or rediss://). Also stores the ACME certificates and the telemetry pool."
  type        = string
  sensitive   = true
}

variable "nats_url" {
  description = "NATS URL with JetStream enabled."
  type        = string
  sensitive   = true
}

variable "clickhouse_url" {
  description = "ClickHouse HTTP URL."
  type        = string
}

variable "clickhouse_database" {
  type    = string
  default = "antibot"
}

variable "clickhouse_user" {
  type    = string
  default = "antibot"
}

variable "clickhouse_password" {
  type      = string
  sensitive = true
}

# ------------------------------------------------------------------------------------------------ secrets
variable "ip_hash_key" {
  description = "AB_IP_HASH_KEY. Null = generated once and kept in the Terraform state."
  type        = string
  default     = null
  sensitive   = true
}

variable "token_key" {
  description = "AB_TOKEN_KEY. Null = generated."
  type        = string
  default     = null
  sensitive   = true
}

variable "session_secret" {
  description = "AB_SESSION_SECRET. Null = generated."
  type        = string
  default     = null
  sensitive   = true
}

variable "fp_hash_key" {
  description = "AB_FP_HASH_KEY (null = derived from the token key by the edge)."
  type        = string
  default     = null
  sensitive   = true
}

variable "acme_storage_key" {
  description = "AB_ACME_STORAGE_KEY. Null = generated when ACME is enabled."
  type        = string
  default     = null
  sensitive   = true
}

variable "pool_key" {
  description = "AB_POOL_KEY (cross-site telemetry pool HMAC). Null = generated."
  type        = string
  default     = null
  sensitive   = true
}

variable "captcha_key" {
  description = "AB_CAPTCHA_KEY (encrypts org CAPTCHA provider secrets, 32+ chars). Null = generated."
  type        = string
  default     = null
  sensitive   = true
}

variable "extra_secrets" {
  description = "Further keys of the application Secret (for example AB_PAT_ISSUERS, AB_GSB_API_KEY, AB_SEED_PASSWORD)."
  type        = map(string)
  default     = {}
  sensitive   = true
}

# ------------------------------------------------------------------------------------------------ edge TLS
variable "edge_tls_secret_name" {
  description = "Existing kubernetes.io/tls Secret with the edge default certificate. Mutually exclusive with edge_tls_cert_pem/edge_tls_key_pem."
  type        = string
  default     = ""
}

variable "edge_tls_cert_pem" {
  description = "PEM certificate chain for the edge default certificate (creates the TLS Secret)."
  type        = string
  default     = null
  sensitive   = true
}

variable "edge_tls_key_pem" {
  description = "PEM private key of the edge default certificate."
  type        = string
  default     = null
  sensitive   = true
}

# ------------------------------------------------------------------------------------------------ configuration
variable "public_base_url" {
  description = "Public URL of the edge (config.publicBaseUrl)."
  type        = string
}

variable "default_hosts" {
  description = "Comma-separated hosts served with the static edge certificate (config.defaultHosts)."
  type        = string
}

variable "dashboard_url" {
  description = "Public URL of the dashboard; becomes the allowed origin of the API."
  type        = string
}

variable "acme" {
  description = "ACME on-demand TLS for verified custom domains (T-051)."
  type = object({
    enabled = optional(bool, false)
    email   = optional(string, "")
    ca      = optional(string, "")
    agree   = optional(bool, false)
  })
  default = {}

  validation {
    condition     = !var.acme.enabled || (var.acme.agree && var.acme.email != "")
    error_message = "acme.enabled requires acme.agree = true and acme.email."
  }
}

variable "edge_service" {
  description = "Edge Service type and annotations (cloud load balancer settings). externalTrafficPolicy stays Local."
  type = object({
    type        = optional(string, "LoadBalancer")
    annotations = optional(map(string), {})
  })
  default = {}
}

variable "otlp_endpoint" {
  description = "OTLP endpoint for tracing (empty = off)."
  type        = string
  default     = ""
}

variable "network_policy_enabled" {
  type    = bool
  default = false
}

variable "migration_mode" {
  description = "hook | job | off (see the chart's migration section)."
  type        = string
  default     = "hook"

  validation {
    condition     = contains(["hook", "job", "off"], var.migration_mode)
    error_message = "migration_mode must be hook, job or off."
  }
}

variable "config" {
  description = "Overrides merged into the chart's config: section (for example { powShaBits = \"18-21\" })."
  type        = map(string)
  default     = {}
}

variable "values" {
  description = "Extra chart values (YAML-encodable object), merged last. Use it for replicas, resources, autoscaling, scheduling."
  type        = any
  default     = {}
}

variable "helm_timeout" {
  description = "Seconds to wait for the release (migration hooks included)."
  type        = number
  default     = 1200
}
