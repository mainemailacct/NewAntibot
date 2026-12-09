variable "kubeconfig_path" {
  type    = string
  default = "~/.kube/config"
}

variable "kube_context" {
  type    = string
  default = null
}

variable "image_tag" {
  type    = string
  default = ""
}

variable "postgres_url" {
  type      = string
  sensitive = true
}

variable "redis_url" {
  type      = string
  sensitive = true
}

variable "nats_url" {
  type      = string
  sensitive = true
}

variable "clickhouse_url" {
  type = string
}

variable "clickhouse_password" {
  type      = string
  sensitive = true
}

variable "edge_tls_secret_name" {
  description = "kubernetes.io/tls Secret that already exists in the antibot namespace (create it before the first apply or pass PEMs to the module)."
  type        = string
}
