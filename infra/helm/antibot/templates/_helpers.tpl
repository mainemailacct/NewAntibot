{{/* Names */}}
{{- define "antibot.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "antibot.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "antibot.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Common labels. */}}
{{- define "antibot.labels" -}}
helm.sh/chart: {{ include "antibot.chart" . }}
app.kubernetes.io/name: {{ include "antibot.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: antibot
{{- end -}}

{{/* Selector labels; call with (dict "root" . "component" "edge"). */}}
{{- define "antibot.selector" -}}
app.kubernetes.io/name: {{ include "antibot.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "antibot.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "antibot.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Image reference; call with (dict "root" . "image" <image map> "fallback" <image map or nil>). */}}
{{- define "antibot.image" -}}
{{- $repo := .image.repository -}}
{{- $tag := .image.tag -}}
{{- if and (not $repo) .fallback -}}
{{- $repo = .fallback.repository -}}
{{- if not $tag -}}{{- $tag = .fallback.tag -}}{{- end -}}
{{- end -}}
{{- printf "%s:%s" $repo (default (default .root.Chart.AppVersion .root.Values.image.tag) $tag) -}}
{{- end -}}

{{/* Resolved migration mode: hook | job | off (dev.enabled turns hook into job). */}}
{{- define "antibot.migrationMode" -}}
{{- if and .Values.dev.enabled (eq .Values.migration.mode "hook") -}}job{{- else -}}{{- .Values.migration.mode -}}{{- end -}}
{{- end -}}

{{- define "antibot.secretName" -}}
{{- default (include "antibot.fullname" .) .Values.existingSecret -}}
{{- end -}}

{{/* Service URLs: in-chart databases with dev.enabled, otherwise the external ones. */}}
{{- define "antibot.url.postgres" -}}
{{- if .Values.dev.enabled -}}postgres://antibot:antibot@{{ include "antibot.fullname" . }}-postgres:5432/antibot
{{- else -}}{{- required "externalServices.postgres.url is required (or set existingSecret / dev.enabled)" .Values.externalServices.postgres.url -}}{{- end -}}
{{- end -}}
{{- define "antibot.url.redis" -}}
{{- if .Values.dev.enabled -}}redis://{{ include "antibot.fullname" . }}-redis:6379/0
{{- else -}}{{- required "externalServices.redis.url is required (or set existingSecret / dev.enabled)" .Values.externalServices.redis.url -}}{{- end -}}
{{- end -}}
{{- define "antibot.url.nats" -}}
{{- if .Values.dev.enabled -}}nats://{{ include "antibot.fullname" . }}-nats:4222
{{- else -}}{{- required "externalServices.nats.url is required (or set existingSecret / dev.enabled)" .Values.externalServices.nats.url -}}{{- end -}}
{{- end -}}
{{- define "antibot.url.clickhouse" -}}
{{- if .Values.dev.enabled -}}http://{{ include "antibot.fullname" . }}-clickhouse:8123
{{- else -}}{{- required "externalServices.clickhouse.url is required (or set existingSecret / dev.enabled)" .Values.externalServices.clickhouse.url -}}{{- end -}}
{{- end -}}

{{/*
Secret data (plain values, key = environment variable name). Fails when a required value is missing and no existingSecret is used.
dev.enabled fills the dev-only defaults of .env.example.
*/}}
{{- define "antibot.secretData" -}}
{{- $dev := .Values.dev.enabled -}}
{{- $s := .Values.secrets -}}
AB_IP_HASH_KEY: {{ if $dev }}{{ default "dev-only-ip-hash-key-0123456789abcdef" $s.ipHashKey | quote }}{{ else }}{{ required "secrets.ipHashKey is required (or set existingSecret)" $s.ipHashKey | quote }}{{ end }}
AB_TOKEN_KEY: {{ if $dev }}{{ default "dev-only-token-key-fedcba9876543210" $s.tokenKey | quote }}{{ else }}{{ required "secrets.tokenKey is required (or set existingSecret)" $s.tokenKey | quote }}{{ end }}
AB_SESSION_SECRET: {{ if $dev }}{{ default "dev-only-session-secret-change-me-0123456789" $s.sessionSecret | quote }}{{ else }}{{ required "secrets.sessionSecret is required (or set existingSecret)" $s.sessionSecret | quote }}{{ end }}
AB_DATABASE_URL: {{ include "antibot.url.postgres" . | quote }}
AB_REDIS_URL: {{ include "antibot.url.redis" . | quote }}
AB_NATS_URL: {{ include "antibot.url.nats" . | quote }}
AB_CLICKHOUSE_URL: {{ include "antibot.url.clickhouse" . | quote }}
AB_CLICKHOUSE_PASSWORD: {{ if $dev }}"antibot"{{ else }}{{ required "externalServices.clickhouse.password is required (or set existingSecret)" .Values.externalServices.clickhouse.password | quote }}{{ end }}
{{- with $s.fpHashKey }}
AB_FP_HASH_KEY: {{ . | quote }}
{{- end }}
{{- with $s.acmeStorageKey }}
AB_ACME_STORAGE_KEY: {{ . | quote }}
{{- end }}
{{- with $s.poolKey }}
AB_POOL_KEY: {{ . | quote }}
{{- end }}
{{- with $s.captchaKey }}
AB_CAPTCHA_KEY: {{ . | quote }}
{{- end }}
{{- with $s.patIssuers }}
AB_PAT_ISSUERS: {{ . | quote }}
{{- end }}
{{- with $s.gsbApiKey }}
AB_GSB_API_KEY: {{ . | quote }}
{{- end }}
{{- with $s.seedPassword }}
AB_SEED_PASSWORD: {{ . | quote }}
{{- end }}
{{- with $s.otlpHeaders }}
OTEL_EXPORTER_OTLP_HEADERS: {{ . | quote }}
{{- end }}
{{- end -}}

{{/* Secret manifest body; call with (dict "root" . "name" <name> "hook" <bool>). */}}
{{- define "antibot.secretManifest" -}}
apiVersion: v1
kind: Secret
metadata:
  name: {{ .name }}
  labels:
    {{- include "antibot.labels" .root | nindent 4 }}
  {{- if .hook }}
  annotations:
    "helm.sh/hook": pre-install,pre-upgrade
    "helm.sh/hook-weight": "-30"
    "helm.sh/hook-delete-policy": before-hook-creation
  {{- end }}
type: Opaque
stringData:
  {{- include "antibot.secretData" .root | nindent 2 }}
{{- end -}}

{{/*
Non-secret configuration (environment variable name: value) shared by every workload that reads the ConfigMap.
Empty optional values are omitted so the services keep their own defaults.
*/}}
{{- define "antibot.configData" -}}
{{- $c := .Values.config -}}
{{- $api := default (printf "http://%s-api:%v" (include "antibot.fullname" .) .Values.api.port) $c.apiUrl -}}
AB_ENV: {{ $c.env | quote }}
AB_DEV_TRUST_TEST_HEADERS: {{ $c.devTrustTestHeaders | quote }}
AB_DEV_DEBUG: {{ $c.devDebug | quote }}
AB_AUTH_STUB: {{ $c.authStub | quote }}
AB_PUBLIC_BASE_URL: {{ $c.publicBaseUrl | quote }}
AB_DEFAULT_HOSTS: {{ $c.defaultHosts | quote }}
AB_DEFAULT_DECOY_URL: {{ $c.defaultDecoyUrl | quote }}
AB_ALLOWED_ORIGINS: {{ $c.allowedOrigins | quote }}
AB_API_URL: {{ $api | quote }}
AB_TRUSTED_PROXIES: {{ $c.trustedProxies | quote }}
AB_TARPIT_MAX: {{ $c.tarpitMax | quote }}
AB_DECISION_COLLECTOR_TIMEOUT_MS: {{ $c.decisionCollectorTimeoutMs | quote }}
AB_DECISION_SENSOR_TIMEOUT_MS: {{ $c.decisionSensorTimeoutMs | quote }}
AB_TCP_FP_ENABLED: {{ $c.tcpFpEnabled | quote }}
AB_RTT_ENABLED: {{ $c.rttEnabled | quote }}
AB_POW_ALG: {{ $c.powAlg | quote }}
AB_POW_SHA_BITS: {{ $c.powShaBits | quote }}
AB_POW_ARGON_BITS: {{ $c.powArgonBits | quote }}
AB_INTERACTIVE_ENABLED: {{ $c.interactiveEnabled | quote }}
AB_BOTAUTH_TRUSTED: {{ $c.botauthTrusted | quote }}
AB_BOTAUTH_FETCH: {{ $c.botauthFetch | quote }}
AB_DECOY_GENERATED: {{ $c.decoyGenerated | quote }}
AB_CLOAK_VERIFIED_AGENTS: {{ $c.cloakVerifiedAgents | quote }}
{{- with $c.cloakHtml }}
AB_CLOAK_HTML: {{ . | quote }}
{{- end }}
{{- with $c.cloakHtmlFile }}
AB_CLOAK_HTML_FILE: {{ . | quote }}
{{- end }}
AB_HIBP_ENABLED: {{ $c.hibpEnabled | quote }}
AB_HIBP_API_BASE: {{ $c.hibpApiBase | quote }}
AB_ALERTS_ENABLED: {{ $c.alertsEnabled | quote }}
AB_ALERTS_INTERVAL_MS: {{ $c.alertsIntervalMs | quote }}
AB_ALERTS_TIMEOUT_MS: {{ $c.alertsTimeoutMs | quote }}
AB_ALERTS_RETRY_BASE_MS: {{ $c.alertsRetryBaseMs | quote }}
AB_URLHAUS_FEED: {{ $c.urlhausFeed | quote }}
AB_PLATFORM_ADMIN_EMAILS: {{ $c.platformAdminEmails | quote }}
AB_CLICKHOUSE_DB: {{ (ternary "antibot" .Values.externalServices.clickhouse.database .Values.dev.enabled) | quote }}
AB_CLICKHOUSE_USER: {{ (ternary "antibot" .Values.externalServices.clickhouse.user .Values.dev.enabled) | quote }}
AB_DATA_DIR: "/data"
AB_MODEL_DIR: "/app/models"
AB_HTTP3_ENABLED: {{ $c.http3Enabled | quote }}
AB_HTTP3_ALT_PORT: {{ (default (toString .Values.edge.service.ports.https) (toString $c.http3AltPort)) | quote }}
AB_ACME_ENABLED: {{ $c.acmeEnabled | quote }}
{{- with $c.escalateOn }}
AB_ESCALATE_ON: {{ . | quote }}
{{- end }}
{{- with $c.edgeHsts }}
AB_EDGE_HSTS: {{ . | quote }}
{{- end }}
{{- with $c.quicCapture }}
AB_QUIC_CAPTURE: {{ . | quote }}
{{- end }}
{{- with $c.escalateInteractive }}
AB_ESCALATE_INTERACTIVE: {{ . | quote }}
{{- end }}
{{- with $c.acmeCa }}
AB_ACME_CA: {{ . | quote }}
{{- end }}
{{- with $c.acmeEmail }}
AB_ACME_EMAIL: {{ . | quote }}
{{- end }}
{{- with $c.acmeAgree }}
AB_ACME_AGREE: {{ . | quote }}
{{- end }}
{{- with $c.acmeRatePerMin }}
AB_ACME_RATE_PER_MIN: {{ . | quote }}
{{- end }}
{{- with $c.poolMinOrgs }}
AB_POOL_MIN_ORGS: {{ . | quote }}
{{- end }}
{{- with $c.poolMaxPerOrgMin }}
AB_POOL_MAX_PER_ORG_MIN: {{ . | quote }}
{{- end }}
{{- range $k, $v := $c.extra }}
{{ $k }}: {{ $v | toString | quote }}
{{- end }}
{{- end -}}

{{/* ConfigMap manifest; call with (dict "root" . "name" <name> "hook" <bool>). */}}
{{- define "antibot.configMapManifest" -}}
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .name }}
  labels:
    {{- include "antibot.labels" .root | nindent 4 }}
  {{- if .hook }}
  annotations:
    "helm.sh/hook": pre-install,pre-upgrade
    "helm.sh/hook-weight": "-30"
    "helm.sh/hook-delete-policy": before-hook-creation
  {{- end }}
data:
  {{- include "antibot.configData" .root | nindent 2 }}
{{- end -}}

{{/*
secretKeyRef env entries; call with (dict "root" . "required" (list KEYS) "optional" (list KEYS) ["secret" <Secret name override>]).
*/}}
{{- define "antibot.secretEnv" -}}
{{- $name := default (include "antibot.secretName" .root) .secret -}}
{{- range .required }}
- name: {{ . }}
  valueFrom:
    secretKeyRef:
      name: {{ $name }}
      key: {{ . }}
{{- end }}
{{- range .optional }}
- name: {{ . }}
  valueFrom:
    secretKeyRef:
      name: {{ $name }}
      key: {{ . }}
      optional: true
{{- end }}
{{- end -}}

{{/* OpenTelemetry env; call with (dict "root" . "service" "edge"). Empty when no endpoint is configured (tracing off). */}}
{{- define "antibot.otelEnv" -}}
{{- with .root.Values.observability.otel }}
{{- if .endpoint }}
- name: OTEL_EXPORTER_OTLP_ENDPOINT
  value: {{ .endpoint | quote }}
- name: OTEL_TRACES_SAMPLER
  value: parentbased_traceidratio
- name: OTEL_TRACES_SAMPLER_ARG
  value: {{ .sampleRatio | toString | quote }}
{{- end }}
{{- end }}
{{- if .root.Values.observability.otel.endpoint }}
- name: OTEL_SERVICE_NAME
  value: {{ printf "antibot-%s" .service | quote }}
{{- end }}
{{- end -}}

{{/* Container security context; call with the numeric uid. */}}
{{- define "antibot.containerSecurityContext" -}}
runAsNonRoot: true
runAsUser: {{ . }}
runAsGroup: {{ . }}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
privileged: false
capabilities:
  drop: ["ALL"]
{{- end -}}

{{/* Pod-level security context; call with (dict "root" . "uid" 1000). */}}
{{- define "antibot.podSecurityContext" -}}
fsGroup: {{ .uid }}
{{- with .root.Values.podSecurityContext }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "antibot.pullSecrets" -}}
{{- with .Values.image.pullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/* Scheduling constraints; call with (dict "c" <component values>). */}}
{{- define "antibot.scheduling" -}}
{{- with .c.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .c.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .c.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .c.topologySpreadConstraints }}
topologySpreadConstraints:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
