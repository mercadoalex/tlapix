{{/*
Expand the name of the chart.
*/}}
{{- define "tlapix.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "tlapix.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "tlapix.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "tlapix.labels" -}}
helm.sh/chart: {{ include "tlapix.chart" . }}
{{ include "tlapix.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "tlapix.selectorLabels" -}}
app.kubernetes.io/name: {{ include "tlapix.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Agent selector labels
*/}}
{{- define "tlapix.agentSelectorLabels" -}}
app.kubernetes.io/name: {{ include "tlapix.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: agent
{{- end }}

{{/*
Central selector labels
*/}}
{{- define "tlapix.centralSelectorLabels" -}}
app.kubernetes.io/name: {{ include "tlapix.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: central
{{- end }}

{{/*
Service account name
*/}}
{{- define "tlapix.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "tlapix.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Image tag (defaults to appVersion)
*/}}
{{- define "tlapix.imageTag" -}}
{{- default .Chart.AppVersion .Values.agent.image.tag }}
{{- end }}

{{/*
Auth token source validation. Fails the render when UI or metrics is enabled without tokens.
Returns "existing", "inline" or "" (nothing needed).
*/}}
{{- define "tlapix.authSource" -}}
{{- $needed := or .Values.webUi.enabled .Values.observability.prometheus.enabled -}}
{{- if $needed -}}
{{- if and .Values.auth.existingSecret (gt (len .Values.auth.tokens) 0) -}}
{{- fail "auth.existingSecret and auth.tokens are mutually exclusive; set only one" -}}
{{- end -}}
{{- if .Values.auth.existingSecret -}}
existing
{{- else if gt (len .Values.auth.tokens) 0 -}}
{{- $roles := list -}}
{{- range .Values.auth.tokens -}}
{{- if not (and .id .token .role) -}}
{{- fail "each auth.tokens entry needs id, role and token" -}}
{{- end -}}
{{- if not (has .role (list "ui" "metrics")) -}}
{{- fail (printf "auth.tokens role must be \"ui\" or \"metrics\", got %q" .role) -}}
{{- end -}}
{{- if lt (len .token) 32 -}}
{{- fail (printf "auth.tokens entry %q is shorter than 32 characters; generate one with: openssl rand -hex 32" .id) -}}
{{- end -}}
{{- if lt (len (uniq (splitList "" .token))) 10 -}}
{{- fail (printf "auth.tokens entry %q has too few distinct characters; generate one with: openssl rand -hex 32" .id) -}}
{{- end -}}
{{- $roles = append $roles .role -}}
{{- end -}}
{{- if and .Values.webUi.enabled (not (has "ui" $roles)) -}}
{{- fail "webUi.enabled is true but auth.tokens has no entry with role \"ui\"" -}}
{{- end -}}
{{- if and .Values.observability.prometheus.enabled (not (has "metrics" $roles)) -}}
{{- fail "observability.prometheus.enabled is true but auth.tokens has no entry with role \"metrics\"" -}}
{{- end -}}
inline
{{- else -}}
{{- fail "Authentication is required: the web UI and /metrics refuse to start without tokens. Set auth.existingSecret (a Secret with a hashed token list) or auth.tokens (plaintext, hashed by the chart), or disable webUi.enabled and observability.prometheus.enabled. See docs/security.md." -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/* Name of the Secret holding the hashed token list */}}
{{- define "tlapix.authSecretName" -}}
{{- if .Values.auth.existingSecret -}}{{ .Values.auth.existingSecret }}{{- else -}}{{ include "tlapix.fullname" . }}-auth{{- end -}}
{{- end }}

{{/* Name of the Secret holding the plaintext scrape token */}}
{{- define "tlapix.scrapeSecretName" -}}
{{- if .Values.observability.prometheus.serviceMonitor.tokenSecret.name -}}{{ .Values.observability.prometheus.serviceMonitor.tokenSecret.name }}{{- else -}}{{ include "tlapix.fullname" . }}-scrape{{- end -}}
{{- end }}

{{/* Volume mount and volume for the token Secret */}}
{{- define "tlapix.authVolumeMount" -}}
{{- if include "tlapix.authSource" . }}
- name: auth
  mountPath: /etc/tlapix-auth
  readOnly: true
{{- end }}
{{- end }}

{{- define "tlapix.authVolume" -}}
{{- if include "tlapix.authSource" . }}
- name: auth
  secret:
    secretName: {{ include "tlapix.authSecretName" . }}
    defaultMode: 0444
    items:
      - key: {{ .Values.auth.existingSecretKey }}
        path: tokens.json
{{- end }}
{{- end }}

{{/* Daemon config. Agents (hostNetwork) get no web UI or metrics listener. */}}
{{- define "tlapix.config" -}}
{{- $root := .root -}}
{{- $agent := .agent -}}
health_bind = "0.0.0.0:{{ $root.Values.health.port }}"

[collector]
interfaces = {{ $root.Values.agent.interfaces | toJson }}
ring_buffer_size_mb = {{ $root.Values.agent.ringBufferSizeMb }}
local_buffer_capacity = {{ $root.Values.agent.localBufferCapacity }}
metadata_retention_days = {{ $root.Values.observability.metadataRetentionDays }}

[analyzer]
ai_model_path = "{{ $root.Values.analyzer.aiModelPath }}"
ai_timeout_secs = {{ $root.Values.analyzer.aiTimeoutSecs }}
inventory_poll_interval_secs = {{ $root.Values.analyzer.inventoryPollIntervalSecs }}
prediction_reevaluation_hours = {{ $root.Values.analyzer.predictionReevaluationHours }}
renewal_threshold_probability = {{ $root.Values.analyzer.renewalThreshold }}

{{- if eq $root.Values.analyzer.inventorySource.type "file" }}
[analyzer.inventory_source]
type = "file"
path = "{{ $root.Values.analyzer.inventorySource.filePath }}"
{{- else if eq $root.Values.analyzer.inventorySource.type "api" }}
[analyzer.inventory_source]
type = "api"
endpoint = "{{ $root.Values.analyzer.inventorySource.apiEndpoint }}"
auth_token = "{{ $root.Values.analyzer.inventorySource.apiAuthToken }}"
{{- else }}
[analyzer.inventory_source]
type = "file"
path = "/etc/tlapix/inventory.json"
{{- end }}

[executor]
max_map_entries = {{ $root.Values.executor.maxMapEntries }}
max_map_memory_mb = {{ $root.Values.executor.maxMapMemoryMb }}
directive_expiry_hours = {{ $root.Values.executor.directiveExpiryHours }}
retry_max_attempts = {{ $root.Values.executor.retryMaxAttempts }}
retry_base_ms = {{ $root.Values.executor.retryBaseMs }}

{{- if $root.Values.acme.enabled }}
[executor.acme_config]
directory_url = "{{ $root.Values.acme.directoryUrl }}"
contact_email = "{{ $root.Values.acme.contactEmail }}"
credentials_path = "/etc/tlapix/acme-credentials.json"
{{- end }}

{{- if $root.Values.webhooks }}
{{- range $root.Values.webhooks }}
[[executor.webhooks]]
endpoint = "{{ .endpoint }}"
timeout_secs = {{ .timeoutSecs | default 10 }}
retry_max = {{ .retryMax | default 3 }}
retry_base_secs = {{ .retryBaseSecs | default 1 }}
{{- end }}
{{- else }}
webhooks = []
{{- end }}

[observability]
{{- if $root.Values.observability.otlp.enabled }}
otlp_endpoint = "{{ $root.Values.observability.otlp.endpoint }}"
{{- if $root.Values.observability.otlp.authToken }}
otlp_auth_token = "{{ $root.Values.observability.otlp.authToken }}"
{{- end }}
{{- end }}
otlp_export_interval_secs = {{ $root.Values.observability.otlp.exportIntervalSecs | default 60 }}
{{- if and (not $agent) $root.Values.observability.prometheus.enabled }}
prometheus_bind = "0.0.0.0:{{ $root.Values.observability.prometheus.port }}"
{{- end }}
{{- if $root.Values.observability.statsd.enabled }}
statsd_endpoint = "{{ $root.Values.observability.statsd.endpoint }}"
{{- end }}
audit_retention_days = {{ $root.Values.observability.auditRetentionDays }}

{{- if and (not $agent) $root.Values.webUi.enabled }}

[web_ui]
bind = "0.0.0.0:{{ $root.Values.webUi.port }}"

[web_ui.auth]
tokens_file = "/etc/tlapix-auth/tokens.json"
{{- end }}
{{- if and (not $agent) $root.Values.observability.prometheus.enabled }}

[observability.metrics_auth]
tokens_file = "/etc/tlapix-auth/tokens.json"
{{- end }}
{{- end }}
