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
    defaultMode: 0440
    items:
      - key: {{ .Values.auth.existingSecretKey }}
        path: tokens.json
{{- end }}
{{- end }}
