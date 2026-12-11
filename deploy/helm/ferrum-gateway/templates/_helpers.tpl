{{- define "ferrum.fullname" -}}
{{- if .Values.fullnameOverride -}}{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}{{- $n := default .Chart.Name .Values.nameOverride -}}
{{- if contains $n .Release.Name -}}{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}{{- printf "%s-%s" .Release.Name $n | trunc 63 | trimSuffix "-" -}}{{- end -}}{{- end -}}
{{- end -}}
{{- define "ferrum.labels" -}}
app.kubernetes.io/name: ferrum-controller
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}
{{- define "ferrum.selector" -}}
app.kubernetes.io/name: ferrum-controller
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "ferrum.image" -}}{{ printf "%s:%s" .Values.image.repository (default (printf "v%s" .Chart.AppVersion) .Values.image.tag) }}{{- end -}}
{{- define "ferrum.dataPlaneImage" -}}{{ default (include "ferrum.image" .) .Values.dataPlane.image }}{{- end -}}
