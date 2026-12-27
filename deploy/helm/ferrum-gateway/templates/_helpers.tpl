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
{{- /* Comma separated names. `dataPlane.imagePullSecrets` unset (null) means the ones of the controller. */ -}}
{{- define "ferrum.dataPlaneImagePullSecrets" -}}
{{- $s := .Values.dataPlane.imagePullSecrets -}}
{{- if kindIs "invalid" $s -}}{{- $s = .Values.imagePullSecrets -}}{{- end -}}
{{- $names := list -}}
{{- range $s -}}{{- $names = append $names .name -}}{{- end -}}
{{- join "," $names -}}
{{- end -}}
{{- /*
FR-19: the DistributedRateLimitPolicy document (ratelimit.yaml). The values map is passed through as is (the controller
rejects unknown fields and exits 1), with apiVersion and kind added when absent. Tenant budgets need tenancy.
*/ -}}
{{- define "ferrum.rateLimitPolicy" -}}
{{- $p := .Values.distributedRateLimit.policy | default dict -}}
{{- if not (kindIs "map" $p) -}}
{{- fail "distributedRateLimit.policy must be a map (backends, policies)" -}}
{{- end -}}
{{- range ($p.policies | default list) -}}
{{- if and (kindIs "map" .) (hasKey . "tenant") (not $.Values.tenancy.enabled) -}}
{{- fail "distributedRateLimit.policy: tenant budgets need tenancy.enabled=true" -}}
{{- end -}}
{{- end -}}
{{- $doc := merge (deepCopy $p) (dict "apiVersion" "ferrum.io/v1alpha1" "kind" "DistributedRateLimitPolicy") -}}
{{- if not (hasKey $doc "backends") -}}{{- $_ := set $doc "backends" list -}}{{- end -}}
{{- if not (hasKey $doc "policies") -}}{{- $_ := set $doc "policies" list -}}{{- end -}}
{{- toYaml $doc -}}
{{- end -}}
{{- /*
The JwtPolicy document (jwt.yaml, ADR 0009). The values map is passed through as is (the controller rejects unknown
fields and exits 1), with apiVersion and kind added when absent.
*/ -}}
{{- define "ferrum.jwtPolicy" -}}
{{- $p := .Values.jwt.policy | default dict -}}
{{- if not (kindIs "map" $p) -}}
{{- fail "jwt.policy must be a map (policies)" -}}
{{- end -}}
{{- $doc := merge (deepCopy $p) (dict "apiVersion" "ferrum.io/v1alpha1" "kind" "JwtPolicy") -}}
{{- if not (hasKey $doc "policies") -}}{{- $_ := set $doc "policies" list -}}{{- end -}}
{{- toYaml $doc -}}
{{- end -}}
