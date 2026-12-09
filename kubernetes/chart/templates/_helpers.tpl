{{/*
Helpers of the mr-server-management chart (plan 1.12; D6, D9; T43).
*/}}

{{/* FIXED resource name prefix, independent of the release name (the Service
     mr-server-management-postgres:5432 is a contract of the API, the observer datasource and the runbook). */}}
{{- define "msm.fullname" -}}
mr-server-management
{{- end -}}

{{/* Common labels; "app" is used by the cluster's Prometheus relabelling. */}}
{{- define "msm.labels" -}}
app: {{ include "msm.fullname" . }}
app.kubernetes.io/name: mr-server-management
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/part-of: mr-server-management
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{/* Selector labels of one component: include "msm.selectorLabels" (dict "ctx" . "component" "api"). */}}
{{- define "msm.selectorLabels" -}}
app.kubernetes.io/name: mr-server-management
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/* A required value that comes from the external values file:
     include "msm.pending" (dict "value" .Values.nfs.server "key" "nfs.server")
     -> the value, or the render fails with "PENDING(deploy): <key>" (apply.sh / validate.sh count these). */}}
{{- define "msm.pending" -}}
{{- if or (kindIs "invalid" .value) (empty .value) -}}
{{- fail (printf "PENDING(deploy): %s" .key) -}}
{{- end -}}
{{- .value -}}
{{- end -}}

{{/* Image reference repository:tag@digest (D9): include "msm.image" (dict "image" .Values.api.image "key"
     "api.image"). Tag and digest are mandatory (empty -> PENDING(deploy): <key>.tag / <key>.digest), the tag is
     never "latest", the digest is sha256:<64 lower-case hex>. */}}
{{- define "msm.image" -}}
{{- $tag := include "msm.pending" (dict "value" .image.tag "key" (printf "%s.tag" .key)) -}}
{{- if eq (lower $tag) "latest" -}}
{{- fail (printf "%s.tag: \"latest\" is not allowed (pin a release tag and its digest)" .key) -}}
{{- end -}}
{{- $digest := include "msm.pending" (dict "value" .image.digest "key" (printf "%s.digest" .key)) -}}
{{- if and $digest (not (regexMatch "^sha256:[0-9a-f]{64}$" $digest)) -}}
{{- fail (printf "%s.digest must be sha256:<64 lower-case hex>" .key) -}}
{{- end -}}
{{- printf "%s:%s@%s" (required (printf "%s.repository is required" .key) .image.repository) $tag $digest -}}
{{- end -}}

{{/* Pod / container security contexts of PSA "restricted" (namespace label, plan 1.12). */}}
{{- define "msm.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: {{ .runAsUser }}
runAsGroup: {{ .runAsGroup }}
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "msm.containerSecurityContext" -}}
allowPrivilegeEscalation: false
privileged: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}

{{/* Storage objects survive an Argo CD prune and a Helm uninstall (D1: Retain + keep). */}}
{{- define "msm.keepAnnotations" -}}
helm.sh/resource-policy: keep
argocd.argoproj.io/sync-options: Prune=false,Delete=false
{{- end -}}
