{{- define "kordex-suc.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- define "kordex-suc.fullname" -}}
{{- printf "%s-%s" .Release.Name (include "kordex-suc.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
