{{- define "smsc.name" -}}{{ .Release.Name }}-smsc{{- end -}}
{{- define "smsc.labels" -}}
app.kubernetes.io/name: smsc
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
