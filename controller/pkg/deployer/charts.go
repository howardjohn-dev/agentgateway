package deployer

import (
	"embed"
	"errors"
	"fmt"
	"strings"
	"text/template"

	"github.com/Masterminds/sprig/v3"
	"sigs.k8s.io/yaml"

	"github.com/agentgateway/agentgateway/controller/pkg/version"
)

//go:embed agentgateway-proxy/Chart.yaml all:agentgateway-proxy/templates
var agentgatewayProxyChart embed.FS

type ProxyChart struct {
	templates  *template.Template
	AppVersion string `json:"appVersion"`
}

func LoadAgentgatewayChart() (*ProxyChart, error) {
	chart := &ProxyChart{AppVersion: version.Version}
	if version.Version == version.UndefinedVersion {
		data, err := agentgatewayProxyChart.ReadFile("agentgateway-proxy/Chart.yaml")
		if err != nil {
			return nil, err
		}
		if err := yaml.Unmarshal(data, chart); err != nil {
			return nil, err
		}
	}

	t := template.New("agentgateway").Option("missingkey=zero")
	funcs := sprig.HermeticTxtFuncMap()
	funcs["include"] = func(name string, data any) (string, error) {
		var buf strings.Builder
		err := t.ExecuteTemplate(&buf, strings.TrimPrefix(name, "agentgateway/templates/"), data)
		return buf.String(), err
	}
	funcs["required"] = func(message string, value any) (any, error) {
		if value == nil || value == "" {
			return nil, errors.New(message)
		}
		return value, nil
	}
	funcs["toYaml"] = func(value any) (string, error) {
		data, err := yaml.Marshal(value)
		return strings.TrimSuffix(string(data), "\n"), err
	}
	funcs["fromYaml"] = func(value string) (map[string]any, error) {
		var result map[string]any
		err := yaml.Unmarshal([]byte(value), &result)
		return result, err
	}
	if _, err := t.Funcs(funcs).ParseFS(agentgatewayProxyChart, "agentgateway-proxy/templates/*"); err != nil {
		return nil, err
	}
	chart.templates = t
	return chart, nil
}

func (d *Deployer) RenderManifest(ns, name string, vals map[string]any) ([]byte, error) {
	data := map[string]any{
		"Values":   vals,
		"Chart":    d.agentgatewayChart,
		"Template": map[string]string{"BasePath": "agentgateway/templates"},
	}
	// Keep the install order so dependencies exist before the workload starts.
	var manifest, doc strings.Builder
	for _, file := range []string{"serviceaccount.yaml", "configmap.yaml", "xds-ca-configmap.yaml", "service.yaml", "daemonset.yaml", "deployment.yaml"} {
		doc.Reset()
		if err := d.agentgatewayChart.templates.ExecuteTemplate(&doc, file, data); err != nil {
			return nil, fmt.Errorf("failed to render %s for %s/%s: %w", file, ns, name, err)
		}
		if body := strings.TrimSpace(doc.String()); body != "" {
			fmt.Fprintf(&manifest, "---\n# Source: agentgateway/templates/%s\n%s\n\n", file, body)
		}
	}
	return []byte(manifest.String()), nil
}
