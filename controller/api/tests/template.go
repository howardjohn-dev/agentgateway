package tests

import (
	"strings"
	"testing"
	"text/template"

	"github.com/Masterminds/sprig/v3"
)

func RenderTemplate(t *testing.T, source string, data any) string {
	t.Helper()
	tmpl, err := template.New("policy").Funcs(sprig.HermeticTxtFuncMap()).Parse(source)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := tmpl.Execute(&out, data); err != nil {
		t.Fatal(err)
	}
	return out.String()
}
