package transforms

import (
	"encoding/json"
	"net/http"
	"strings"
)

// WithJsonBody returns a Gomega Transform that extracts the JSON body from the
// response and returns it as a map[string]interface{}
func WithJsonBody() func(b []byte) map[string]any {
	return func(b []byte) map[string]any {
		// parse the response body as JSON
		var bodyJson map[string]any
		json.Unmarshal(b, &bodyJson)

		return bodyJson
	}
}

func WithEchoHeaders() func(b []byte) map[string]string {
	return func(b []byte) map[string]string {
		headers := http.Header{}
		for line := range strings.Lines(string(b)) {
			if header, ok := strings.CutPrefix(line, "RequestHeader="); ok {
				if key, value, ok := strings.Cut(strings.TrimRight(header, "\r\n"), ":"); ok {
					headers.Add(key, value)
				}
			}
		}
		result := make(map[string]string, len(headers))
		for k, v := range headers {
			result[k] = strings.Join(v, ",")
		}
		return result
	}
}
