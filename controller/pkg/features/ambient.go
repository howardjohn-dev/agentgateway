// Package features preserves the ambient settings used by address discovery.
package features

import (
	"os"
	"strconv"
)

var (
	EnableAmbientMultiNetwork              = boolEnv("PILOT_ENABLE_AMBIENT", false) && boolEnv("AMBIENT_ENABLE_MULTI_NETWORK", false)
	EnableServiceEntrySelectPods           = boolEnv("PILOT_ENABLE_SERVICEENTRY_SELECT_PODS", true)
	EnableWildcardHostServiceEntriesForTLS = boolEnv("ENABLE_WILDCARD_HOST_SERVICE_ENTRIES_FOR_TLS", false)
	EnableIPAutoallocate                   = boolEnv("PILOT_ENABLE_IP_AUTOALLOCATE", true)
)

func boolEnv(key string, fallback bool) bool {
	value, err := strconv.ParseBool(os.Getenv(key))
	if err != nil {
		return fallback
	}
	return value
}
