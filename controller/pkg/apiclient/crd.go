// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package apiclient

import (
	"log/slog"
	"os"
	"strings"

	"github.com/Masterminds/semver/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/gateway-api/pkg/consts"

	"github.com/agentgateway/agentgateway/controller/pkg/config/schema/gatewayapi"
)

// CRDFilter selects enabled resources served by compatible CRD versions.
func CRDFilter() func(*metav1.PartialObjectMetadata) bool {
	ignored := strings.Split(os.Getenv("PILOT_IGNORE_RESOURCES"), ",")
	included := strings.Split(os.Getenv("PILOT_INCLUDE_RESOURCES"), ",")
	matches := func(name string, filters []string) bool {
		for _, filter := range filters {
			f := strings.TrimSpace(filter)
			if name == f || (strings.HasPrefix(f, "*.") && strings.HasSuffix(name, f[1:])) {
				return true
			}
		}
		return false
	}
	return func(crd *metav1.PartialObjectMetadata) bool {
		return (!matches(crd.Name, ignored) || matches(crd.Name, included)) && minimumVersionFilter(crd)
	}
}

// Only start an informer once the installed Gateway API bundle serves its required version.
func minimumVersionFilter(crd *metav1.PartialObjectMetadata) bool {
	mv, f := gatewayapi.MinimumCRDVersions[crd.Name]
	if !f {
		return true
	}
	bv, f := crd.Annotations[consts.BundleVersionAnnotation]
	if !f {
		slog.Error("missing Gateway API bundle version", "crd", crd.Name)
		return false
	}
	// Development Gateway API bundles use this sentinel version. They may contain changes newer
	// than the latest released bundle, so they always satisfy the minimum version requirement.
	if bv == "v0.0.0-dev" {
		return true
	}
	fv, err := semver.NewVersion(bv)
	if err != nil {
		slog.Error("invalid Gateway API bundle version", "crd", crd.Name, "version", bv, "error", err)
		return false
	}
	// Ignore RC tags, etc. We 'round up' those.
	nv, err := fv.SetPrerelease("")
	if err != nil {
		slog.Error("invalid Gateway API bundle version", "crd", crd.Name, "version", bv, "error", err)
		return false
	}
	if nv.LessThan(mv) {
		slog.Warn("skipping CRD from an older Gateway API bundle", "crd", crd.Name, "version", fv, "minimum", mv)
		return false
	}
	return true
}
