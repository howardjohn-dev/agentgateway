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

package model

import (
	"log/slog"

	"github.com/agentgateway/krt"
	"google.golang.org/protobuf/proto"
	meshapi "istio.io/api/mesh/v1alpha1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/agentgateway/agentgateway/controller/pkg/config/mesh/labelselector"
)

type MeshConfig struct {
	*meshapi.MeshConfig
}

func (m MeshConfig) ResourceName() string { return "MeshConfigResource" }

func (m MeshConfig) Equals(other MeshConfig) bool {
	return proto.Equal(m.MeshConfig, other.MeshConfig)
}

// ServiceVisibility determines which namespaces can see a ServiceEntry.
type ServiceVisibility int

const (
	ServiceVisibilityPublic ServiceVisibility = iota
	ServiceVisibilityNamespace
	ServiceVisibilityNone
)

// ServiceEntryVisibilityMatcher compiles the mesh policy once for all ServiceEntries.
type ServiceEntryVisibilityMatcher struct {
	source *meshapi.ServiceEntryVisibility
	// Compiled entirely from source, which Equals compares.
	// +noKrtEquals
	policies []visibilityPolicy
}

type visibilityPolicy struct {
	visibility ServiceVisibility
	selectors  []labels.Selector
}

func (m ServiceEntryVisibilityMatcher) ResourceName() string { return "ServiceEntryVisibility" }

func (m ServiceEntryVisibilityMatcher) Equals(other ServiceEntryVisibilityMatcher) bool {
	return proto.Equal(m.source, other.source)
}

func (m *ServiceEntryVisibilityMatcher) Configured() bool {
	return m != nil && m.source != nil
}

// VisibilityFor returns the first policy with all selectors matching the namespace.
func (m *ServiceEntryVisibilityMatcher) VisibilityFor(nsLabels map[string]string) ServiceVisibility {
	if !m.Configured() {
		return ServiceVisibilityPublic
	}
policies:
	for _, policy := range m.policies {
		for _, selector := range policy.selectors {
			if !selector.Matches(labels.Set(nsLabels)) {
				continue policies
			}
		}
		return policy.visibility
	}
	return toServiceVisibility(m.source.GetDefaultVisibility())
}

// CompileServiceEntryVisibility returns a best-effort matcher and reports whether all rules compiled.
func CompileServiceEntryVisibility(sev *meshapi.ServiceEntryVisibility) (*ServiceEntryVisibilityMatcher, bool) {
	out := &ServiceEntryVisibilityMatcher{source: sev}
	ok := true
	for _, policy := range sev.GetPolicies() {
		vp := visibilityPolicy{visibility: toServiceVisibility(policy.GetVisibility())}
		for _, rule := range policy.GetMatchingRules() {
			// Unknown matchers return a nil namespace selector, which matches nothing.
			selector, err := labelselector.LabelSelectorAsSelector(rule.GetNamespaceSelector())
			if err != nil {
				slog.Error("failed to convert serviceEntryVisibility namespace selector", "error", err)
				selector = labels.Nothing()
				ok = false
			}
			vp.selectors = append(vp.selectors, selector)
		}
		out.policies = append(out.policies, vp)
	}
	return out, ok
}

func ServiceEntryVisibilityCollection(
	meshConfig krt.Collection[MeshConfig],
	opts krt.OptionsBuilder,
) krt.Singleton[ServiceEntryVisibilityMatcher] {
	return krt.NewSingleton[ServiceEntryVisibilityMatcher](func(ctx krt.HandlerContext) *ServiceEntryVisibilityMatcher {
		var sev *meshapi.ServiceEntryVisibility
		if mc := krt.FetchOne(ctx, meshConfig); mc != nil {
			sev = mc.GetServiceEntryVisibility()
		}
		m, ok := CompileServiceEntryVisibility(sev)
		if !ok {
			// Keep the last good matcher on a bad configuration update.
			ctx.DiscardResult()
		}
		return m
	}, opts.WithName("ServiceEntryVisibility")...)
}

func toServiceVisibility(v meshapi.ServiceEntryVisibility_Visibility) ServiceVisibility {
	switch v {
	case meshapi.ServiceEntryVisibility_NAMESPACE:
		return ServiceVisibilityNamespace
	case meshapi.ServiceEntryVisibility_NONE:
		return ServiceVisibilityNone
	default:
		return ServiceVisibilityPublic
	}
}
