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

package mesh

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/golang/protobuf/jsonpb" //nolint:staticcheck // Match Istio's merge semantics for omitted fields.
	"google.golang.org/protobuf/types/known/durationpb"
	wrappers "google.golang.org/protobuf/types/known/wrapperspb"
	meshconfig "istio.io/api/mesh/v1alpha1"
	"istio.io/api/networking/v1alpha3"
	"sigs.k8s.io/yaml"

	"github.com/agentgateway/agentgateway/controller/pkg/config/constants"
	"github.com/agentgateway/agentgateway/controller/pkg/config/labels"
)

// DefaultProxyConfig for individual proxies
func DefaultProxyConfig() *meshconfig.ProxyConfig {
	return &meshconfig.ProxyConfig{
		ConfigPath:               constants.ConfigPathDir,
		ClusterName:              &meshconfig.ProxyConfig_ServiceCluster{ServiceCluster: constants.ServiceClusterName},
		DrainDuration:            durationpb.New(45 * time.Second),
		TerminationDrainDuration: durationpb.New(5 * time.Second),
		ProxyAdminPort:           15000,
		ControlPlaneAuthPolicy:   meshconfig.AuthenticationPolicy_MUTUAL_TLS,
		DiscoveryAddress:         "istiod.istio-system.svc:15012",

		// Code defaults
		BinaryPath:     constants.BinaryPathFilename,
		StatNameLength: 189,
		StatusPort:     15020,
	}
}

// DefaultMeshConfig returns the default mesh config.
// This is merged with values from the mesh config map.
func DefaultMeshConfig() *meshconfig.MeshConfig {
	proxyConfig := DefaultProxyConfig()

	// Defaults matching the standard install
	// order matches the generated mesh config.
	return &meshconfig.MeshConfig{
		EnableTracing:               true,
		AccessLogFile:               "",
		AccessLogEncoding:           meshconfig.MeshConfig_TEXT,
		AccessLogFormat:             "",
		EnableEnvoyAccessLogService: false,
		ProtocolDetectionTimeout:    durationpb.New(0),
		IngressService:              "istio-ingressgateway",
		IngressControllerMode:       meshconfig.MeshConfig_STRICT,
		IngressClass:                "istio",
		TrustDomain:                 constants.DefaultClusterLocalDomain,
		TrustDomainAliases:          []string{},
		EnableAutoMtls:              wrappers.Bool(true),
		OutboundTrafficPolicy:       &meshconfig.MeshConfig_OutboundTrafficPolicy{Mode: meshconfig.MeshConfig_OutboundTrafficPolicy_ALLOW_ANY},
		InboundTrafficPolicy:        &meshconfig.MeshConfig_InboundTrafficPolicy{Mode: meshconfig.MeshConfig_InboundTrafficPolicy_PASSTHROUGH},
		LocalityLbSetting: &v1alpha3.LocalityLoadBalancerSetting{
			Enabled: wrappers.Bool(true),
		},
		DefaultConfig: proxyConfig,

		RootNamespace:                  constants.IstioSystemNamespace,
		ProxyListenPort:                15001,
		ProxyInboundListenPort:         15006,
		ConnectTimeout:                 durationpb.New(10 * time.Second),
		DefaultServiceExportTo:         []string{"*"},
		DefaultVirtualServiceExportTo:  []string{"*"},
		DefaultDestinationRuleExportTo: []string{"*"},
		// DnsRefreshRate is only used when DNS requests fail (NXDOMAIN or SERVFAIL). For success, the TTL
		// will be used.
		// https://datatracker.ietf.org/doc/html/rfc2308#section-3 defines how negative DNS results should handle TTLs,
		// but Envoy does not respect this (https://github.com/envoyproxy/envoy/issues/20885).
		// To counter this, we bump up the default to 60s to avoid overloading DNS servers.
		DnsRefreshRate:  durationpb.New(60 * time.Second),
		ServiceSettings: make([]*meshconfig.MeshConfig_ServiceSettings, 0),

		EnablePrometheusMerge: wrappers.Bool(true),
		DefaultProviders:      &meshconfig.MeshConfig_DefaultProviders{},
		ExtensionProviders: []*meshconfig.MeshConfig_ExtensionProvider{
			{
				Name: "prometheus",
				Provider: &meshconfig.MeshConfig_ExtensionProvider_Prometheus{
					Prometheus: &meshconfig.MeshConfig_ExtensionProvider_PrometheusMetricsProvider{},
				},
			},
			{
				Name: "stackdriver",
				Provider: &meshconfig.MeshConfig_ExtensionProvider_Stackdriver{
					Stackdriver: &meshconfig.MeshConfig_ExtensionProvider_StackdriverProvider{},
				},
			},
			{
				Name: "envoy",
				Provider: &meshconfig.MeshConfig_ExtensionProvider_EnvoyFileAccessLog{
					EnvoyFileAccessLog: &meshconfig.MeshConfig_ExtensionProvider_EnvoyFileAccessLogProvider{
						Path: "/dev/stdout",
					},
				},
			},
		},
	}
}

// ParseMeshConfig applies the mesh ConfigMap to Istio's defaults. The proxy
// settings merge field by field and extension providers merge by name.
func ParseMeshConfig(raw string) (*meshconfig.MeshConfig, error) {
	data, err := yaml.YAMLToJSON([]byte(raw))
	if err != nil {
		return nil, err
	}
	cfg := DefaultMeshConfig()
	proxy := cfg.DefaultConfig
	providers := cfg.ExtensionProviders
	cfg.ExtensionProviders = nil
	// jsonpb preserves existing values for omitted fields, including scalars.
	decoder := jsonpb.Unmarshaler{AllowUnknownFields: true}
	if err := decoder.Unmarshal(bytes.NewReader(data), cfg); err != nil {
		return nil, err
	}
	if cfg.DefaultConfig != proxy {
		var nested struct {
			DefaultConfig json.RawMessage `json:"defaultConfig"`
		}
		if err := json.Unmarshal(data, &nested); err != nil {
			return nil, err
		}
		if len(nested.DefaultConfig) > 0 {
			if err := decoder.Unmarshal(bytes.NewReader(nested.DefaultConfig), proxy); err != nil {
				return nil, err
			}
		}
		cfg.DefaultConfig = proxy
	}
	for _, p := range cfg.ExtensionProviders {
		idx := slices.IndexFunc(providers, func(x *meshconfig.MeshConfig_ExtensionProvider) bool {
			return x.Name == p.Name
		})
		if idx < 0 {
			providers = append(providers, p)
		} else {
			providers[idx] = p
		}
	}
	cfg.ExtensionProviders = providers
	slices.Sort(cfg.TrustDomainAliases)
	cfg.TrustDomainAliases = slices.Compact(cfg.TrustDomainAliases)
	for _, domain := range append([]string{cfg.TrustDomain}, cfg.TrustDomainAliases...) {
		for part := range strings.SplitSeq(strings.TrimSuffix(domain, "."), ".") {
			if !labels.IsDNS1123Label(part) {
				return nil, fmt.Errorf("invalid trust domain %q", domain)
			}
		}
	}
	if cfg.ProxyListenPort < 1 || cfg.ProxyListenPort > 65535 {
		return nil, fmt.Errorf("invalid proxy listen port %d", cfg.ProxyListenPort)
	}
	if d := cfg.ConnectTimeout.AsDuration(); d < time.Millisecond || d > time.Hour || d%time.Millisecond != 0 {
		return nil, fmt.Errorf("invalid connect timeout %v", d)
	}
	if d := cfg.ProtocolDetectionTimeout.AsDuration(); d%time.Millisecond != 0 {
		return nil, fmt.Errorf("invalid protocol detection timeout %v", d)
	}
	return cfg, nil
}
