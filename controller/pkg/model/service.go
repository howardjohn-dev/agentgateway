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

// Package model contains the address types used by ambient discovery.
package model

import (
	"bytes"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"istio.io/api/annotation"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/agentgateway/agentgateway/api/workloadapi"
	"github.com/agentgateway/agentgateway/controller/pkg/cluster"
	"github.com/agentgateway/agentgateway/controller/pkg/config/schema/kind"
	"github.com/agentgateway/agentgateway/controller/pkg/network"
	"github.com/agentgateway/agentgateway/controller/pkg/ptr"
	"github.com/agentgateway/agentgateway/controller/pkg/util/protoconv"
)

const (
	TunnelHTTP              = "http"
	IstioMutualTLSModeLabel = "istio"
)

func SupportsTunnel(labels map[string]string, tunnelType string) bool {
	value, ok := labels["networking.istio.io/tunnel"]
	return ok && (value == tunnelType || slices.Contains(strings.Split(value, ","), tunnelType))
}

// NetworkGateway is the gateway of a network
type NetworkGateway struct {
	// Network is the ID of the network where this Gateway resides.
	Network network.ID
	// Cluster is the ID of the k8s cluster where this Gateway resides.
	Cluster cluster.ID
	// gateway ip address
	Addr string
	// gateway port
	Port uint32
	// HBONEPort if non-zero indicates that the gateway supports HBONE
	HBONEPort uint32
	// ServiceAccount the gateway runs as
	ServiceAccount types.NamespacedName
}

type TrafficDistribution int

const (
	// TrafficDistributionAny allows any destination
	TrafficDistributionAny TrafficDistribution = iota
	// TrafficDistributionPreferSameZone prefers traffic in same zone, failing over to same region and then network.
	TrafficDistributionPreferSameZone
	// TrafficDistributionPreferSameNode prefers traffic in same node, failing over to same subzone, then zone, region, and network.
	TrafficDistributionPreferSameNode
)

func GetTrafficDistribution(specValue *string, svcAnnotations, nsAnnotations map[string]string) TrafficDistribution {
	// The service spec takes precedence over service and namespace annotations.
	if specValue != nil {
		switch *specValue {
		case corev1.ServiceTrafficDistributionPreferSameZone, corev1.ServiceTrafficDistributionPreferClose:
			return TrafficDistributionPreferSameZone
		case corev1.ServiceTrafficDistributionPreferSameNode:
			return TrafficDistributionPreferSameNode
		}
	}

	for _, annotations := range []map[string]string{svcAnnotations, nsAnnotations} {
		value := annotations[annotation.NetworkingTrafficDistribution.Name]
		switch strings.ToLower(value) {
		case "":
			continue
		case strings.ToLower(corev1.ServiceTrafficDistributionPreferClose), strings.ToLower(corev1.ServiceTrafficDistributionPreferSameZone):
			return TrafficDistributionPreferSameZone
		case strings.ToLower(corev1.ServiceTrafficDistributionPreferSameNode):
			return TrafficDistributionPreferSameNode
		default:
			slog.Warn("unknown traffic distribution annotation, defaulting to any", "value", value)
			return TrafficDistributionAny
		}
	}
	return TrafficDistributionAny
}

type DNSConnectStrategy int

const (
	// DNSConnectStrategyDefault uses standard connection behavior.
	DNSConnectStrategyDefault DNSConnectStrategy = iota
	// DNSConnectStrategyRaceFirstTCPConnect races connections to all resolved IPs and picks the first healthy one.
	DNSConnectStrategyRaceFirstTCPConnect
)

// GetDNSConnectStrategy reads the connect strategy from annotations.
func GetDNSConnectStrategy(annotations map[string]string) DNSConnectStrategy {
	if strings.EqualFold(annotations["istio.io/connect-strategy"], "RACE_FIRST_TCP_CONNECT") {
		return DNSConnectStrategyRaceFirstTCPConnect
	}
	return DNSConnectStrategyDefault
}

// AddressInfo caches deterministic protobuf bytes for comparisons during collection updates.
type AddressInfo struct {
	*workloadapi.Address
	Marshaled *anypb.Any
}

func NewAddressInfo(addr *workloadapi.Address) AddressInfo {
	return AddressInfo{Address: addr, Marshaled: protoconv.MessageToAnyDeterministic(addr)}
}

type TypedObject struct {
	types.NamespacedName
	Kind kind.Kind
}

type ServicePortName struct {
	PortName       string
	TargetPortName string
}

type ServiceInfo struct {
	Service *workloadapi.Service
	// LabelSelectors for the Service. Note these are only used internally, not sent over XDS
	LabelSelector LabelSelector
	// PortNames provides a mapping of ServicePort -> port names. Note these are only used internally, not sent over XDS
	PortNames map[uint32]ServicePortName
	// Source is the type that introduced this service.
	Source TypedObject
	// Scope of the service - either local or global based on namespace or service label matching
	Scope     ServiceScope
	Waypoint  WaypointBindingStatus
	AsAddress AddressInfo
	// DNSConnectStrategy is the DNS connection strategy for this service. Used internally
	// to generate status conditions.
	DNSConnectStrategy DNSConnectStrategy
	// CreationTime is the time when the service was created. Note this is used internally only
	// for conflict resolution.
	CreationTime time.Time
	// VisibilityConfigured reports whether MeshConfig.serviceEntryVisibility was set. Used internally
	// only, to gate the VisibilityApplied status; the status value itself comes from Service.Visibility
	// so it always reflects what the dataplane received.
	VisibilityConfigured bool
}

func (i *ServiceInfo) GetLabelSelector() map[string]string {
	return i.LabelSelector.Labels
}

type WaypointBindingStatus struct {
	// ResourceName that clients should use when addressing traffic to this Service.
	ResourceName string
	// IngressUseWaypoint specifies whether ingress gateways should use the waypoint for this service.
	IngressUseWaypoint bool
	// IngressLabelPresent specifies whether the istio.io/ingress-use-waypoint label is set on the service.
	IngressLabelPresent bool
	Error               *StatusMessage
}

type StatusMessage struct {
	Reason  string
	Message string
}

func (i WaypointBindingStatus) Equals(other WaypointBindingStatus) bool {
	return i.ResourceName == other.ResourceName &&
		i.IngressUseWaypoint == other.IngressUseWaypoint &&
		i.IngressLabelPresent == other.IngressLabelPresent &&
		ptr.Equal(i.Error, other.Error)
}

func (i *ServiceInfo) GetName() string {
	return i.Service.Name
}

func (i *ServiceInfo) GetNamespace() string {
	return i.Service.Namespace
}

func (i *ServiceInfo) Equals(other *ServiceInfo) bool {
	if i == nil || other == nil {
		return i == other
	}
	return equalUsingPremarshaled(i.Service, i.AsAddress.Marshaled, other.Service, other.AsAddress.Marshaled) &&
		maps.Equal(i.LabelSelector.Labels, other.LabelSelector.Labels) &&
		maps.Equal(i.PortNames, other.PortNames) &&
		i.Source == other.Source &&
		i.CreationTime.Equal(other.CreationTime) &&
		i.DNSConnectStrategy == other.DNSConnectStrategy &&
		i.Scope == other.Scope &&
		i.Waypoint.Equals(other.Waypoint) &&
		i.VisibilityConfigured == other.VisibilityConfigured
}

func (i *ServiceInfo) ResourceName() string {
	return i.Service.Namespace + "/" + i.Service.Hostname
}

type ServiceScope string

const (
	// Local ServiceScope specifies that istiod will not automatically expose the matching services' endpoints at the
	// cluster's east/west gateway. Istio will also not automatically share locally matching endpoints with the
	// cluster's local dataplane that are not within the local cluster.
	Local ServiceScope = "LOCAL"
	// Global ServiceScope specifies that istiod will automatically expose the matching services' endpoints at the
	// cluster's east/west gateway. Istio will also automatically share globally matching endpoints with the cluster's
	// local dataplane that are in the local and remote clusters.
	Global ServiceScope = "GLOBAL"
)

type WorkloadInfo struct {
	Workload *workloadapi.Workload
	// Labels for the workload. Note these are only used internally, not sent over XDS
	Labels map[string]string
	// Source is the type that introduced this workload.
	Source TypedObject
	// CreationTime is the time when the workload was created. Note this is used internally only.
	CreationTime time.Time
	AsAddress    AddressInfo
	Waypoint     WaypointBindingStatus
}

func (i *WorkloadInfo) Equals(other *WorkloadInfo) bool {
	if i == nil || other == nil {
		return i == other
	}
	return equalUsingPremarshaled(i.Workload, i.AsAddress.Marshaled, other.Workload, other.AsAddress.Marshaled) &&
		maps.Equal(i.Labels, other.Labels) &&
		i.Source == other.Source &&
		i.CreationTime.Equal(other.CreationTime) &&
		i.Waypoint.Equals(other.Waypoint)
}

func (i *WorkloadInfo) ResourceName() string {
	return i.Workload.Uid
}

type LabelSelector struct {
	Labels map[string]string
}

func NewSelector(l map[string]string) LabelSelector {
	return LabelSelector{l}
}

func (l LabelSelector) GetLabelSelector() map[string]string {
	return l.Labels
}

func equalUsingPremarshaled[T proto.Message](a T, am *anypb.Any, b T, bm *anypb.Any) bool {
	// If they are both pre-marshaled, use the marshaled representation. This is orders of magnitude faster
	if am != nil && bm != nil {
		return bytes.Equal(am.Value, bm.Value)
	}

	// Fallback to equals
	return proto.Equal(a, b)
}
