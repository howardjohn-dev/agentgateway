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

package ambient

import (
	"cmp"
	"fmt"
	"math"

	"github.com/agentgateway/krt"
	"istio.io/api/annotation"
	"istio.io/api/label"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/agentgateway/agentgateway/controller/pkg/cluster"
	"github.com/agentgateway/agentgateway/controller/pkg/config"
	"github.com/agentgateway/agentgateway/controller/pkg/config/constants"
	"github.com/agentgateway/agentgateway/controller/pkg/model"
	"github.com/agentgateway/agentgateway/controller/pkg/network"
	"github.com/agentgateway/agentgateway/controller/pkg/ptr"
	"github.com/agentgateway/agentgateway/controller/pkg/slices"
)

type NetworkGateway struct {
	model.NetworkGateway
	Source types.NamespacedName
}

func (n NetworkGateway) ResourceName() string {
	return n.Source.String() + "/" + n.Addr
}

type NetworkCollections struct {
	LocalSystemNamespace krt.Singleton[ClusterNetwork]
	NetworkGateways      krt.Collection[NetworkGateway]
	GatewaysByNetwork    krt.Index[network.ID, NetworkGateway]
}

type ClusterNetwork struct {
	ClusterID cluster.ID
	Network   network.ID
}

func (c ClusterNetwork) ResourceName() string {
	return fmt.Sprintf("%s/%s", c.ClusterID, c.Network)
}

// FetchLocalNetworkID fetches the local network ID from a ClusterNetwork singleton within a KRT handler context.
func (c NetworkCollections) FetchLocalNetworkID(ctx krt.HandlerContext) network.ID {
	return ptr.OrEmpty(krt.FetchOne(ctx, c.LocalSystemNamespace.AsCollection())).Network
}

func BuildNetworkCollections(
	namespaces krt.Collection[*corev1.Namespace],
	gateways krt.Collection[*gwv1.Gateway],
	options Options,
	opts krt.OptionsBuilder,
) NetworkCollections {
	SystemNamespaceNetwork := krt.NewSingleton(func(ctx krt.HandlerContext) *ClusterNetwork {
		ns := ptr.Flatten(krt.FetchOne(ctx, namespaces, krt.FilterKey(options.SystemNamespace)))
		if ns == nil {
			return nil
		}
		nw, f := ns.Labels[label.TopologyNetwork.Name]
		if !f {
			return nil
		}
		return &ClusterNetwork{
			ClusterID: options.ClusterID,
			Network:   network.ID(nw),
		}
	}, opts.WithName("SystemNamespaceNetwork")...)
	NetworkGateways := krt.NewManyCollection(
		gateways,
		func(_ krt.HandlerContext, gw *gwv1.Gateway) []NetworkGateway {
			return localK8sGatewayToNetworkGateways(options.ClusterID, gw)
		},
		opts.WithName("NetworkGateways")...,
	)
	GatewaysByNetwork := krt.NewIndex(NetworkGateways, "network", func(o NetworkGateway) []network.ID {
		return []network.ID{o.Network}
	})

	return NetworkCollections{
		LocalSystemNamespace: SystemNamespaceNetwork,
		NetworkGateways:      NetworkGateways,
		GatewaysByNetwork:    GatewaysByNetwork,
	}
}

func localK8sGatewayToNetworkGateways(clusterID cluster.ID, gw *gwv1.Gateway) []NetworkGateway {
	netLabel := gw.GetLabels()[label.TopologyNetwork.Name]
	if netLabel == "" {
		return nil
	}

	if gw.Spec.GatewayClassName != constants.RemoteGatewayClassName {
		return nil
	}

	base := model.NetworkGateway{
		Network: network.ID(netLabel),
		Cluster: clusterID,
		ServiceAccount: types.NamespacedName{
			Namespace: gw.Namespace,
			Name:      cmp.Or(gw.Annotations[annotation.GatewayServiceAccount.Name], gw.Name+"-"+string(gw.Spec.GatewayClassName)),
		},
	}
	gateways := []NetworkGateway{}
	source := config.NamespacedName(gw)
	for _, addr := range gw.Status.Addresses {
		if addr.Type == nil {
			continue
		}
		if addrType := *addr.Type; addrType != gwv1.IPAddressType && addrType != gwv1.HostnameAddressType {
			continue
		}
		for _, l := range gw.Spec.Listeners {
			if l.Protocol == "HBONE" && l.Port > 0 && l.Port <= math.MaxUint16 {
				networkGateway := base
				networkGateway.Addr = addr.Value
				networkGateway.HBONEPort = uint32(l.Port)
				gateways = append(gateways, NetworkGateway{
					NetworkGateway: networkGateway,
					Source:         source,
				})
				break
			}
		}
	}
	return gateways
}

func LookupNetworkGateway(
	ctx krt.HandlerContext,
	id network.ID,
	gatewaysByNetwork krt.Index[network.ID, NetworkGateway],
) []NetworkGateway {
	res := gatewaysByNetwork.Fetch(ctx, id)
	// index lookups iterate a map and callers take the first entry, so the order must be stable
	slices.SortBy(res, NetworkGateway.ResourceName)
	return res
}

type Builder struct {
	DomainSuffix string
	ClusterID    cluster.ID
	Networks     NetworkCollections
	Flags        FeatureFlags
}

type MeshConfig = model.MeshConfig

type Options struct {
	SystemNamespace string
	ClusterID       cluster.ID
}

type FeatureFlags struct {
	EnableK8SServiceSelectWorkloadEntries bool
	EnableMtlsTransportProtocol           bool
}
