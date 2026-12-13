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

package gvr

import (
	networking "istio.io/client-go/pkg/apis/networking/v1"
	security "istio.io/client-go/pkg/apis/security/v1"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/agentgateway/agentgateway/controller/pkg/wellknown"
)

var (
	ConfigMap                = corev1.SchemeGroupVersion.WithResource("configmaps")
	Event                    = corev1.SchemeGroupVersion.WithResource("events")
	Namespace                = corev1.SchemeGroupVersion.WithResource("namespaces")
	Node                     = corev1.SchemeGroupVersion.WithResource("nodes")
	Pod                      = corev1.SchemeGroupVersion.WithResource("pods")
	Secret                   = corev1.SchemeGroupVersion.WithResource("secrets")
	Service                  = corev1.SchemeGroupVersion.WithResource("services")
	ServiceAccount           = corev1.SchemeGroupVersion.WithResource("serviceaccounts")
	DaemonSet                = appsv1.SchemeGroupVersion.WithResource("daemonsets")
	Deployment               = appsv1.SchemeGroupVersion.WithResource("deployments")
	EndpointSlice            = discoveryv1.SchemeGroupVersion.WithResource("endpointslices")
	Lease                    = coordinationv1.SchemeGroupVersion.WithResource("leases")
	CustomResourceDefinition = apiextensionsv1.SchemeGroupVersion.WithResource("customresourcedefinitions")
	ServiceEntry             = networking.SchemeGroupVersion.WithResource("serviceentries")
	WorkloadEntry            = networking.SchemeGroupVersion.WithResource("workloadentries")
	AuthorizationPolicy      = security.SchemeGroupVersion.WithResource("authorizationpolicies")
	PeerAuthentication       = security.SchemeGroupVersion.WithResource("peerauthentications")
	KubernetesGateway        = wellknown.GatewayGVR
	GatewayClass             = wellknown.GatewayClassGVR
	GRPCRoute                = wellknown.GRPCRouteGVR
	HTTPRoute                = wellknown.HTTPRouteGVR
	TLSRoute                 = wellknown.TLSRouteGVR
	ListenerSet              = wellknown.ListenerSetGVR
	BackendTLSPolicy         = wellknown.BackendTLSPolicyGVR
	ReferenceGrant           = wellknown.ReferenceGrantGVR
	ClusterTrustBundle       = wellknown.ClusterTrustBundleGVR
)
