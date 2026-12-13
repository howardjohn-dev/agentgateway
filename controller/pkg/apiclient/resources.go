package apiclient

import (
	"github.com/agentgateway/krt/kube"
	networking "istio.io/client-go/pkg/apis/networking/v1"
	security "istio.io/client-go/pkg/apis/security/v1"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	certificatesv1 "k8s.io/api/certificates/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	inf "sigs.k8s.io/gateway-api-inference-extension/api/v1"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
	gwv1b1 "sigs.k8s.io/gateway-api/apis/v1beta1"
	gwxv1a1 "sigs.k8s.io/gateway-api/apisx/v1alpha1"

	agw "github.com/agentgateway/agentgateway/controller/api/v1alpha1/agentgateway"
	"github.com/agentgateway/agentgateway/controller/pkg/config/schema/gvr"
	"github.com/agentgateway/agentgateway/controller/pkg/wellknown"
)

var Registry = kube.NewRegistry()

func init() {
	// These types only need serialization for deployment overlays and token reviews.
	utilruntime.Must(autoscalingv2.AddToScheme(Registry.Scheme))
	utilruntime.Must(policyv1.AddToScheme(Registry.Scheme))
	utilruntime.Must(rbacv1.AddToScheme(Registry.Scheme))
	utilruntime.Must(authenticationv1.AddToScheme(Registry.Scheme))

	kube.Register[corev1.ConfigMap, corev1.ConfigMapList](Registry, gvr.ConfigMap)
	kube.Register[corev1.Event, corev1.EventList](Registry, gvr.Event)
	kube.Register[corev1.Namespace, corev1.NamespaceList](Registry, gvr.Namespace, kube.ClusterScoped)
	kube.Register[corev1.Node, corev1.NodeList](Registry, gvr.Node, kube.ClusterScoped)
	kube.Register[corev1.Pod, corev1.PodList](Registry, gvr.Pod)
	kube.Register[corev1.Secret, corev1.SecretList](Registry, gvr.Secret)
	kube.Register[corev1.Service, corev1.ServiceList](Registry, gvr.Service)
	kube.Register[corev1.ServiceAccount, corev1.ServiceAccountList](Registry, gvr.ServiceAccount)
	kube.Register[appsv1.DaemonSet, appsv1.DaemonSetList](Registry, gvr.DaemonSet)
	kube.Register[appsv1.Deployment, appsv1.DeploymentList](Registry, gvr.Deployment)
	kube.Register[discoveryv1.EndpointSlice, discoveryv1.EndpointSliceList](Registry, gvr.EndpointSlice)
	kube.Register[certificatesv1.ClusterTrustBundle, certificatesv1.ClusterTrustBundleList](Registry, gvr.ClusterTrustBundle, kube.ClusterScoped)
	kube.Register[coordinationv1.Lease, coordinationv1.LeaseList](Registry, gvr.Lease)
	kube.Register[apiextensionsv1.CustomResourceDefinition, apiextensionsv1.CustomResourceDefinitionList](Registry, gvr.CustomResourceDefinition, kube.ClusterScoped)
	kube.Register[gwv1.Gateway, gwv1.GatewayList](Registry, gvr.KubernetesGateway)
	kube.Register[gwv1.GatewayClass, gwv1.GatewayClassList](Registry, gvr.GatewayClass, kube.ClusterScoped)
	kube.Register[gwv1.HTTPRoute, gwv1.HTTPRouteList](Registry, gvr.HTTPRoute)
	kube.Register[gwv1.GRPCRoute, gwv1.GRPCRouteList](Registry, gvr.GRPCRoute)
	kube.Register[gwv1.TLSRoute, gwv1.TLSRouteList](Registry, gvr.TLSRoute)
	kube.Register[gwv1.TCPRoute, gwv1.TCPRouteList](Registry, wellknown.TCPRouteGVR)
	kube.Register[gwv1.UDPRoute, gwv1.UDPRouteList](Registry, wellknown.UDPRouteGVR)
	kube.Register[gwv1.ListenerSet, gwv1.ListenerSetList](Registry, gvr.ListenerSet)
	kube.Register[gwv1.BackendTLSPolicy, gwv1.BackendTLSPolicyList](Registry, gvr.BackendTLSPolicy)
	kube.Register[gwv1b1.ReferenceGrant, gwv1b1.ReferenceGrantList](Registry, gvr.ReferenceGrant)
	kube.Register[gwxv1a1.XBackend, gwxv1a1.XBackendList](Registry, wellknown.XBackendGVR)
	kube.Register[inf.InferencePool, inf.InferencePoolList](Registry, wellknown.InferencePoolGVR)
	kube.Register[networking.ServiceEntry, networking.ServiceEntryList](Registry, gvr.ServiceEntry)
	kube.Register[networking.WorkloadEntry, networking.WorkloadEntryList](Registry, gvr.WorkloadEntry)
	kube.Register[security.AuthorizationPolicy, security.AuthorizationPolicyList](Registry, gvr.AuthorizationPolicy)
	kube.Register[security.PeerAuthentication, security.PeerAuthenticationList](Registry, gvr.PeerAuthentication)
	kube.Register[agw.AgentgatewayBackend, agw.AgentgatewayBackendList](Registry, wellknown.AgentgatewayBackendGVR)
	kube.Register[agw.AgentgatewayModel, agw.AgentgatewayModelList](Registry, wellknown.AgentgatewayModelGVR)
	kube.Register[agw.AgentgatewayParameters, agw.AgentgatewayParametersList](Registry, wellknown.AgentgatewayParametersGVR)
	kube.Register[agw.AgentgatewayPolicy, agw.AgentgatewayPolicyList](Registry, wellknown.AgentgatewayPolicyGVR)
}
