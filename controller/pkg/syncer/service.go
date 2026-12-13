package syncer

import (
	"github.com/agentgateway/krt"
	"k8s.io/apimachinery/pkg/types"
	inf "sigs.k8s.io/gateway-api-inference-extension/api/v1"

	"github.com/agentgateway/agentgateway/api/workloadapi"
	"github.com/agentgateway/agentgateway/controller/pkg/config/host"
	"github.com/agentgateway/agentgateway/controller/pkg/config/schema/kind"
	"github.com/agentgateway/agentgateway/controller/pkg/model"
	"github.com/agentgateway/agentgateway/controller/pkg/slices"
	"github.com/agentgateway/agentgateway/controller/pkg/utils/kubeutils"
)

// InferenceHostname produces FQDN for a k8s service
func InferenceHostname(name, namespace, domainSuffix string) host.Name {
	return host.Name(name + "." + namespace + ".inference." + domainSuffix)
}

func toInferencePoolAppProtocol(appProtocol inf.AppProtocol) workloadapi.AppProtocol {
	switch appProtocol {
	case inf.AppProtocolH2C:
		return workloadapi.AppProtocol_HTTP2
	default:
		return workloadapi.AppProtocol_HTTP11
	}
}

func InferencePoolBuilder() krt.TransformationSingle[*inf.InferencePool, model.ServiceInfo] {
	domainSuffix := kubeutils.GetClusterDomainName()
	return func(ctx krt.HandlerContext, s *inf.InferencePool) *model.ServiceInfo {
		ports := slices.Map(s.Spec.TargetPorts, func(e inf.Port) *workloadapi.Port {
			return &workloadapi.Port{
				ServicePort: uint32(e.Number), //nolint:gosec // G115: InferencePool TargetPort is int32 with validation 1-65535, always safe
				TargetPort:  uint32(e.Number), //nolint:gosec // G115: InferencePool TargetPort is int32 with validation 1-65535, always safe
				AppProtocol: toInferencePoolAppProtocol(s.Spec.AppProtocol),
			}
		})

		// TODO this is only checking one controller - we may be missing service vips for instances in another cluster
		svc := &workloadapi.Service{
			Name:      s.Name,
			Namespace: s.Namespace,
			Hostname:  string(InferenceHostname(s.Name, s.Namespace, domainSuffix)),
			Ports:     ports,
		}

		selector := make(map[string]string, len(s.Spec.Selector.MatchLabels))
		for k, v := range s.Spec.Selector.MatchLabels {
			selector[string(k)] = string(v)
		}
		return &model.ServiceInfo{
			AsAddress:     model.NewAddressInfo(&workloadapi.Address{Type: &workloadapi.Address_Service{Service: svc}}),
			Service:       svc,
			LabelSelector: model.NewSelector(selector),
			Source: model.TypedObject{
				NamespacedName: types.NamespacedName{
					Namespace: s.Namespace,
					Name:      s.Name,
				},
				Kind: kind.InferencePool,
			},
		}
	}
}

type Address struct {
	Workload *model.WorkloadInfo
	Service  *model.ServiceInfo
}

func (i Address) ResourceName() string {
	if i.Workload != nil {
		return i.Workload.ResourceName()
	}
	return i.Service.ResourceName()
}

func (i Address) Equals(other Address) bool {
	if (i.Workload != nil) != (other.Workload != nil) {
		return false
	}
	if i.Workload != nil {
		return i.Workload.Equals(other.Workload)
	}
	return i.Service.Equals(other.Service)
}

func (i Address) IntoProto() *workloadapi.Address {
	if i.Workload != nil {
		return i.Workload.AsAddress.Address
	}
	return i.Service.AsAddress.Address
}
