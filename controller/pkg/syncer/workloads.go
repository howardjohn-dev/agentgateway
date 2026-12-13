package syncer

import (
	"github.com/agentgateway/agentgateway/api/workloadapi"
	"github.com/agentgateway/agentgateway/controller/pkg/model"
)

func PrecomputeWorkload(w model.WorkloadInfo) model.WorkloadInfo {
	w.AsAddress = model.NewAddressInfo(WorkloadToAddress(w.Workload))
	return w
}

// WorkloadToAddress converts a Workload to an Address.
// This is exported for potential use by downstream.
func WorkloadToAddress(w *workloadapi.Workload) *workloadapi.Address {
	return &workloadapi.Address{
		Type: &workloadapi.Address_Workload{
			Workload: w,
		},
	}
}
