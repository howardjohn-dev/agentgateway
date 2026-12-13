// Copyright Istio Authors
// Adapted for Agentgateway.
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

package testutils

import (
	gocmp "cmp"
	"context"
	"encoding/json"
	"sync"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/agentgateway/agentgateway/controller/pkg/config/schema/gvk"
	"github.com/agentgateway/agentgateway/controller/pkg/slices"
	"github.com/agentgateway/agentgateway/controller/pkg/syncer/status"
)

type statusObject struct {
	metav1.TypeMeta
	metav1.ObjectMeta `json:"metadata"`
	Spec              json.RawMessage  `json:"spec"`
	Status            *json.RawMessage `json:"status,omitempty"`
}

var _ status.WorkerQueue = &TestStatusQueue{}

type TestStatusQueue struct {
	mu           sync.Mutex
	state        map[status.Resource]any
	includeKinds []string
}

func (t *TestStatusQueue) Push(target status.Resource, data any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.state[target] = data
}

func (t *TestStatusQueue) Run(ctx context.Context) {
}

func (t *TestStatusQueue) dump() []statusObject {
	t.mu.Lock()
	defer t.mu.Unlock()
	objs := []statusObject{}
	for k, v := range t.state {
		statusj, _ := json.Marshal(v)
		if len(t.includeKinds) > 0 && !slices.Contains(t.includeKinds, k.Kind) {
			continue
		}
		obj := statusObject{
			Kind:       k.Kind,
			APIVersion: k.GroupVersion().String(),
			Name:       k.Name,
			Namespace:  k.Namespace,
			Status:     new(json.RawMessage(statusj)),
		}
		objs = append(objs, obj)
	}
	slices.SortFunc(objs, func(a, b statusObject) int {
		ord := []string{gvk.GatewayClass.Kind, gvk.Gateway.Kind, gvk.HTTPRoute.Kind, gvk.GRPCRoute.Kind, gvk.TLSRoute.Kind, gvk.TCPRoute.Kind, gvk.UDPRoute.Kind}
		if r := gocmp.Compare(slices.Index(ord, a.Kind), slices.Index(ord, b.Kind)); r != 0 {
			return r
		}
		if r := a.CreationTimestamp.Time.Compare(b.CreationTimestamp.Time); r != 0 {
			return r
		}
		if r := gocmp.Compare(a.Namespace, b.Namespace); r != 0 {
			return r
		}
		if r := gocmp.Compare(a.Name, b.Name); r != 0 {
			return r
		}
		return gocmp.Compare(a.Kind, b.Kind)
	})
	return objs
}

// Dump returns all objects that had status written
func (t *TestStatusQueue) Dump() []any {
	return slices.Map(t.dump(), func(e statusObject) any {
		return e
	})
}
