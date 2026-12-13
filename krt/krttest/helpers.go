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

package krttest

import (
	"fmt"
	"strings"

	"github.com/agentgateway/krt"
	"github.com/agentgateway/krt/kube"
)

type testHelper interface {
	Helper()
	Fatalf(string, ...any)
	Cleanup(func())
}

type MockCollection struct {
	stop   <-chan struct{}
	inputs []any
}

// NewMock creates a helper to build Collections of static inputs for use with testing.
// Example usage:
//
//	mock := krttest.NewMock(t, registry, []any{serviceFoo, podBar, namespaceBaz})
//	pods := krttest.GetMockCollection[Pod](mock) // makes a collection of all Pod types from inputs
func NewMock(t testHelper, registry *kube.Registry, inputs []any) *MockCollection {
	t.Helper()
	finalInputs := make([]any, 0, len(inputs))
	for _, input := range inputs {
		if s, ok := input.(string); ok {
			objs, err := kubernetesObjectsFromString(registry, s)
			if err != nil {
				t.Fatalf("invalid yaml: %v", err)
			}
			finalInputs = append(finalInputs, objs...)
		} else {
			finalInputs = append(finalInputs, input)
		}
	}
	stop := make(chan struct{})
	mc := &MockCollection{stop: stop, inputs: finalInputs}
	t.Cleanup(func() {
		close(stop)
		if len(mc.inputs) != 0 {
			t.Fatalf("some inputs were not consumed: %v", mc.inputs)
		}
	})
	return mc
}

func GetMockCollection[T any](mc *MockCollection) krt.Collection[T] {
	return krt.NewStaticCollection(
		nil, // Always synced
		extractType[T](&mc.inputs),
		krt.WithStop(mc.stop),
		krt.WithDebugging(krt.GlobalDebugHandler),
	)
}

func extractType[T any](items *[]any) []T {
	var matched []T
	var unmatched []any
	arr := *items
	for _, val := range arr {
		if c, ok := val.(T); ok {
			matched = append(matched, c)
		} else {
			unmatched = append(unmatched, val)
		}
	}

	*items = unmatched
	return matched
}

func kubernetesObjectsFromString(registry *kube.Registry, s string) ([]any, error) {
	var objects []any
	decode := registry.Codecs.UniversalDeserializer().Decode
	for s := range strings.SplitSeq(s, "\n---\n") {
		if len(strings.TrimSpace(s)) == 0 {
			continue
		}
		o, _, err := decode([]byte(s), nil, nil)
		if err != nil {
			return nil, fmt.Errorf("failed deserializing kubernetes object: %v (%v)", err, s)
		}
		objects = append(objects, o)
	}
	return objects, nil
}
