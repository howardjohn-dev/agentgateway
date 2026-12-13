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

package controllers

import (
	"fmt"
	"log/slog"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/cache"
)

var log = slog.With("component", "controllers")

type Object interface {
	metav1.Object
	runtime.Object
	SetGroupVersionKind(schema.GroupVersionKind)
}

type ComparableObject interface {
	comparable
	Object
}

func IsNil[T comparable](o T) bool {
	var zero T
	return o == zero
}

// EnqueueForParentHandler enqueues owners in the specified group and kind.
func EnqueueForParentHandler(q Queue, kind schema.GroupVersionKind) func(Object) {
	return func(obj Object) {
		for _, ref := range obj.GetOwnerReferences() {
			gv, err := schema.ParseGroupVersion(ref.APIVersion)
			if err != nil {
				log.Error("invalid owner reference API version", "version", ref.APIVersion, "error", err)
				continue
			}
			if gv.Group == kind.Group && ref.Kind == kind.Kind {
				q.Add(types.NamespacedName{Namespace: obj.GetNamespace(), Name: ref.Name})
			}
		}
	}
}

// EventType represents a registry update event
type EventType int

const (
	// EventAdd is sent when an object is added
	EventAdd EventType = iota

	// EventUpdate is sent when an object is modified
	// Captures the modified object
	EventUpdate

	// EventDelete is sent when an object is deleted
	// Captures the object at the last known state
	EventDelete
)

func (event EventType) String() string {
	out := "unknown"
	switch event {
	case EventAdd:
		out = "add"
	case EventUpdate:
		out = "update"
	case EventDelete:
		out = "delete"
	}
	return out
}

type Event struct {
	Old   Object
	New   Object
	Event EventType
}

func FromEventHandler(handler func(Event)) cache.ResourceEventHandler {
	return EventHandler[Object]{
		AddFunc: func(obj Object) {
			if obj != nil {
				handler(Event{New: obj, Event: EventAdd})
			}
		},
		UpdateFunc: func(oldObj, newObj Object) {
			if oldObj != nil && newObj != nil {
				handler(Event{Old: oldObj, New: newObj, Event: EventUpdate})
			}
		},
		DeleteFunc: func(obj Object) {
			if obj != nil {
				handler(Event{Old: obj, Event: EventDelete})
			}
		},
	}
}

func ObjectHandler(handler func(Object)) cache.ResourceEventHandler {
	return TypedObjectHandler(handler)
}

// TypedObjectHandler passes the latest object for adds, updates and deletes.
func TypedObjectHandler[T ComparableObject](handler func(T)) cache.ResourceEventHandler {
	handle := func(obj any) {
		if o := Extract[T](obj); !IsNil(o) {
			handler(o)
		}
	}
	return cache.ResourceEventHandlerFuncs{
		AddFunc:    handle,
		UpdateFunc: func(_, obj any) { handle(obj) },
		DeleteFunc: handle,
	}
}

// Extract unwraps a deleted object's tombstone and returns zero for unexpected types.
func Extract[T Object](obj any) T {
	if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = tombstone.Obj
	}
	o, ok := obj.(T)
	if !ok && obj != nil {
		log.Error("unexpected informer object", "type", fmt.Sprintf("%T", obj), "expected", fmt.Sprintf("%T", o))
	}
	return o
}

func ExtractObject(obj any) Object {
	return Extract[Object](obj)
}

// EventHandler mirrors ResourceEventHandlerFuncs, but takes typed T objects instead of any.
type EventHandler[T Object] struct {
	AddFunc         func(obj T)
	AddExtendedFunc func(obj T, initialSync bool)
	UpdateFunc      func(oldObj, newObj T)
	DeleteFunc      func(obj T)
}

func (e EventHandler[T]) OnAdd(obj any, initialSync bool) {
	if e.AddExtendedFunc != nil {
		e.AddExtendedFunc(Extract[T](obj), initialSync)
	} else if e.AddFunc != nil {
		e.AddFunc(Extract[T](obj))
	}
}

func (e EventHandler[T]) OnUpdate(oldObj, newObj any) {
	if e.UpdateFunc != nil {
		e.UpdateFunc(Extract[T](oldObj), Extract[T](newObj))
	}
}

func (e EventHandler[T]) OnDelete(obj any) {
	if e.DeleteFunc != nil {
		e.DeleteFunc(Extract[T](obj))
	}
}

var _ cache.ResourceEventHandler = EventHandler[Object]{}

type Shutdowner interface {
	ShutdownHandlers()
}

// ShutdownAll is a simple helper to shutdown all informers
func ShutdownAll(s ...Shutdowner) {
	for _, h := range s {
		h.ShutdownHandlers()
	}
}
