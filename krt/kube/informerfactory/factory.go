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

// Package informerfactory shares informers with the same resource and server-side filters.
package informerfactory

import (
	"fmt"
	"log/slog"
	"sync"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/tools/cache"

	"github.com/agentgateway/krt/kube/kubetypes"
)

// NewInformerFunc returns a SharedIndexInformer.
type NewInformerFunc func() cache.SharedIndexInformer

type StartableInformer struct {
	Informer cache.SharedIndexInformer
	start    func(stopCh <-chan struct{})
}

func (s StartableInformer) Start(stopCh <-chan struct{}) {
	s.start(stopCh)
}

// InformerFactory provides access to a shared informer factory
type InformerFactory interface {
	// Start initializes all requested informers. They are handled in goroutines
	// which run until the stop channel gets closed.
	Start(stopCh <-chan struct{})

	// InformerFor returns the SharedIndexInformer the provided type.
	InformerFor(resource schema.GroupVersionResource, opts kubetypes.InformerOptions, newFunc NewInformerFunc) StartableInformer

	// WaitForCacheSync blocks until all started informers' caches were synced
	// or the stop channel gets closed.
	WaitForCacheSync(stopCh <-chan struct{}) bool

	// Shutdown marks a factory as shutting down. At that point no new
	// informers can be started anymore and Start will return without
	// doing anything.
	//
	// In addition, Shutdown blocks until all goroutines have terminated. For that
	// to happen, the close channel(s) that they were started with must be closed,
	// either before Shutdown gets called or while it is waiting.
	//
	// Shutdown may be called multiple times, even concurrently. All such calls will
	// block until all goroutines have terminated.
	Shutdown()
}

// NewSharedInformerFactory constructs a new instance of informerFactory for all namespaces.
func NewSharedInformerFactory() InformerFactory {
	return &informerFactory{informers: make(map[informerKey]*builtInformer)}
}

// InformerKey represents a unique informer
type informerKey struct {
	gvr           schema.GroupVersionResource
	labelSelector string
	fieldSelector string
	informerType  kubetypes.InformerType
	namespace     string
}

type builtInformer struct {
	StartableInformer
	objectTransform func(obj any) (any, error)
	started         bool
}

type informerFactory struct {
	lock         sync.Mutex
	informers    map[informerKey]*builtInformer
	wg           sync.WaitGroup
	shuttingDown bool
}

func (f *informerFactory) InformerFor(resource schema.GroupVersionResource, opts kubetypes.InformerOptions, newFunc NewInformerFunc) StartableInformer {
	f.lock.Lock()
	defer f.lock.Unlock()

	key := informerKey{
		gvr:           resource,
		labelSelector: opts.LabelSelector,
		fieldSelector: opts.FieldSelector,
		informerType:  opts.InformerType,
		namespace:     opts.Namespace,
	}
	if inf, exists := f.informers[key]; exists {
		if fmt.Sprintf("%p", inf.objectTransform) != fmt.Sprintf("%p", opts.ObjectTransform) {
			slog.Warn("conflicting object transforms for shared informer", "resource", resource)
		}
		return inf.StartableInformer
	}

	inf := &builtInformer{
		Informer:        newFunc(),
		objectTransform: opts.ObjectTransform,
	}
	inf.start = func(stopCh <-chan struct{}) {
		f.lock.Lock()
		defer f.lock.Unlock()
		f.startLocked(stopCh, inf)
	}
	f.informers[key] = inf
	return inf.StartableInformer
}

func (f *informerFactory) startLocked(stopCh <-chan struct{}, inf *builtInformer) {
	if f.shuttingDown || inf.started {
		return
	}
	inf.started = true
	f.wg.Go(func() { inf.Informer.Run(stopCh) })
}

func (f *informerFactory) Start(stopCh <-chan struct{}) {
	f.lock.Lock()
	defer f.lock.Unlock()
	for _, inf := range f.informers {
		f.startLocked(stopCh, inf)
	}
}

func (f *informerFactory) WaitForCacheSync(stopCh <-chan struct{}) bool {
	f.lock.Lock()
	synced := make([]cache.DoneChecker, 0, len(f.informers))
	for _, inf := range f.informers {
		if inf.started {
			synced = append(synced, inf.Informer.HasSyncedChecker())
		}
	}
	f.lock.Unlock()
	return cache.WaitFor(wait.ContextForChannel(stopCh), "", synced...)
}

func (f *informerFactory) Shutdown() {
	f.lock.Lock()
	f.shuttingDown = true
	f.lock.Unlock()
	f.wg.Wait()
}
