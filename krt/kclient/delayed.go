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

package kclient

import (
	"sync"
	"sync/atomic"

	klabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/tools/cache"

	"github.com/agentgateway/krt/controllers"
	"github.com/agentgateway/krt/internal/ptr"
	"github.com/agentgateway/krt/internal/slices"
	"github.com/agentgateway/krt/kube/kubetypes"
)

// delayedClient queues indexes and handlers until its CRD becomes available.
// Reads use the underlying informer as soon as the CRD watcher installs it.
type delayedClient[T controllers.ComparableObject] struct {
	inf     atomic.Pointer[Informer[T]]
	watcher kubetypes.CrdWatcher

	mu       sync.Mutex
	handlers []*delayedHandler
	indexers []*delayedIndex[T]
	started  <-chan struct{}
}

type delayedHandler struct {
	cache.ResourceEventHandler
	watcher      kubetypes.CrdWatcher
	registration atomic.Pointer[HandlerRegistration]
}

func (h *delayedHandler) HasSynced() bool {
	if r := h.registration.Load(); r != nil {
		return (*r).HasSynced()
	}
	return h.watcher.HasSynced()
}

type delayedIndex[T any] struct {
	name    string
	indexer atomic.Pointer[RawIndexer]
	extract func(o T) []string
}

func (d *delayedIndex[T]) Lookup(key string) []any {
	if c := d.indexer.Load(); c != nil {
		return (*c).Lookup(key)
	}
	// Not ready yet, return nil
	return nil
}

func (s *delayedClient[T]) Index(name string, extract func(o T) []string) RawIndexer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.inf.Load(); c != nil {
		return (*c).Index(name, extract)
	}
	di := &delayedIndex[T]{name: name, extract: extract}
	s.indexers = append(s.indexers, di)
	return di
}

func (s *delayedClient[T]) Get(name, namespace string) T {
	if c := s.inf.Load(); c != nil {
		return (*c).Get(name, namespace)
	}
	return ptr.Empty[T]()
}

func (s *delayedClient[T]) List(namespace string, selector klabels.Selector) []T {
	if c := s.inf.Load(); c != nil {
		return (*c).List(namespace, selector)
	}
	return nil
}

func (s *delayedClient[T]) ListUnfiltered(namespace string, selector klabels.Selector) []T {
	if c := s.inf.Load(); c != nil {
		return (*c).ListUnfiltered(namespace, selector)
	}
	return nil
}

func (s *delayedClient[T]) AddEventHandler(h cache.ResourceEventHandler) HandlerRegistration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.inf.Load(); c != nil {
		return (*c).AddEventHandler(h)
	}

	handler := &delayedHandler{ResourceEventHandler: h, watcher: s.watcher}
	s.handlers = append(s.handlers, handler)
	return handler
}

func (s *delayedClient[T]) HasSynced() bool {
	if c := s.inf.Load(); c != nil {
		return (*c).HasSynced()
	}
	// If we haven't loaded the informer yet, we want to check if the delayed filter is synced.
	// This ensures that at startup, we only return HasSynced=true if we are sure the CRD is not ready.
	return s.watcher.HasSynced()
}

func (s *delayedClient[T]) HasSyncedIgnoringHandlers() bool {
	if c := s.inf.Load(); c != nil {
		return (*c).HasSyncedIgnoringHandlers()
	}
	// If we haven't loaded the informer yet, we want to check if the delayed filter is synced.
	// This ensures that at startup, we only return HasSynced=true if we are sure the CRD is not ready.
	return s.watcher.HasSynced()
}

func (s *delayedClient[T]) ShutdownHandlers() {
	s.mu.Lock()
	s.handlers = nil
	c := s.inf.Load()
	s.mu.Unlock()
	if c != nil {
		(*c).ShutdownHandlers()
	}
}

func (s *delayedClient[T]) ShutdownHandler(registration HandlerRegistration) {
	s.mu.Lock()
	c := s.inf.Load()
	if c == nil {
		s.handlers = slices.FilterInPlace(s.handlers, func(h *delayedHandler) bool {
			return h != registration
		})
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	if h, ok := registration.(*delayedHandler); ok {
		r := h.registration.Load()
		if r == nil {
			return
		}
		registration = *r
	}
	(*c).ShutdownHandler(registration)
}

func (s *delayedClient[T]) Start(stop <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.inf.Load(); c != nil {
		(*c).Start(stop)
		return
	}
	s.started = stop
}

var _ Informer[controllers.Object] = &delayedClient[controllers.Object]{}

func (s *delayedClient[T]) set(inf Informer[T]) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, i := range s.indexers {
		index := inf.Index(i.name, i.extract)
		i.indexer.Store(&index)
	}
	s.indexers = nil
	s.inf.Store(&inf)
	for _, h := range s.handlers {
		reg := inf.AddEventHandler(h.ResourceEventHandler)
		h.registration.Store(&reg)
	}
	s.handlers = nil
	if s.started != nil {
		inf.Start(s.started)
	}
}
