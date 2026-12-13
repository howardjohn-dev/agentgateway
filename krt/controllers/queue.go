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
	"log/slog"
	"sync/atomic"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
)

// Queue deduplicates pending reconciliations by namespace and name.
// Copies share the same workqueue and initial sync state.
type Queue struct {
	queue       workqueue.TypedRateLimitingInterface[any]
	initialSync *atomic.Bool
	maxAttempts int
	reconcile   func(types.NamespacedName) error
	log         *slog.Logger
}

func WithRateLimiter(r workqueue.TypedRateLimiter[any]) func(*Queue) {
	return func(q *Queue) {
		q.queue = workqueue.NewTypedRateLimitingQueue[any](r)
	}
}

func WithMaxAttempts(n int) func(*Queue) {
	return func(q *Queue) {
		q.maxAttempts = n
	}
}

func WithReconciler(f func(types.NamespacedName) error) func(*Queue) {
	return func(q *Queue) {
		q.reconcile = f
	}
}

func NewQueue(name string, options ...func(*Queue)) Queue {
	q := Queue{
		log:         log.With("controller", name),
		initialSync: new(atomic.Bool),
		maxAttempts: 1,
	}
	for _, option := range options {
		option(&q)
	}
	if q.queue == nil {
		q.queue = workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.DefaultTypedControllerRateLimiter[any](),
			workqueue.TypedRateLimitingQueueConfig[any]{Name: name},
		)
	}
	return q
}

func (q Queue) Add(key types.NamespacedName) {
	q.queue.Add(key)
}

func (q Queue) AddObject(obj Object) {
	q.Add(types.NamespacedName{Name: obj.GetName(), Namespace: obj.GetNamespace()})
}

// ShutDownEarly releases the workqueue if initialization failed before Run.
func (q Queue) ShutDownEarly() {
	q.queue.ShutDown()
}

// HasSynced reports whether all keys queued before Run have been attempted.
func (q Queue) HasSynced() bool {
	return q.initialSync.Load()
}

// syncSignal marks the end of the initial batch, including when a controller
// uses an empty NamespacedName for its own reconciliation.
type syncSignal struct{}

func (q Queue) Run(stop <-chan struct{}) {
	q.queue.Add(syncSignal{})
	go func() {
		<-stop
		q.queue.ShutDown()
	}()
	for {
		item, quit := q.queue.Get()
		if quit {
			return
		}
		select {
		case <-stop:
			q.queue.Done(item)
			return
		default:
		}
		if item == (syncSignal{}) {
			q.initialSync.Store(true)
			q.queue.Done(item)
			continue
		}
		q.process(item.(types.NamespacedName))
	}
}

func (q Queue) process(key types.NamespacedName) {
	defer q.queue.Done(key)
	if err := q.reconcile(key); err != nil {
		attempt := q.queue.NumRequeues(key) + 1
		if attempt < q.maxAttempts {
			q.log.Error("reconciliation failed, retrying", "key", key, "attempt", attempt, "error", err)
			q.queue.AddRateLimited(key)
			return
		}
		q.log.Error("reconciliation failed, retries exhausted", "key", key, "error", err)
	}
	q.queue.Forget(key)
}
