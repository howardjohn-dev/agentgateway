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

package krt

import "sync"

// taskQueue serializes collection updates. The sync marker runs after every
// update queued during the initial snapshot and before subsequent updates.
type taskQueue struct {
	ready   *sync.Cond
	tasks   []func()
	stopped bool
	onSync  func()
}

func newTaskQueue(onSync func()) *taskQueue {
	return &taskQueue{ready: sync.NewCond(&sync.Mutex{}), onSync: onSync}
}

func (q *taskQueue) push(task func()) {
	q.ready.L.Lock()
	defer q.ready.L.Unlock()
	if !q.stopped {
		q.tasks = append(q.tasks, task)
		q.ready.Signal()
	}
}

func (q *taskQueue) run(stop <-chan struct{}) {
	go func() {
		<-stop
		q.ready.L.Lock()
		q.stopped = true
		q.ready.Signal()
		q.ready.L.Unlock()
	}()
	q.push(q.onSync)
	for {
		q.ready.L.Lock()
		for len(q.tasks) == 0 && !q.stopped {
			q.ready.Wait()
		}
		if len(q.tasks) == 0 {
			q.ready.L.Unlock()
			return
		}
		task := q.tasks[0]
		q.tasks[0] = nil
		q.tasks = q.tasks[1:]
		q.ready.L.Unlock()
		task()
	}
}
