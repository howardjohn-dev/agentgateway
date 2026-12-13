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

package smallset

import (
	"cmp"
	"slices"
)

// Set is an immutable set optimized for *small number of items*. For general purposes, Sets is likely better
//
// *Set construction*: sets is roughly 1kb allocations per 250 items. smallsets is 0.
// *Contains* sets is O(1). smallsets is O(logn). smallsets is typically faster up to about 5 elements.
//
//	At 1000 items, it is roughly 5x slower (30ns vs 5ns).
type Set[T cmp.Ordered] struct {
	items []T
}

func New[T cmp.Ordered](items ...T) Set[T] {
	if len(items) == 1 {
		return Set[T]{items: items}
	}
	slices.Sort(items)
	items = slices.Compact(items)
	return Set[T]{items: items}
}

func (s Set[T]) List() []T {
	return s.items
}

func (s Set[T]) Contains(item T) bool {
	_, f := slices.BinarySearch(s.items, item)
	return f
}

func (s Set[T]) Len() int {
	return len(s.items)
}

func (s Set[T]) IsNil() bool {
	return s.items == nil
}
