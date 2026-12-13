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

package labels

type Instance map[string]string

// SubsetOf reports whether all of the selector's key-value pairs are present.
func (i Instance) SubsetOf(that Instance) bool {
	if len(that) < len(i) {
		return false
	}

	for k, v1 := range i {
		if v2, ok := that[k]; !ok || v1 != v2 {
			return false
		}
	}
	return true
}

// Match requires a nonempty selector for service-to-workload matching.
func (i Instance) Match(that Instance) bool {
	return len(i) > 0 && i.SubsetOf(that)
}
