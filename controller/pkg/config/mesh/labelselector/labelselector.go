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

package labelselector

import (
	meshconfig "istio.io/api/mesh/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// LabelSelectorAsSelector converts a mesh API LabelSelector to a labels.Selector.
// A nil selector matches nothing; an empty selector matches everything.
func LabelSelectorAsSelector(ps *meshconfig.LabelSelector) (labels.Selector, error) {
	if ps == nil {
		return labels.Nothing(), nil
	}
	selector := &metav1.LabelSelector{MatchLabels: ps.MatchLabels}
	for _, expr := range ps.MatchExpressions {
		selector.MatchExpressions = append(selector.MatchExpressions, metav1.LabelSelectorRequirement{
			Key:      expr.GetKey(),
			Operator: metav1.LabelSelectorOperator(expr.GetOperator()),
			Values:   expr.GetValues(),
		})
	}
	return metav1.LabelSelectorAsSelector(selector)
}
