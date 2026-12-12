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

package tests

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apiextval "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/validation"
	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	structuraldefaulting "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting"
	structurallisttype "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/listtype"
	structuralpruning "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/pruning"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"

	"github.com/agentgateway/agentgateway/controller/pkg/utils/fsutils"
	"github.com/agentgateway/agentgateway/controller/test"
	"github.com/agentgateway/agentgateway/controller/test/assert"
)

type Validator struct {
	byGVK       map[schema.GroupVersionKind]resourceValidator
	skipMissing bool
}

type resourceValidator struct {
	schema     validation.SchemaCreateValidator
	structural *structuralschema.Structural
	cel        *cel.Validator
}

var validator = sync.OnceValues(func() (*Validator, error) {
	return newAgentgatewayValidator(false, true)
})
var validatorSkipMissing = sync.OnceValues(func() (*Validator, error) {
	return newAgentgatewayValidator(true, true)
})

func NewAgentgatewayValidatorStrict(t *testing.T) *Validator {
	v, err := newAgentgatewayValidator(false, false)
	assert.NoError(t, err)
	return v
}

func NewAgentgatewayValidator(t *testing.T) *Validator {
	v, err := validator()
	assert.NoError(t, err)
	return v
}

func NewAgentgatewayValidatorSkipMissing(t test.Failer) *Validator {
	v, err := validatorSkipMissing()
	assert.NoError(t, err)
	return v
}

func newAgentgatewayValidator(skipMissing bool, skipCRDValidation bool) (*Validator, error) {
	files, err := filepath.Glob(filepath.Join(fsutils.GetModuleRoot(), "controller/install/helm/agentgateway-crds/files/crds/*.yaml"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("no Agentgateway CRDs found")
	}
	v := &Validator{
		skipMissing: skipMissing,
		byGVK:       make(map[schema.GroupVersionKind]resourceValidator),
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		var definition apiextensionsv1.CustomResourceDefinition
		if err := yaml.Unmarshal(data, &definition); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		var crd apiextensions.CustomResourceDefinition
		if err := apiextensionsv1.Convert_v1_CustomResourceDefinition_To_apiextensions_CustomResourceDefinition(&definition, &crd, nil); err != nil {
			return nil, err
		}

		versions := crd.Spec.Versions
		if !skipCRDValidation {
			crd.Status.StoredVersions = nil
			for _, version := range versions {
				crd.Status.StoredVersions = append(crd.Status.StoredVersions, version.Name)
			}
			errs := apiextval.ValidateCustomResourceDefinition(context.Background(), &crd)
			if len(errs) > 0 {
				return nil, fmt.Errorf("CRD %v is not valid: %v", crd.Name, errs.ToAggregate())
			}
		}
		for _, ver := range versions {
			gvk := schema.GroupVersionKind{
				Group:   crd.Spec.Group,
				Version: ver.Name,
				Kind:    crd.Spec.Names.Kind,
			}
			crdSchema := ver.Schema
			if crdSchema == nil {
				crdSchema = crd.Spec.Validation
			}
			if crdSchema == nil {
				return nil, fmt.Errorf("crd did not have validation defined")
			}

			schemaValidator, _, err := validation.NewSchemaValidator(crdSchema.OpenAPIV3Schema)
			if err != nil {
				return nil, err
			}
			structural, err := structuralschema.NewStructural(crdSchema.OpenAPIV3Schema)
			if err != nil {
				return nil, err
			}

			v.byGVK[gvk] = resourceValidator{
				schema:     schemaValidator,
				structural: structural,
				cel:        cel.NewValidator(structural, true, celconfig.PerCallLimit),
			}
		}
	}

	return v, nil
}

func (v *Validator) ValidateCustomResourceYAML(data string) error {
	var errs []error
	for _, item := range test.SplitYAML(data) {
		obj := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(item), obj); err != nil {
			return err
		}
		if err := v.ValidateCustomResource(obj); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
func (v *Validator) ValidateCustomResource(o runtime.Object) error {
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(o)
	if err != nil {
		return err
	}

	un := &unstructured.Unstructured{Object: content}
	vd, found := v.byGVK[un.GroupVersionKind()]
	if !found {
		if v.skipMissing {
			return nil
		}
		return fmt.Errorf("failed to validate type %v: no validator found", un.GroupVersionKind())
	}
	// Fill in defaults
	structural := vd.structural
	structuraldefaulting.Default(un.Object, structural)
	if err := validation.ValidateCustomResource(nil, un.Object, vd.schema).ToAggregate(); err != nil {
		return fmt.Errorf("%v/%v/%v: %v", un.GroupVersionKind().Kind, un.GetName(), un.GetNamespace(), err)
	}
	if err := structurallisttype.ValidateListSetsAndMaps(nil, structural, un.Object).ToAggregate(); err != nil {
		return fmt.Errorf("%v/%v/%v: %v", un.GroupVersionKind().Kind, un.GetName(), un.GetNamespace(), err)
	}
	pruneOpts := structuralschema.UnknownFieldPathOptions{TrackUnknownFieldPaths: true}
	unknownFieldPaths := structuralpruning.PruneWithOptions(un.DeepCopy().Object, structural, false, pruneOpts)
	unknownFieldPaths = slices.DeleteFunc(unknownFieldPaths, func(s string) bool {
		// Some CRDs don't spell out all the fields in metadata, and k8s doesn't care
		return strings.HasPrefix(s, "metadata.")
	})
	if len(unknownFieldPaths) > 0 {
		return fmt.Errorf("%v/%v/%v: unknown fields %v", un.GroupVersionKind().Kind, un.GetName(), un.GetNamespace(), unknownFieldPaths)
	}

	errs, _ := vd.cel.Validate(context.Background(), nil, structural, un.Object, nil, celconfig.RuntimeCELCostBudget)
	if errs.ToAggregate() != nil {
		return fmt.Errorf("%v/%v/%v: %v", un.GroupVersionKind().Kind, un.GetName(), un.GetNamespace(), errs.ToAggregate().Error())
	}
	return nil
}
