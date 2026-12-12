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

// Package protomarshal provides operations to marshal and unmarshal protobuf objects.
// Unlike the rest of this repo, which uses the new google.golang.org/protobuf API, this package
// explicitly uses the legacy jsonpb package. This is due to a number of compatibility concerns with the new API:
// * https://github.com/golang/protobuf/issues/1374
// * https://github.com/golang/protobuf/issues/1373
package protomarshal

import (
	"bytes"
	"errors"

	"github.com/golang/protobuf/jsonpb"            //nolint:staticcheck // Preserve legacy protobuf JSON formatting.
	legacyproto "github.com/golang/protobuf/proto" // nolint: staticcheck
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"sigs.k8s.io/yaml"
)

func Unmarshal(b []byte, m proto.Message) error {
	return (&jsonpb.Unmarshaler{}).Unmarshal(bytes.NewReader(b), legacyproto.MessageV1(m))
}

func Marshal(msg proto.Message) ([]byte, error) {
	if msg == nil {
		return nil, errors.New("unexpected nil message")
	}
	var buf bytes.Buffer
	err := (&jsonpb.Marshaler{}).Marshal(&buf, legacyproto.MessageV1(msg))
	return buf.Bytes(), err
}

func ToYAML(msg proto.Message) (string, error) {
	js, err := Marshal(msg)
	if err != nil {
		return "", err
	}
	data, err := yaml.JSONToYAML(js)
	return string(data), err
}

type ComparableMessage interface {
	comparable
	proto.Message
}

// ShallowClone performs a shallow clone of the object. For a deep clone, use proto.Clone.
func ShallowClone[T ComparableMessage](src T) T {
	var empty T
	if src == empty {
		return empty
	}
	dst := src.ProtoReflect().New().Interface().(T)
	dm := dst.ProtoReflect()
	sm := src.ProtoReflect()
	if dm.Type() != sm.Type() {
		panic("mismatching type")
	}
	proto.Reset(dst)
	sm.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		dm.Set(fd, v)
		return true
	})
	return dst
}
