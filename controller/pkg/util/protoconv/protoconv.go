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

package protoconv

import (
	"log/slog"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// MessageToAnyDeterministic sorts map keys so callers can compare and hash the wire bytes.
func MessageToAnyDeterministic(msg proto.Message) *anypb.Any {
	out := &anypb.Any{}
	if err := anypb.MarshalFrom(out, msg, proto.MarshalOptions{Deterministic: true}); err != nil {
		slog.Error("failed to marshal protobuf message", "type", msg.ProtoReflect().Descriptor().FullName(), "error", err)
		return nil
	}
	return out
}

type vtEquals[T proto.Message] interface {
	EqualVT(T) bool
}

// Equals checks if two message are equal.
// This is preferred to proto.Equals since it can use vtprotobuf implementations and is more type safe
func Equals[T proto.Message](a T, b T) bool {
	if vt, ok := any(a).(vtEquals[T]); ok {
		return vt.EqualVT(b)
	}
	// If not available, fallback to normal implementation
	return proto.Equal(a, b)
}
