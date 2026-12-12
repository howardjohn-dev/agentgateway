//go:build vtprotobuf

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

package krtxds

import (
	"os"
	"strconv"

	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"

	// Guarantee that the built-in proto codec is registered before this one
	// so that it can be replaced.
	_ "google.golang.org/grpc/encoding/proto" // nolint:revive
)

// Derived from https://raw.githubusercontent.com/vitessio/vitess/refs/heads/main/go/vt/servenv/grpc_codec.go which
// has the following copyright:
/*
Copyright 2021 The Vitess Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

type vtprotoMessage interface {
	MarshalToSizedBufferVTStrict(data []byte) (int, error)
	SizeVT() int
}

type vtCodec struct {
	encoding.CodecV2
}

var defaultBufferPool = mem.DefaultBufferPool()

func (c vtCodec) Marshal(v any) (mem.BufferSlice, error) {
	if m, ok := v.(vtprotoMessage); ok {
		size := m.SizeVT()
		if mem.IsBelowBufferPoolingThreshold(size) {
			buf := make([]byte, size)
			if _, err := m.MarshalToSizedBufferVTStrict(buf[:size]); err != nil {
				return nil, err
			}
			return mem.BufferSlice{mem.SliceBuffer(buf)}, nil
		}
		buf := defaultBufferPool.Get(size)
		if _, err := m.MarshalToSizedBufferVTStrict((*buf)[:size]); err != nil {
			defaultBufferPool.Put(buf)
			return nil, err
		}
		return mem.BufferSlice{mem.NewBuffer(buf, defaultBufferPool)}, nil
	}

	return c.CodecV2.Marshal(v)
}

func init() {
	if enabled, err := strconv.ParseBool(os.Getenv("ENABLE_VTPROTOBUF")); err != nil || enabled {
		encoding.RegisterCodecV2(vtCodec{encoding.GetCodecV2("proto")})
	}
}
