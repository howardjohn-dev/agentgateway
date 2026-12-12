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

package security

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"google.golang.org/grpc/metadata"
)

type Authenticator interface {
	Authenticate(AuthContext) (*Caller, error)
	AuthenticatorType() string
}

type AuthContext struct {
	GrpcContext context.Context
	Request     *http.Request
}

type AuthSource int

const AuthSourceIDToken AuthSource = 1

type Caller struct {
	AuthSource     AuthSource
	KubernetesInfo KubernetesInfo
}

type KubernetesInfo struct {
	PodName           string
	PodNamespace      string
	PodUID            string
	PodServiceAccount string
}

func (a AuthContext) BearerToken() (string, error) {
	var headers []string
	if a.GrpcContext != nil {
		md, ok := metadata.FromIncomingContext(a.GrpcContext)
		if !ok {
			return "", fmt.Errorf("no metadata is attached")
		}
		var exists bool
		headers, exists = md["authorization"]
		if !exists {
			return "", fmt.Errorf("no HTTP authorization header exists")
		}
	} else if a.Request != nil {
		value := a.Request.Header.Get("authorization")
		if value == "" {
			return "", fmt.Errorf("no HTTP authorization header exists")
		}
		headers = []string{value}
	}
	for _, value := range headers {
		if token, ok := strings.CutPrefix(value, "Bearer "); ok {
			return token, nil
		}
	}
	return "", fmt.Errorf("no bearer token exists in HTTP authorization header")
}
