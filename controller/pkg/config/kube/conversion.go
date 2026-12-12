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

package kube

import (
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/agentgateway/agentgateway/controller/pkg/config/protocol"
)

// ConvertProtocol resolves a Service port's application protocol. AppProtocol
// takes precedence over the protocol prefix in the port name.
func ConvertProtocol(port int32, portName string, proto corev1.Protocol, appProto *string) protocol.Instance {
	if proto == corev1.ProtocolUDP {
		return protocol.UDP
	}

	name := portName
	if appProto != nil {
		name = *appProto
		switch name {
		// "http2 over cleartext", which is also what our HTTP2 port is
		case "kubernetes.io/h2c":
			return protocol.HTTP2
		// WebSocket over cleartext
		case "kubernetes.io/ws":
			return protocol.HTTP
		// WebSocket over TLS
		case "kubernetes.io/wss":
			return protocol.HTTPS
		}
	}

	// grpc-web contains a hyphen, so handle it before splitting port names.
	const grpcWeb = string(protocol.GRPCWeb)
	if len(name) >= len(grpcWeb) && strings.EqualFold(name[:len(grpcWeb)], grpcWeb) {
		return protocol.GRPCWeb
	}
	name, _, _ = strings.Cut(name, "-")
	p := protocol.Parse(name)
	if p == protocol.Unsupported {
		// Avoid protocol sniffing for SMTP, DNS, MySQL, and MongoDB.
		switch port {
		case 25, 53, 3306, 27017:
			return protocol.TCP
		}
	}
	return p
}
