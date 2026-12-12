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

package protocol

import "strings"

// Instance defines network protocols for ports
type Instance string

func (i Instance) String() string {
	return string(i)
}

const (
	GRPC        Instance = "GRPC"
	GRPCWeb     Instance = "GRPC-Web"
	HTTP        Instance = "HTTP"
	HTTPProxy   Instance = "HTTP_PROXY"
	HTTP2       Instance = "HTTP2"
	HTTPS       Instance = "HTTPS"
	TCP         Instance = "TCP"
	TLS         Instance = "TLS"
	UDP         Instance = "UDP"
	Mongo       Instance = "Mongo"
	Redis       Instance = "Redis"
	MySQL       Instance = "MySQL"
	HBONE       Instance = "HBONE"
	Unsupported Instance = "UnsupportedProtocol"
)

// Parse from string ignoring case
func Parse(s string) Instance {
	switch strings.ToLower(s) {
	case "tcp":
		return TCP
	case "udp":
		return UDP
	case "grpc":
		return GRPC
	case "grpc-web":
		return GRPCWeb
	case "http":
		return HTTP
	case "http_proxy":
		return HTTPProxy
	case "http2":
		return HTTP2
	case "https":
		return HTTPS
	case "tls":
		return TLS
	case "mongo":
		return Mongo
	case "redis":
		return Redis
	case "mysql":
		return MySQL
	}

	return Unsupported
}
