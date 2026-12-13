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

package setup

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/agentgateway/krt/kube"
	"github.com/agentgateway/krt/kube/kubetypes"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/gentype"

	"github.com/agentgateway/agentgateway/controller/pkg/security"
)

const KubeJWTAuthenticatorType = "KubeJWTAuthenticator"

// KubeJWTAuthenticator authenticates xDS callers via Kubernetes TokenReview.
type KubeJWTAuthenticator struct {
	reviews kubetypes.WriteAPI[*authenticationv1.TokenReview]
}

func NewKubeJWTAuthenticator(client kube.Client) *KubeJWTAuthenticator {
	gv := authenticationv1.SchemeGroupVersion
	newReview := func() *authenticationv1.TokenReview { return &authenticationv1.TokenReview{} }
	if fake := client.Fake(); fake != nil {
		return &KubeJWTAuthenticator{
			reviews: gentype.NewFakeClient(fake, "", gv.WithResource("tokenreviews"), gv.WithKind("TokenReview"), newReview),
		}
	}
	return &KubeJWTAuthenticator{
		reviews: gentype.NewClient("tokenreviews", client.RESTClientFor(gv), metav1.ParameterCodec, "", newReview),
	}
}

func (a *KubeJWTAuthenticator) AuthenticatorType() string {
	return KubeJWTAuthenticatorType
}

func (a *KubeJWTAuthenticator) Authenticate(req security.AuthContext) (*security.Caller, error) {
	ctx := req.GrpcContext
	if ctx == nil {
		if req.Request == nil {
			return nil, nil
		}
		ctx = req.Request.Context()
	}
	token, err := req.BearerToken()
	if err != nil {
		return nil, fmt.Errorf("target JWT extraction error: %w", err)
	}
	review, err := a.reviews.Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{
			Token:     token,
			Audiences: []string{"agentgateway"},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to validate the JWT token: %w", err)
	}

	id, err := serviceAccountIdentity(review.Status)
	if err != nil {
		return nil, fmt.Errorf("failed to validate the JWT token: %w", err)
	}
	if id.PodServiceAccount == "" {
		return nil, fmt.Errorf("failed to parse the JWT; service account required")
	}
	if id.PodNamespace == "" {
		return nil, fmt.Errorf("failed to parse the JWT; namespace required")
	}
	return &security.Caller{AuthSource: security.AuthSourceIDToken, KubernetesInfo: id}, nil
}

func serviceAccountIdentity(status authenticationv1.TokenReviewStatus) (security.KubernetesInfo, error) {
	if status.Error != "" {
		return security.KubernetesInfo{}, fmt.Errorf("the service account authentication returns an error: %s", status.Error)
	}
	if !status.Authenticated {
		return security.KubernetesInfo{}, fmt.Errorf("the token is not authenticated")
	}
	if !slices.Contains(status.User.Groups, "system:serviceaccounts") {
		return security.KubernetesInfo{}, fmt.Errorf("the token is not a service account")
	}
	// The service account username is system:serviceaccount:<namespace>:<name>.
	parts := strings.Split(status.User.Username, ":")
	if len(parts) != 4 {
		return security.KubernetesInfo{}, fmt.Errorf("invalid username field in the token review result")
	}
	id := security.KubernetesInfo{PodNamespace: parts[2], PodServiceAccount: parts[3]}
	if names := status.User.Extra["authentication.kubernetes.io/pod-name"]; len(names) > 0 {
		id.PodName = names[0]
	}
	if uids := status.User.Extra["authentication.kubernetes.io/pod-uid"]; len(uids) > 0 {
		id.PodUID = uids[0]
	}
	return id, nil
}

// authenticationManager orchestrates all authenticators to perform authentication.
type authenticationManager struct {
	Authenticators []security.Authenticator
	authFailMsgs   []string
}

func (am *authenticationManager) authenticate(ctx context.Context) *security.Caller {
	req := security.AuthContext{GrpcContext: ctx}
	for _, authn := range am.Authenticators {
		u, err := authn.Authenticate(req)
		if u != nil && err == nil {
			slog.Debug("authentication succeeded", "auth_source", u.AuthSource)
			return u
		}
		am.authFailMsgs = append(am.authFailMsgs, fmt.Sprintf("Authenticator %s: %v", authn.AuthenticatorType(), err))
	}
	return nil
}
