#!/bin/bash

# Generate scheme registration, deepcopy methods and CRDs for the Agentgateway API.

set -o errexit
set -o nounset
set -o pipefail

set -x

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE}")"/.. && pwd)"
readonly REPO_ROOT="$(cd "${ROOT_DIR}/.." && pwd)"

# Add tools to PATH
export PATH="${REPO_ROOT}/tools:${PATH}"
readonly API_VERSION=v1alpha1
readonly API_PKG="github.com/agentgateway/agentgateway/controller/api/${API_VERSION}/agentgateway"
readonly AGENTGATEWAY_CRD_DIR=install/helm/agentgateway-crds/files/crds
readonly AGENTGATEWAY_CRD_MAX_DESC_LEN="${AGENTGATEWAY_CRD_MAX_DESC_LEN:-50000}"

(cd "${REPO_ROOT}" && register-gen --output-file zz_generated.register.go "${API_PKG}")

# register-gen derives the version from the Go package name.
sed -i.bak -E "s/(Version: )\"agentgateway\"/\\1\"${API_VERSION}\"/" "${ROOT_DIR}/api/${API_VERSION}/agentgateway/zz_generated.register.go"
rm -f "${ROOT_DIR}/api/${API_VERSION}/agentgateway/zz_generated.register.go.bak"

(cd "${REPO_ROOT}" && controller-gen object paths="${API_PKG}")

# Generate CRDs with custom kubebuilder validation markers.
(cd "${REPO_ROOT}" && go run ./controller/hack/crdgen \
    --max-desc-len "${AGENTGATEWAY_CRD_MAX_DESC_LEN}" \
    --output-dir "${ROOT_DIR}/${AGENTGATEWAY_CRD_DIR}" \
    --path "${API_PKG}")

go generate "${ROOT_DIR}/pkg/..."
