package helm

import (
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// Resolve the pinned binary once, so parallel renders share a single build.
var helmPath = sync.OnceValues(func() (string, error) {
	cmd := exec.Command("go", "tool", "-n", "helm.sh/helm/v4/cmd/helm")
	cmd.Dir = filepath.Join("..", "..", "..", "tools")
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
})

func helmCommand(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()

	path, err := helmPath()
	require.NoError(t, err, "failed to build helm")
	return exec.Command(path, args...)
}
