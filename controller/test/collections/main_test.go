// Package collections tests the controller's collection pipeline across packages.
// Keeping these tests together lets Go reuse the production builds of the
// controller and syncer instead of rebuilding them for each package's tests.
package collections

import (
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
