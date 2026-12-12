package leaderelection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/rest/fake"
)

// Simulate a stale lease from a peer with a different clock and an outage
// following takeover. A follower must wait the full observed duration.
func TestLeaseTakeoverAndLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var takeover time.Time
		api := fake.CreateHTTPClient(func(req *http.Request) (*http.Response, error) {
			if !takeover.IsZero() {
				return nil, errors.New("API unavailable")
			}
			const previous = `{
				"apiVersion":"coordination.k8s.io/v1","kind":"Lease",
				"metadata":{"name":"test","namespace":"ns","resourceVersion":"4"},
				"spec":{
					"holderIdentity":"other","leaseDurationSeconds":15,
					"leaseTransitions":2,"renewTime":"1990-01-01T00:00:00.000000Z"
				}
			}`
			resp := &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(previous)),
			}
			if req.Method == http.MethodPut {
				takeover = time.Now()
				b, err := io.ReadAll(req.Body)
				if err != nil {
					return nil, err
				}
				var lease coordinationv1.Lease
				if err := json.Unmarshal(b, &lease); err != nil {
					return nil, err
				}
				if lease.ResourceVersion != "4" || *lease.Spec.LeaseTransitions != 3 || *lease.Spec.HolderIdentity == "other" {
					t.Errorf("invalid takeover: %s", b)
				}
				resp.Body = io.NopCloser(bytes.NewReader(b))
			}
			return resp, nil
		})
		config := &rest.Config{Host: "https://example.com", Transport: api.Transport}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		var stopped bool
		err := Run(ctx, config, "ns", "test", nil, func(ctx context.Context) error {
			<-ctx.Done()
			stopped = true
			return nil
		})
		synctest.Wait()
		if elapsed := takeover.Sub(start); elapsed < leaseDuration || elapsed > leaseDuration+5*time.Second {
			t.Errorf("unexpected takeover delay: %s", elapsed)
		}
		if !errors.Is(err, context.DeadlineExceeded) || !stopped || time.Since(takeover) != renewDeadline {
			t.Errorf("expected loss after renew deadline, got err=%v stopped=%t elapsed=%s", err, stopped, time.Since(takeover))
		}
	})
}
