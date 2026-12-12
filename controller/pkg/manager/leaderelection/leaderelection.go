/*
Copyright 2015, 2018 The Kubernetes Authors.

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

// Package leaderelection adapts client-go's tools/leaderelection and
// resourcelock.LeaseLock for the controller's single coordination/v1 Lease.
package leaderelection

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/gentype"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/ptr"

	"github.com/agentgateway/agentgateway/controller/pkg/metrics"
)

const (
	leaseDuration = 15 * time.Second
	renewDeadline = 10 * time.Second
	retryPeriod   = 2 * time.Second
)

var leaderGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "leader_election_master_status",
	Help: "Whether this replica holds the named leader lease.",
}, []string{"name"})

func init() {
	metrics.Registry().MustRegister(leaderGauge)
}

type elector struct {
	client    *gentype.Client[*coordinationv1.Lease]
	namespace string
	name      string
	identity  string

	observed   *coordinationv1.Lease
	observedAt time.Time
}

// Run waits for the lease, then runs lead until shutdown or loss of leadership.
// The manager must stop on leadership loss, even if leader work is still draining.
func Run(ctx context.Context, config *rest.Config, namespace, name string, events record.EventSink, lead func(context.Context) error) error {
	hostname, err := os.Hostname()
	if err != nil {
		return err
	}

	scheme := runtime.NewScheme()
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		return err
	}
	cfg := rest.AddUserAgent(rest.CopyConfig(config), "leader-election")
	cfg.Timeout = renewDeadline / 2
	cfg.APIPath = "/apis"
	cfg.GroupVersion = &coordinationv1.SchemeGroupVersion
	cfg.NegotiatedSerializer = serializer.NewCodecFactory(scheme).WithoutConversion()
	client, err := rest.RESTClientFor(cfg)
	if err != nil {
		return err
	}
	e := elector{
		client: gentype.NewClient("leases", client, runtime.NewParameterCodec(scheme), namespace,
			func() *coordinationv1.Lease { return &coordinationv1.Lease{} }),
		namespace: namespace,
		name:      name,
		identity:  hostname + "_" + string(uuid.NewUUID()),
	}

	status := leaderGauge.WithLabelValues(name)
	status.Set(0)
	logger := slog.With("lease", namespace+"/"+name, "identity", e.identity)
	logger.Info("attempting to acquire leader lease")
	acquireCtx, acquired := context.WithCancel(ctx)
	defer acquired()
	wait.JitterUntilWithContext(acquireCtx, func(ctx context.Context) {
		if e.tryAcquireOrRenew(ctx) {
			acquired()
		}
	}, retryPeriod, 1.2, true)
	if ctx.Err() != nil {
		return nil
	}

	logger.Info("acquired leader lease")
	status.Set(1)
	defer status.Set(0)
	if events != nil {
		broadcaster := record.NewBroadcaster()
		defer broadcaster.Shutdown()
		broadcaster.StartRecordingToSink(events)
		recorder := broadcaster.NewRecorder(scheme, corev1.EventSource{Component: e.identity})
		recorder.Eventf(e.observed, corev1.EventTypeNormal, "LeaderElection", "%s became leader", e.identity)
		defer recorder.Eventf(e.observed, corev1.EventTypeNormal, "LeaderElection", "%s stopped leading", e.identity)
	}
	leaderCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- lead(leaderCtx)
		cancel()
	}()

	var lost error
	wait.UntilWithContext(leaderCtx, func(ctx context.Context) {
		err := wait.PollUntilContextTimeout(ctx, retryPeriod, renewDeadline, true, func(ctx context.Context) (bool, error) {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			return e.tryAcquireOrRenew(ctx), nil
		})
		if err != nil && ctx.Err() == nil {
			lost = fmt.Errorf("leader election lost for %s/%s: %w", namespace, name, err)
			cancel()
		}
	}, retryPeriod)
	if lost != nil {
		return lost
	}
	return <-result
}

func (e *elector) tryAcquireOrRenew(ctx context.Context) bool {
	now := metav1.NowMicro()
	spec := coordinationv1.LeaseSpec{
		HolderIdentity:       &e.identity,
		LeaseDurationSeconds: new(int32(leaseDuration / time.Second)),
		AcquireTime:          &now,
		RenewTime:            &now,
		LeaseTransitions:     new(int32),
	}

	// Renew optimistically with the resource version returned by the last write.
	if e.observed != nil && ptr.Deref(e.observed.Spec.HolderIdentity, "") == e.identity && e.valid(now.Time) {
		if err := e.update(ctx, spec); err == nil {
			return true
		}
	}

	lease, err := e.client.Get(ctx, e.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		created, err := e.client.Create(ctx, &coordinationv1.Lease{
			Name: e.name, Namespace: e.namespace,
			Spec: spec,
		}, metav1.CreateOptions{})
		if err != nil {
			slog.Error("failed to create leader lease", "error", err)
			return false
		}
		e.observed, e.observedAt = created, time.Now()
		return true
	}
	if err != nil {
		slog.Error("failed to read leader lease", "error", err)
		return false
	}

	// Measure the time since the last observed spec change on our own clock.
	// Metadata changes alone must not extend the previous leader's term.
	if e.observed == nil || !reflect.DeepEqual(lease.Spec, e.observed.Spec) {
		e.observedAt = time.Now()
	}
	e.observed = lease
	if holder := ptr.Deref(lease.Spec.HolderIdentity, ""); holder != "" && holder != e.identity && e.valid(now.Time) {
		return false
	}
	if err := e.update(ctx, spec); err != nil {
		slog.Error("failed to update leader lease", "error", err)
		return false
	}
	return true
}

func (e *elector) valid(now time.Time) bool {
	return e.observedAt.Add(time.Duration(ptr.Deref(e.observed.Spec.LeaseDurationSeconds, 0)) * time.Second).After(now)
}

func (e *elector) update(ctx context.Context, spec coordinationv1.LeaseSpec) error {
	lease := *e.observed
	if ptr.Deref(lease.Spec.HolderIdentity, "") == e.identity {
		spec.AcquireTime = lease.Spec.AcquireTime
		spec.LeaseTransitions = lease.Spec.LeaseTransitions
	} else {
		spec.LeaseTransitions = new(ptr.Deref(lease.Spec.LeaseTransitions, 0) + 1)
	}
	lease.Spec = spec
	updated, err := e.client.Update(ctx, &lease, metav1.UpdateOptions{})
	if err != nil {
		return err
	}
	e.observed, e.observedAt = updated, time.Now()
	return nil
}
