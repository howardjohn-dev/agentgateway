// Package manager runs the controller's shared and leader-only workers.
package manager

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/sync/errgroup"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/record"

	"github.com/agentgateway/agentgateway/controller/pkg/manager/leaderelection"
	"github.com/agentgateway/agentgateway/controller/pkg/metrics"
)

type Runnable interface {
	Start(context.Context) error
}

// LeaderElectionRunnable lets a worker opt into running on every replica by returning false.
type LeaderElectionRunnable interface {
	NeedLeaderElection() bool
}

type Manager interface {
	Add(Runnable) error
	AddReadyzCheck(string, func(*http.Request) error) error
	GetScheme() *runtime.Scheme
	Start(context.Context) error
}

type Options struct {
	Scheme                  *runtime.Scheme
	HealthProbeBindAddress  string
	MetricsBindAddress      string
	LeaderElection          bool
	LeaderElectionNamespace string
	LeaderElectionID        string
	EventSink               record.EventSink
}

type manager struct {
	config *rest.Config
	opts   Options

	mu            sync.Mutex
	started       bool
	workers       []Runnable
	leaderWorkers []Runnable
	ready         map[string]func(*http.Request) error
}

func New(config *rest.Config, opts Options) (Manager, error) {
	if opts.Scheme == nil {
		return nil, errors.New("manager requires a scheme")
	}
	if opts.LeaderElection && (config == nil || opts.LeaderElectionNamespace == "" || opts.LeaderElectionID == "") {
		return nil, errors.New("leader election requires a Kubernetes config, namespace and ID")
	}
	return &manager{config: config, opts: opts, ready: make(map[string]func(*http.Request) error)}, nil
}

func (m *manager) GetScheme() *runtime.Scheme {
	return m.opts.Scheme
}

func (m *manager) Add(r Runnable) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started {
		return errors.New("cannot add a worker after manager startup")
	}
	if e, ok := r.(LeaderElectionRunnable); ok && !e.NeedLeaderElection() {
		m.workers = append(m.workers, r)
	} else {
		m.leaderWorkers = append(m.leaderWorkers, r)
	}
	return nil
}

func (m *manager) AddReadyzCheck(name string, check func(*http.Request) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started {
		return errors.New("cannot add a readiness check after manager startup")
	}
	if _, ok := m.ready[name]; ok {
		return fmt.Errorf("readiness check %q already registered", name)
	}
	m.ready[name] = check
	return nil
}

func (m *manager) Start(ctx context.Context) error {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return errors.New("manager already started")
	}
	m.started = true
	m.mu.Unlock()

	group, ctx := errgroup.WithContext(ctx)
	opts := m.opts
	if addr := opts.HealthProbeBindAddress; addr != "" && addr != "0" {
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok"))
		})
		mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
			for name, check := range m.ready {
				if err := check(r); err != nil {
					http.Error(w, name+" failed", http.StatusInternalServerError)
					return
				}
			}
			_, _ = w.Write([]byte("ok"))
		})
		group.Go(func() error { return serve(ctx, addr, mux) })
	}
	if addr := opts.MetricsBindAddress; addr != "" && addr != "0" {
		mux := http.NewServeMux()
		mux.Handle("/metrics", promhttp.HandlerFor(metrics.Registry(), promhttp.HandlerOpts{}))
		group.Go(func() error { return serve(ctx, addr, mux) })
	}
	for _, worker := range m.workers {
		group.Go(func() error { return worker.Start(ctx) })
	}

	runLeader := func(ctx context.Context) error {
		leaders, ctx := errgroup.WithContext(ctx)
		for _, worker := range m.leaderWorkers {
			leaders.Go(func() error { return worker.Start(ctx) })
		}
		<-ctx.Done()
		return leaders.Wait()
	}
	group.Go(func() error {
		if !opts.LeaderElection {
			return runLeader(ctx)
		}
		return leaderelection.Run(ctx, m.config, opts.LeaderElectionNamespace, opts.LeaderElectionID, opts.EventSink, runLeader)
	})
	return group.Wait()
}

func serve(ctx context.Context, address string, handler http.Handler) error {
	srv := &http.Server{Addr: address, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serving %s: %w", address, err)
	}
	return nil
}
