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

// Package kube provides the controller's Kubernetes clients and shared informers.
package kube

import (
	"fmt"
	"log/slog"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"

	"github.com/agentgateway/krt/kube/informerfactory"
	"github.com/agentgateway/krt/kube/kubetypes"
)

type Client interface {
	ClientGetter
	WatchNamespace() string
	RawRESTClient() rest.Interface
	ClusterID() string
	CrdWatcher() kubetypes.CrdWatcher
	SetCrdWatcher(kubetypes.CrdWatcher)
	ObjectFilter() kubetypes.DynamicObjectFilter
	SetObjectFilter(kubetypes.DynamicObjectFilter)
	RunAndWait(stop <-chan struct{}) bool
	WaitForCacheSync(name string, stop <-chan struct{}, syncs ...cache.InformerSynced) bool
	Shutdown()
}

// Options controls the identity and default namespace of a client.
type Options struct {
	ClusterID      string
	WatchNamespace string
}

type client struct {
	registry       *Registry
	watchNamespace string
	clusterID      string
	clients        map[schema.GroupVersion]rest.Interface
	raw            rest.Interface
	dynamic        dynamic.Interface
	metadata       metadata.Interface
	fake           *clienttesting.Fake
	informers      informerfactory.InformerFactory
	watcher        kubetypes.CrdWatcher
	filter         kubetypes.DynamicObjectFilter
}

// NewClient shares one transport across API groups and uses the same codecs as
// the generated clients, restricted to the groups registered by the controller.
func NewClient(config *rest.Config, registry *Registry) (Client, error) {
	return NewClientWithOptions(config, registry, Options{})
}

func NewClientWithOptions(config *rest.Config, registry *Registry, options Options) (Client, error) {
	if registry == nil {
		return nil, fmt.Errorf("a resource registry is required")
	}
	cfg := rest.CopyConfig(config)
	if cfg.UserAgent == "" {
		cfg.UserAgent = rest.DefaultKubernetesUserAgent()
	}
	httpClient, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return nil, err
	}
	c := &client{
		registry:       registry,
		clusterID:      options.ClusterID,
		watchNamespace: options.WatchNamespace,
		clients:        make(map[schema.GroupVersion]rest.Interface),
		informers:      informerfactory.NewSharedInformerFactory(),
	}
	c.dynamic, err = dynamic.NewForConfigAndClient(cfg, httpClient)
	if err != nil {
		return nil, err
	}
	c.metadata, err = metadata.NewForConfigAndClient(cfg, httpClient)
	if err != nil {
		return nil, err
	}

	api := *cfg
	api.NegotiatedSerializer = rest.CodecFactoryForGeneratedClient(registry.Scheme, registry.Codecs).WithoutConversion()
	if api.ContentType == "" {
		api.ContentType = runtime.ContentTypeJSON
		if api.AcceptContentTypes == "" {
			api.AcceptContentTypes = runtime.ContentTypeProtobuf + "," + runtime.ContentTypeJSON
		}
	}
	api.APIPath = ""
	api.GroupVersion = &schema.GroupVersion{}
	c.raw, err = rest.UnversionedRESTClientForConfigAndClient(&api, httpClient)
	if err != nil {
		return nil, err
	}

	for _, gv := range registry.Scheme.PrioritizedVersionsAllGroups() {
		api.GroupVersion = &gv
		api.APIPath = "/apis"
		if gv.Group == "" {
			api.APIPath = "/api"
		}
		c.clients[gv], err = rest.RESTClientForConfigAndClient(&api, httpClient)
		if err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *client) RawRESTClient() rest.Interface                       { return c.raw }
func (c *client) RESTClientFor(gv schema.GroupVersion) rest.Interface { return c.clients[gv] }
func (c *client) ClusterID() string                                   { return c.clusterID }
func (c *client) Metadata() metadata.Interface                        { return c.metadata }
func (c *client) Dynamic() dynamic.Interface                          { return c.dynamic }
func (c *client) Fake() *clienttesting.Fake                           { return c.fake }
func (c *client) IsWatchListSemanticsUnSupported() bool               { return c.fake != nil }
func (c *client) Informers() informerfactory.InformerFactory          { return c.informers }
func (c *client) CrdWatcher() kubetypes.CrdWatcher                    { return c.watcher }
func (c *client) SetCrdWatcher(w kubetypes.CrdWatcher)                { c.watcher = w }
func (c *client) ObjectFilter() kubetypes.DynamicObjectFilter         { return c.filter }
func (c *client) SetObjectFilter(f kubetypes.DynamicObjectFilter)     { c.filter = f }
func (c *client) Shutdown()                                           { c.informers.Shutdown() }

// RunAndWait starts all registered informers. The CRD watcher can start
// additional informers during its initial sync.
func (c *client) RunAndWait(stop <-chan struct{}) bool {
	c.informers.Start(stop)
	if c.watcher != nil {
		go c.watcher.Run(stop)
		if !WaitForCacheSync("CRD watcher", stop, c.watcher.HasSynced) {
			return false
		}
	}
	return c.informers.WaitForCacheSync(stop)
}

func (c *client) WaitForCacheSync(name string, stop <-chan struct{}, syncs ...cache.InformerSynced) bool {
	return WaitForCacheSync(name, stop, syncs...)
}

// WaitForCacheSync polls quickly while caches warm up and backs off for slow syncs.
func WaitForCacheSync(name string, stop <-chan struct{}, syncs ...cache.InformerSynced) bool {
	start := time.Now()
	nextLog := start.Add(5 * time.Second)
	for delay := time.Millisecond; ; delay = min(delay*2, 100*time.Millisecond) {
		select {
		case <-stop:
			return false
		default:
		}
		synced := true
		for _, syncFn := range syncs {
			if !syncFn() {
				synced = false
				break
			}
		}
		if synced {
			return true
		}
		if time.Now().After(nextLog) {
			slog.Info("waiting for cache sync", "name", name, "elapsed", time.Since(start))
			nextLog = time.Now().Add(5 * time.Second)
		}
		select {
		case <-stop:
			return false
		case <-time.After(delay):
		}
	}
}

func (c *client) Registry() *Registry    { return c.registry }
func (c *client) WatchNamespace() string { return c.watchNamespace }
