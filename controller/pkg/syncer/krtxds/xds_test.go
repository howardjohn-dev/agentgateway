package krtxds_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/agentgateway/krt"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/structpb"
	"k8s.io/apimachinery/pkg/types"

	"github.com/agentgateway/agentgateway/api"
	"github.com/agentgateway/agentgateway/api/workloadapi"
	agwir "github.com/agentgateway/agentgateway/controller/pkg/agentgateway/ir"
	"github.com/agentgateway/agentgateway/controller/pkg/model"
	"github.com/agentgateway/agentgateway/controller/pkg/pluginsdk/krtutil"
	"github.com/agentgateway/agentgateway/controller/pkg/syncer"
	"github.com/agentgateway/agentgateway/controller/pkg/syncer/krtxds"
)

type Fake struct {
	Server      *krtxds.DiscoveryServer
	Addresses   krt.StaticCollection[syncer.Address]
	Resources   krt.StaticCollection[agwir.AgwResource]
	BufListener *bufconn.Listener
	t           *testing.T
}

func NewFakeDiscoveryServer(t *testing.T, initialAddress ...syncer.Address) Fake {
	return NewFakeDiscoveryServerWith(t, initialAddress, nil)
}
func NewFakeDiscoveryServerWith(t *testing.T, initialAddress []syncer.Address, initialResource []agwir.AgwResource) Fake {
	stop := t.Context().Done()
	opts := krtutil.NewKrtOptions(stop, new(krt.DebugHandler))
	xdsAddress := krt.NewMutableCollection[syncer.Address](nil, initialAddress, opts.ToOptions("address")...)
	xdsResource := krt.NewMutableCollection[agwir.AgwResource](nil, initialResource, opts.ToOptions("resource")...)
	agwResourcesByGateway := func(resource agwir.AgwResource) types.NamespacedName {
		return resource.Gateway
	}
	reg := []krtxds.Registration{
		krtxds.Collection[syncer.Address, *workloadapi.Address](xdsAddress.AsCollection(), opts),
		krtxds.PerGatewayCollection[agwir.AgwResource, *api.Resource](xdsResource.AsCollection(), agwResourcesByGateway, opts),
	}
	// we won't need a mock nack event publisher for this testing, so we pass nil
	s := krtxds.NewDiscoveryServer(opts.Debugger, nil, reg...)
	s.Start(stop)
	xdsAddress.WaitUntilSynced(stop)
	xdsResource.WaitUntilSynced(stop)
	require.Eventually(t, s.IsServerReady, time.Second, time.Millisecond)
	// Wait for the initial data's debounce to complete before connecting.
	// If we connect before it fires, the client will receive both the request
	// response AND the debounce push, causing spurious test failures.
	s.EnsureSynced()

	buffer := 1024 * 1024
	listener := bufconn.Listen(buffer)

	grpcServer := grpc.NewServer()
	discovery.RegisterAggregatedDiscoveryServiceServer(grpcServer, s)
	go func() {
		if err := grpcServer.Serve(listener); err != nil && !(err == grpc.ErrServerStopped || err.Error() == "closed") {
			t.Error(err)
		}
	}()
	t.Cleanup(func() {
		s.Shutdown()
		grpcServer.Stop()
		_ = listener.Close()
	})

	return Fake{
		Server:      s,
		t:           t,
		BufListener: listener,
		Addresses:   xdsAddress,
		Resources:   xdsResource,
	}
}

// EnsureSynced waits until all pending debounce events have been processed.
// This should be called before connecting clients to avoid spurious pushes from
// initial data that was added when creating the fake server.
func (f Fake) EnsureSynced() {
	f.Server.EnsureSynced()
}

type deltaClient struct {
	t         *testing.T
	stream    discovery.AggregatedDiscoveryService_DeltaAggregatedResourcesClient
	typeURL   string
	responses chan *discovery.DeltaDiscoveryResponse
	cleanup   func()
}

func (f Fake) ConnectDeltaADS(typeURL string) *deltaClient {
	f.t.Helper()
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return f.BufListener.DialContext(ctx)
		}))
	require.NoError(f.t, err)
	ctx, cancel := context.WithCancel(f.t.Context())
	f.t.Cleanup(func() {
		cancel()
		_ = conn.Close()
	})
	stream, err := discovery.NewAggregatedDiscoveryServiceClient(conn).DeltaAggregatedResources(ctx)
	require.NoError(f.t, err)
	ads := &deltaClient{t: f.t, stream: stream, typeURL: typeURL, responses: make(chan *discovery.DeltaDiscoveryResponse), cleanup: cancel}
	go func() {
		defer close(ads.responses)
		for {
			response, err := stream.Recv()
			if err != nil {
				if ctx.Err() == nil {
					f.t.Errorf("ADS stream failed: %v", err)
				}
				return
			}
			select {
			case ads.responses <- response:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ads
}

func (c *deltaClient) Request(req *discovery.DeltaDiscoveryRequest) {
	c.t.Helper()
	if req == nil {
		req = &discovery.DeltaDiscoveryRequest{}
	}
	req.TypeUrl = c.typeURL
	if req.Node == nil {
		req.Node = &core.Node{Id: "test"}
	}
	require.NoError(c.t, c.stream.Send(req))
}

func (c *deltaClient) ExpectResponse() *discovery.DeltaDiscoveryResponse {
	c.t.Helper()
	select {
	case response := <-c.responses:
		require.NotNil(c.t, response)
		return response
	case <-time.After(time.Second):
		c.t.Fatal("timed out waiting for a delta response")
		return nil
	}
}

func (c *deltaClient) ExpectNoResponse() {
	c.t.Helper()
	select {
	case response := <-c.responses:
		c.t.Fatalf("unexpected delta response: %v", response)
	case <-time.After(50 * time.Millisecond):
	}
}

func (c *deltaClient) RequestResponseAck(req *discovery.DeltaDiscoveryRequest) *discovery.DeltaDiscoveryResponse {
	c.t.Helper()
	c.Request(req)
	response := c.ExpectResponse()
	require.NotZero(c.t, len(response.Resources)+len(response.RemovedResources))
	c.Request(&discovery.DeltaDiscoveryRequest{Node: req.GetNode(), ResponseNonce: response.Nonce})
	return response
}

var (
	testWorkload1 = syncer.Address{
		Workload: new(syncer.PrecomputeWorkload(model.WorkloadInfo{Workload: &workloadapi.Workload{Uid: "wl1"}})),
	}
)

func TestEmptyXDS(t *testing.T) {
	s := NewFakeDiscoveryServer(t)
	ads := s.ConnectDeltaADS(krtxds.TargetTypeAddressUrl)
	ads.Request(nil)
	resp := ads.ExpectResponse()
	require.Empty(t, resp.Resources)
	require.Empty(t, resp.RemovedResources)
}

func TestXDS(t *testing.T) {
	s := NewFakeDiscoveryServer(t, testWorkload1)
	ads := s.ConnectDeltaADS(krtxds.TargetTypeAddressUrl)
	ads.RequestResponseAck(nil)
}

func TestXDSUpdate(t *testing.T) {
	s := NewFakeDiscoveryServer(t, testWorkload1)
	ads := s.ConnectDeltaADS(krtxds.TargetTypeAddressUrl)
	ads.RequestResponseAck(nil)

	wl1Updated := syncer.Address{
		Workload: new(syncer.PrecomputeWorkload(model.WorkloadInfo{Workload: &workloadapi.Workload{Uid: "wl1", ClusterId: "cluster1"}})),
	}
	s.Addresses.UpdateObject(wl1Updated)
	resp := ads.ExpectResponse()
	require.Equal(t, len(resp.Resources), 1)
	require.Equal(t, len(resp.RemovedResources), 0)
	ads.ExpectNoResponse()

	s.Addresses.DeleteObject("wl1")
	resp = ads.ExpectResponse()
	require.Equal(t, len(resp.Resources), 0)
	require.Equal(t, len(resp.RemovedResources), 1)
}

func TestXDSPerGateway(t *testing.T) {
	gwA := types.NamespacedName{Namespace: "default", Name: "gw-a"}
	gwB := types.NamespacedName{Namespace: "default", Name: "gw-b"}
	bind := func(gw types.NamespacedName, port uint32) agwir.AgwResource {
		return agwir.AgwResource{
			Gateway:  gw,
			Resource: &api.Resource{Kind: &api.Resource_Bind{Bind: &api.Bind{Key: "shared", Port: port}}},
		}
	}
	connect := func(s Fake, gw types.NamespacedName) *deltaClient {
		role := gw.Namespace + krtxds.KeyDelimiter + gw.Name
		metadata, err := structpb.NewStruct(map[string]any{krtxds.RoleKey: role})
		require.NoError(t, err)
		ads := s.ConnectDeltaADS(krtxds.TargetTypeResourceUrl)
		resp := ads.RequestResponseAck(&discovery.DeltaDiscoveryRequest{
			Node: &core.Node{Id: role, Metadata: metadata},
		})
		require.Equal(t, len(resp.Resources), 1)
		require.Equal(t, resp.Resources[0].Name, "bind/shared")
		return ads
	}

	// Both gateways have a resource of the same name.
	s := NewFakeDiscoveryServerWith(t, nil, []agwir.AgwResource{bind(gwA, 80), bind(gwB, 80)})
	a := connect(s, gwA)
	b := connect(s, gwB)

	s.Resources.UpdateObject(bind(gwA, 81))
	resp := a.ExpectResponse()
	require.Equal(t, len(resp.Resources), 1)
	require.Equal(t, len(resp.RemovedResources), 0)

	s.Resources.DeleteObject("default/gw-a/bind/shared")
	resp = a.ExpectResponse()
	require.Equal(t, len(resp.Resources), 0)
	require.Equal(t, resp.RemovedResources, []string{"bind/shared"})

	// Changes for another gateway are not pushed.
	b.ExpectNoResponse()
}

func TestXDSDisconnect(t *testing.T) {
	t.Run("addresses", func(t *testing.T) {
		stable := syncer.Address{
			Workload: new(syncer.PrecomputeWorkload(model.WorkloadInfo{Workload: &workloadapi.Workload{Uid: "stable"}})),
		}
		s := NewFakeDiscoveryServer(t, testWorkload1, stable)
		ads := s.ConnectDeltaADS(krtxds.TargetTypeAddressUrl)
		initial := ads.RequestResponseAck(nil)
		initialVersions := make(map[string]string, len(initial.Resources))
		for _, resource := range initial.Resources {
			require.Equal(t, resource.Version != "", true)
			initialVersions[resource.Name] = resource.Version
		}
		ads.cleanup()

		wl2 := syncer.Address{
			Workload: new(syncer.PrecomputeWorkload(model.WorkloadInfo{Workload: &workloadapi.Workload{Uid: "wl2", ClusterId: "cluster1"}})),
		}
		s.Addresses.DeleteObject("wl1")
		s.Addresses.UpdateObject(wl2)

		require.Eventually(t, func() bool {
			col := s.Server.Collections[krtxds.TargetTypeAddressUrl].(krtxds.CollectionGenerator).Col
			return col.GetKey("wl2") != nil && col.GetKey("wl1") == nil
		}, time.Second, time.Millisecond)
		ads = s.ConnectDeltaADS(krtxds.TargetTypeAddressUrl)
		ads.Request(&discovery.DeltaDiscoveryRequest{
			ResourceNamesSubscribe:   []string{"*"},
			ResourceNamesUnsubscribe: []string{"*"},
			InitialResourceVersions:  initialVersions,
		})
		resp := ads.ExpectResponse()
		// We should see wl1 deleted and wl2 added, while stable is not resent.
		require.Equal(t, len(resp.Resources), 1)
		require.Equal(t, resp.Resources[0].Name, "wl2")
		require.Equal(t, len(resp.RemovedResources), 1)
		require.Equal(t, resp.RemovedResources[0], "wl1")
	})
	t.Run("resource", func(t *testing.T) {
		bind1 := agwir.AgwResource{
			Resource: &api.Resource{
				Kind: &api.Resource_Bind{Bind: &api.Bind{Key: "bind1"}},
			},
		}
		s := NewFakeDiscoveryServerWith(t, nil, []agwir.AgwResource{bind1})
		ads := s.ConnectDeltaADS(krtxds.TargetTypeResourceUrl)
		ads.RequestResponseAck(nil)
		ads.cleanup()

		bind2 := agwir.AgwResource{
			Resource: &api.Resource{
				Kind: &api.Resource_Bind{Bind: &api.Bind{Key: "bind2"}},
			},
		}
		s.Resources.DeleteObject("bind/bind1")
		s.Resources.UpdateObject(bind2)

		require.Eventually(t, func() bool {
			col := s.Server.Collections[krtxds.TargetTypeResourceUrl].(krtxds.CollectionGenerator).Col
			return col.GetKey("//bind/bind2") != nil && col.GetKey("//bind/bind1") == nil
		}, time.Second, time.Millisecond)
		ads = s.ConnectDeltaADS(krtxds.TargetTypeResourceUrl)
		ads.Request(&discovery.DeltaDiscoveryRequest{
			ResourceNamesSubscribe:   []string{"*"},
			ResourceNamesUnsubscribe: []string{"*"},
			InitialResourceVersions: map[string]string{
				"bind1": "",
			},
		})
		resp := ads.ExpectResponse()
		// We should see wl1 deleted, wl2 added
		require.Equal(t, len(resp.Resources), 1)
		require.Equal(t, len(resp.RemovedResources), 1)
	})
}
