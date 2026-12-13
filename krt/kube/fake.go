package kube

import (
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	metadatafake "k8s.io/client-go/metadata/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/agentgateway/krt/kube/informerfactory"
)

// Use the registered resource names for irregular plurals when seeding the dynamic tracker.
func (reg *Registry) dynamicListKinds() map[schema.GroupVersionResource]string {
	kinds := map[schema.GroupVersionResource]string{}
	for gvk := range reg.Scheme.AllKnownTypes() {
		if kind, ok := strings.CutSuffix(gvk.Kind, "List"); ok && kind != "" {
			kinds[reg.resourceFor(gvk.GroupVersion().WithKind(kind))] = gvk.Kind
		}
	}
	return kinds
}

func (reg *Registry) resourceFor(gvk schema.GroupVersionKind) schema.GroupVersionResource {
	if gvr, ok := reg.GVRFor(gvk); ok {
		return gvr
	}
	gvr, _ := meta.UnsafeGuessKindToResource(gvk)
	return gvr
}

// NewFakeClient seeds the typed and dynamic trackers from the same objects.
// Each tracker subsequently receives its own client's changes.
func NewFakeClient(reg *Registry, objects ...runtime.Object) Client {
	tracker := clienttesting.NewObjectTracker(reg.Scheme, reg.Codecs.UniversalDeserializer())
	dynamic := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), reg.dynamicListKinds())
	for _, obj := range objects {
		gvk := obj.GetObjectKind().GroupVersionKind()
		if gvk.Kind == "" || gvk.Version == "" {
			gvks, _, err := reg.Scheme.ObjectKinds(obj)
			if err != nil {
				panic(err)
			}
			gvk = gvks[0]
		}
		gvr := reg.resourceFor(gvk)
		raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			panic(err)
		}
		u := &unstructured.Unstructured{Object: raw}
		u.SetGroupVersionKind(gvk)
		if err := tracker.Create(gvr, obj, u.GetNamespace()); err != nil {
			panic(err)
		}
		if err := dynamic.Tracker().Create(gvr, u, u.GetNamespace()); err != nil {
			panic(err)
		}
	}
	fake := &clienttesting.Fake{}
	fake.AddReactor("*", "*", clienttesting.ObjectReaction(tracker))
	fake.AddWatchReactor("*", func(action clienttesting.Action) (bool, watch.Interface, error) {
		// The list's resource version lets the tracker replay writes made before the watch started.
		opts := action.(clienttesting.WatchActionImpl).ListOptions
		w, err := tracker.Watch(action.GetResource(), action.GetNamespace(), opts)
		return true, w, err
	})
	return &client{
		registry: reg, clusterID: "fake",
		dynamic:   dynamic,
		metadata:  metadatafake.NewSimpleMetadataClient(metadatafake.NewTestScheme()),
		informers: informerfactory.NewSharedInformerFactory(),
		fake:      fake,
	}
}
