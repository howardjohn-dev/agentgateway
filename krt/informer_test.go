package krt_test

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/agentgateway/krt"
	"github.com/agentgateway/krt/kube"
)

// Register the same Go type at two unrelated endpoints. Each informer must
// continue reading and writing its own resource after the second registration.
func TestIndependentRegistries(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	first := kube.NewRegistry()
	second := kube.NewRegistry()
	gv := schema.GroupVersion{Group: "example.org", Version: "v1"}
	kube.Register[metav1.PartialObjectMetadata, metav1.PartialObjectMetadataList](first, gv.WithResource("people"))
	kube.Register[metav1.PartialObjectMetadata, metav1.PartialObjectMetadataList](second, gv.WithResource("devices"), kube.ClusterScoped)
	for _, tc := range []struct {
		registry          *kube.Registry
		resource, ns, key string
	}{{first, "people", "team", "team/one"}, {second, "devices", "", "one"}} {
		t.Run(tc.resource, func(t *testing.T) {
			ctx, cancel := context.WithCancel(ctx)
			c := kube.NewFakeClient(tc.registry, &metav1.PartialObjectMetadata{Name: "one", Namespace: tc.ns})
			defer c.Shutdown()
			defer cancel()
			inputs := krt.NewInformer[*metav1.PartialObjectMetadata](c, krt.WithStop(ctx.Done()))
			names := krt.NewCollection(inputs, func(_ krt.HandlerContext, item *metav1.PartialObjectMetadata) *string {
				return new(krt.GetKey(item))
			}, krt.WithStop(ctx.Done()))
			if !c.RunAndWait(ctx.Done()) || !names.WaitUntilSynced(ctx.Done()) || names.GetKey(tc.key) == nil {
				t.Fatalf("missing initial object %s: %v inputs %v", tc.key, names.List(), inputs.List())
			}
			if err := kube.GetWriteClient[*metav1.PartialObjectMetadata](c, "team").Delete(ctx, "one", metav1.DeleteOptions{}); err != nil {
				t.Fatal(err)
			}
			if !kube.WaitForCacheSync("deletion", ctx.Done(), func() bool { return len(names.List()) == 0 }) {
				t.Fatal("deletion did not reach derived collection")
			}
			for _, a := range c.Fake().Actions() {
				if a.GetResource().Resource != tc.resource || a.GetVerb() == "delete" && a.GetNamespace() != tc.ns {
					t.Fatalf("wrong resource or scope for %v", a)
				}
			}
		})
	}
}
