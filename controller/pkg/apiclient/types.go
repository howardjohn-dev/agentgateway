package apiclient

import (
	"context"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
)

// ServesResource reports whether the cluster serves the given API resource.
func ServesResource(client interface{ RawRESTClient() rest.Interface }, gvr schema.GroupVersionResource) (bool, error) {
	gv := gvr.GroupVersion()
	rc := client.RawRESTClient()
	if rc == nil {
		// Fake clients serve every resource in the local scheme.
		for kind := range Registry.Scheme.KnownTypes(gv) {
			if resource, ok := Registry.GVRFor(gv.WithKind(kind)); ok && resource == gvr {
				return true, nil
			}
		}
		return false, nil
	}
	path := "/apis/" + gv.String()
	if gv.Group == "" {
		path = "/api/" + gv.Version
	}
	var resources metav1.APIResourceList
	err := rc.Get().AbsPath(path).Do(context.Background()).Into(&resources)
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(resources.APIResources, func(r metav1.APIResource) bool { return r.Name == gvr.Resource }), nil
}
