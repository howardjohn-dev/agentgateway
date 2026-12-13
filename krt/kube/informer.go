package kube

import (
	"context"
	"reflect"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"

	"github.com/agentgateway/krt/kube/informerfactory"
	"github.com/agentgateway/krt/kube/kubetypes"
)

type listWatcher[L runtime.Object] interface {
	List(context.Context, metav1.ListOptions) (L, error)
	Watch(context.Context, metav1.ListOptions) (watch.Interface, error)
}

func newListWatch[L runtime.Object](c ClientGetter, opts kubetypes.InformerOptions, client listWatcher[L]) cache.ListerWatcher {
	return cache.ToListWatcherWithWatchListSemantics(&cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			o.FieldSelector = opts.FieldSelector
			o.LabelSelector = opts.LabelSelector
			return client.List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			o.FieldSelector = opts.FieldSelector
			o.LabelSelector = opts.LabelSelector
			return client.Watch(ctx, o)
		},
	}, c)
}

func GetInformerFiltered[T runtime.Object](c ClientGetter, opts kubetypes.InformerOptions, r schema.GroupVersionResource) informerfactory.StartableInformer {
	if opts.InformerType == kubetypes.StandardInformer {
		registered, _ := c.Registry().ResourceFor(reflect.TypeFor[T]())
		if r != registered {
			panic("wrong informer resource: " + r.String())
		}
	}
	return GetInformerFilteredFromGVR(c, opts, r)
}

func GetInformerFilteredFromGVR(c ClientGetter, opts kubetypes.InformerOptions, r schema.GroupVersionResource) informerfactory.StartableInformer {
	return c.Informers().InformerFor(r, opts, func() cache.SharedIndexInformer {
		var obj runtime.Object
		var lw cache.ListerWatcher
		switch opts.InformerType {
		case kubetypes.DynamicInformer:
			obj = &unstructured.Unstructured{}
			lw = newListWatch(c, opts, c.Dynamic().Resource(r).Namespace(opts.Namespace))
		case kubetypes.MetadataInformer:
			obj = &metav1.PartialObjectMetadata{}
			lw = newListWatch(c, opts, c.Metadata().Resource(r).Namespace(opts.Namespace))
		default:
			res, ok := c.Registry().resources[r]
			if !ok {
				panic("unregistered informer resource: " + r.String())
			}
			var err error
			obj, err = c.Registry().Scheme.New(res.kind)
			if err != nil {
				panic(err)
			}
			lw = res.listWatch(c, opts)
		}
		inf := cache.NewSharedIndexInformerWithOptions(lw, obj, cache.SharedIndexInformerOptions{
			Indexers:          cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
			ObjectDescription: r.String(),
		})
		transform := opts.ObjectTransform
		if transform == nil {
			transform = func(obj any) (any, error) {
				if o, ok := obj.(metav1.Object); ok {
					o.SetManagedFields(nil)
				}
				return obj, nil
			}
		}
		if err := inf.SetTransform(transform); err != nil {
			panic(err)
		}
		return inf
	})
}
