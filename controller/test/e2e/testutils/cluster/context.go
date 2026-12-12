//go:build e2e

package cluster

import (
	"context"
	"fmt"
	"os"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/agentgateway/agentgateway/controller/test"
)

// Context contains the clients and metadata for a Kubernetes cluster.
type Context struct {
	Name             string
	KubeContext      string
	ControllerClient client.Client
	Kube             kubernetes.Interface
}

func (c *Context) RawRESTClient() rest.Interface {
	return c.Kube.Discovery().RESTClient()
}

func (c *Context) PodLogs(ctx context.Context, name, namespace, container string) (string, error) {
	data, err := c.Kube.CoreV1().Pods(namespace).GetLogs(name, &corev1.PodLogOptions{Container: container}).DoRaw(ctx)
	return string(data), err
}

func (c *Context) ApplyYAMLFiles(ctx context.Context, files ...string) error {
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if err := c.ApplyYAML(ctx, string(data)); err != nil {
			return fmt.Errorf("apply %s: %w", file, err)
		}
	}
	return nil
}

func (c *Context) ApplyYAML(ctx context.Context, contents ...string) error {
	return c.forEachResource(contents, func(obj *unstructured.Unstructured) error {
		return c.ControllerClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(obj), client.FieldOwner("agentgateway-ci"), client.ForceOwnership)
	})
}

func (c *Context) DeleteYAML(ctx context.Context, contents ...string) error {
	return c.forEachResource(contents, func(obj *unstructured.Unstructured) error {
		// Test namespaces are shared and cleaned up separately.
		if obj.GetKind() == "Namespace" {
			return nil
		}
		return client.IgnoreNotFound(c.ControllerClient.Delete(ctx, obj))
	})
}

func (c *Context) forEachResource(contents []string, visit func(*unstructured.Unstructured) error) error {
	for _, data := range contents {
		for _, doc := range test.SplitYAML(data) {
			obj := &unstructured.Unstructured{}
			if err := yaml.Unmarshal([]byte(doc), &obj.Object); err != nil {
				return err
			}
			if len(obj.Object) == 0 {
				continue
			}
			if obj.GetNamespace() == "" {
				namespaced, err := c.ControllerClient.IsObjectNamespaced(obj)
				if err != nil {
					return err
				}
				if namespaced {
					obj.SetNamespace(corev1.NamespaceDefault)
				}
			}
			if err := visit(obj); err != nil {
				return fmt.Errorf("%s %s: %w", obj.GetKind(), client.ObjectKeyFromObject(obj), err)
			}
		}
	}
	return nil
}
