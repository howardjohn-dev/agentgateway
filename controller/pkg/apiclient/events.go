package apiclient

import (
	"context"

	"github.com/agentgateway/krt/kube"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// EventSink routes writes from a shared event broadcaster to each event's namespace.
type EventSink struct {
	Client kube.ClientGetter
}

func (s EventSink) Create(event *corev1.Event) (*corev1.Event, error) {
	events := kube.GetWriteClient[*corev1.Event](s.Client, event.Namespace)
	return events.Create(context.Background(), event, metav1.CreateOptions{})
}

func (s EventSink) Update(event *corev1.Event) (*corev1.Event, error) {
	events := kube.GetWriteClient[*corev1.Event](s.Client, event.Namespace)
	return events.Update(context.Background(), event, metav1.UpdateOptions{})
}

func (s EventSink) Patch(event *corev1.Event, data []byte) (*corev1.Event, error) {
	events := kube.GetWriteClient[*corev1.Event](s.Client, event.Namespace)
	return events.Patch(context.Background(), event.Name, types.StrategicMergePatchType, data, metav1.PatchOptions{})
}
