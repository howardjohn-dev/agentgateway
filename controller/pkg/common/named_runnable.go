package common

import "github.com/agentgateway/agentgateway/controller/pkg/manager"

type NamedRunnable interface {
	manager.Runnable
	RunnableName() string
}
