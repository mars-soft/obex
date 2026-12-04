package connectors

import (
	"context"
	"fmt"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

type SwapRequest struct {
	Asset       inventory.Asset
	TargetAlg   string
	NewKeyID    string
	DryRun      bool
	Immediate   bool
	GracePeriod time.Duration
}

type PhaseResult struct {
	Detail   string
	Material map[string]string
}

type Connector interface {
	Name() string
	Stage(ctx context.Context, req SwapRequest) (PhaseResult, error)
	Promote(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error)
	Verify(ctx context.Context, req SwapRequest, staged PhaseResult) error
	Retire(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error)
	Rollback(ctx context.Context, req SwapRequest, staged PhaseResult) error
}

type Registry struct {
	items map[string]Connector
}

func NewDefaultRegistry() *Registry {
	r := &Registry{items: map[string]Connector{}}
	r.Register(&KeyringFileConnector{})
	r.Register(&OnePasswordConnector{})
	r.Register(&DopplerConnector{})
	r.Register(&SSHHostConnector{})
	r.Register(&WireGuardConnector{})
	r.Register(&CloudflareConnector{})
	r.Register(&FlyConnector{})
	r.Register(&GitHubConnector{})
	r.Register(&HetznerConnector{})
	r.Register(&NeonConnector{})
	r.Register(&StripeConnector{})
	r.Register(&GCloudConnector{})
	r.Register(&AWSConnector{})
	return r
}

func (r *Registry) Register(c Connector) {
	r.items[c.Name()] = c
}

func (r *Registry) Get(name string) (Connector, error) {
	c, ok := r.items[name]
	if !ok {
		return nil, fmt.Errorf("obex: unknown connector %q", name)
	}
	return c, nil
}
