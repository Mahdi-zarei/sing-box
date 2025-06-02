package clientpool

import (
	"context"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

type Client interface {
	SetKeepIdleConnections(keep bool)
	CloseIdleConnections()
}

type Options[T Client] struct {
	Logger   logger.ContextLogger
	Create   func() (T, error)
	IdleTime func(T) time.Duration
	Close    func(T, error) error
}

// Pool keeps one upstream client per inbound source IP and drops clients idle for C.ClientIdleTimeout.
type Pool[T Client] struct {
	options Options[T]
	access  sync.RWMutex
	clients map[string]T
	keepSet bool
	keep    bool
}

func New[T Client](options Options[T], initial T) *Pool[T] {
	return &Pool[T]{
		options: options,
		clients: map[string]T{"": initial},
	}
}

func (p *Pool[T]) Get(ctx context.Context) (T, error) {
	var key string
	if metadata := adapter.ContextFrom(ctx); metadata != nil {
		key = metadata.Source.IPAddr().String()
	}
	p.access.RLock()
	client, loaded := p.clients[key]
	p.access.RUnlock()
	if loaded {
		return client, nil
	}
	p.access.Lock()
	defer p.access.Unlock()
	client, loaded = p.clients[key]
	if loaded {
		return client, nil
	}
	client, err := p.options.Create()
	if err != nil {
		return client, err
	}
	if p.keepSet {
		client.SetKeepIdleConnections(p.keep)
	}
	p.clients[key] = client
	return client, nil
}

func (p *Pool[T]) Start(ctx context.Context) {
	go p.watch(ctx)
}

func (p *Pool[T]) watch(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.access.Lock()
			p.closeLocked(false, E.New("client idle limit reached"))
			p.access.Unlock()
		}
	}
}

func (p *Pool[T]) closeLocked(force bool, err error) {
	for key, client := range p.clients {
		if force || p.options.IdleTime(client) >= C.ClientIdleTimeout {
			_ = p.options.Close(client, err)
			delete(p.clients, key)
			p.options.Logger.Info("closed client for ", key, ": ", err)
		}
	}
}

func (p *Pool[T]) CloseAll(err error) {
	p.access.Lock()
	defer p.access.Unlock()
	p.closeLocked(true, err)
}

func (p *Pool[T]) SetKeepIdleConnections(keep bool) {
	p.access.Lock()
	defer p.access.Unlock()
	p.keepSet = true
	p.keep = keep
	for _, client := range p.clients {
		client.SetKeepIdleConnections(keep)
	}
}

func (p *Pool[T]) CloseIdleConnections() {
	p.access.RLock()
	defer p.access.RUnlock()
	for _, client := range p.clients {
		client.CloseIdleConnections()
	}
}
