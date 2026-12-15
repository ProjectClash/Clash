package dns

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/miekg/dns"
)

type oldPathClient struct {
	calls   atomic.Int64
	release chan struct{}
	onReset func()
}

func (c *oldPathClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	if c.calls.Add(1) == 1 {
		select {
		case <-c.release:
			return nil, context.Canceled
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	reply := new(D.Msg)
	reply.SetReply(m)
	reply.Answer = append(reply.Answer, &D.A{
		Hdr: D.RR_Header{Name: m.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60},
		A:   netip.MustParseAddr("198.51.100.7").AsSlice(),
	})
	return reply, nil
}

func (c *oldPathClient) Address() string { return "old-path" }

func (c *oldPathClient) ResetConnection() {
	if c.onReset != nil {
		c.onReset()
	}
}

func lookUpOnTheOldPath(t *testing.T, r *Resolver, client *oldPathClient, question *D.Msg) {
	t.Helper()
	before := client.calls.Load()
	go func() { _, _ = r.ExchangeContext(context.Background(), question) }()
	deadline := time.Now().Add(2 * time.Second)
	for client.calls.Load() == before && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if client.calls.Load() == before {
		t.Fatal("the lookup never reached the client; this test would prove nothing")
	}
}

func answeredNow(t *testing.T, r *Resolver, question *D.Msg) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	msg, err := r.ExchangeContext(ctx, question)
	if err != nil || msg == nil || len(msg.Answer) == 0 {
		t.Fatalf("asked after the reset: %v, %v -- the question joined the lookup made on the "+
			"network before it, which nothing answers until it times out (#3533)", msg, err)
	}
}

func newOldPathResolver() (*Resolver, *oldPathClient) {
	client := &oldPathClient{release: make(chan struct{})}
	return &Resolver{main: []dnsClient{client}, cache: Config{}.newCache()}, client
}

func question(name string) *D.Msg {
	m := new(D.Msg)
	m.SetQuestion(name, D.TypeA)
	return m
}

func TestAQuestionAfterANetworkChangeDoesNotWaitOnALookupFromBeforeIt(t *testing.T) {
	r, client := newOldPathResolver()
	defer close(client.release)
	q := question("before.example.com.")
	lookUpOnTheOldPath(t, r, client, q)
	r.ResetConnection()
	answeredNow(t, r, q)
}

func TestAQuestionAfterANetworkChangeDoesNotWaitOnALookupMadeDuringIt(t *testing.T) {
	r, client := newOldPathResolver()
	defer close(client.release)
	q := question("during.example.com.")
	client.onReset = func() {
		client.onReset = nil
		lookUpOnTheOldPath(t, r, client, q)
	}
	r.ResetConnection()
	answeredNow(t, r, q)
}

func TestEveryResolverForgetsItsLookupsOnANetworkChange(t *testing.T) {
	main, mainClient := newOldPathResolver()
	proxy, proxyClient := newOldPathResolver()
	direct, directClient := newOldPathResolver()
	defer close(mainClient.release)
	defer close(proxyClient.release)
	defer close(directClient.release)
	q := question("each.example.com.")
	lookUpOnTheOldPath(t, main, mainClient, q)
	lookUpOnTheOldPath(t, proxy, proxyClient, q)
	lookUpOnTheOldPath(t, direct, directClient, q)
	Resolvers{Resolver: main, ProxyResolver: proxy, DirectResolver: direct}.ResetConnection()
	answeredNow(t, main, q)
	answeredNow(t, proxy, q)
	answeredNow(t, direct, q)
}
