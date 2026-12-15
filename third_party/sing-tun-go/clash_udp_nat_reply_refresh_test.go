package tun

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)


type replyRefreshWriter struct{}

func (replyRefreshWriter) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	buffer.Release()
	return nil
}

func (replyRefreshWriter) WritePacketBatch(buffers []*buf.Buffer, _ []M.Socksaddr) error {
	buf.ReleaseMulti(buffers)
	return nil
}

type replyRefreshHandler struct {
	conns chan N.PacketConn
}

func (h replyRefreshHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.conns <- conn
}

func replyRefreshSession(t *testing.T) (*UDPNat, *UDPNatConn, udpNatSessionKey, M.Socksaddr) {
	t.Helper()
	handler := replyRefreshHandler{conns: make(chan N.PacketConn, 1)}
	nat := NewUDPNat(UDPNatOptions{
		Handler: handler,
		Prepare: func(M.Socksaddr, M.Socksaddr, any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			return true, context.Background(), replyRefreshWriter{}, nil
		},
		Timeout: time.Minute,
	})
	if err := nat.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nat.Close() })
	source := M.ParseSocksaddr("198.18.0.2:50000")
	destination := M.ParseSocksaddr("203.0.113.7:4500")
	nat.NewPacket([][]byte{[]byte("ask")}, source, destination, nil)
	var conn N.PacketConn
	select {
	case conn = <-handler.conns:
	case <-time.After(5 * time.Second):
		t.Fatal("the session was never handed to the handler")
	}
	natConn, ok := conn.(*UDPNatConn)
	if !ok {
		t.Fatalf("the handler got %T, not the session", conn)
	}
	return nat, natConn, nat.sessionKey(source, destination), destination
}

func replyRefreshLifetime(t *testing.T, nat *UDPNat, key udpNatSessionKey) time.Time {
	t.Helper()
	_, lifetime, ok := nat.cache.PeekWithLifetime(key)
	if !ok {
		t.Fatal("the session is gone")
	}
	return lifetime
}

func TestAReplyWrittenBackRenewsTheUDPSession(t *testing.T) {
	nat, conn, key, peer := replyRefreshSession(t)
	before := replyRefreshLifetime(t, nat, key)
	time.Sleep(30 * time.Millisecond)

	if err := conn.WritePacket(buf.As([]byte("answer")), peer); err != nil {
		t.Fatal(err)
	}
	if after := replyRefreshLifetime(t, nat, key); !after.After(before) {
		t.Fatalf("a reply left the session ending at %v, as before it (%v)", after, before)
	}
}

func TestABatchOfRepliesWrittenBackRenewsTheUDPSession(t *testing.T) {
	nat, conn, key, peer := replyRefreshSession(t)
	writer, created := conn.CreatePacketBatchWriter()
	if !created {
		t.Fatal("the session has no batch writer")
	}
	before := replyRefreshLifetime(t, nat, key)
	time.Sleep(30 * time.Millisecond)

	replies := []*buf.Buffer{buf.As([]byte("one")), buf.As([]byte("two"))}
	if err := writer.WritePacketBatch(replies, []M.Socksaddr{peer, peer}); err != nil {
		t.Fatal(err)
	}
	if after := replyRefreshLifetime(t, nat, key); !after.After(before) {
		t.Fatalf("a batch of replies left the session ending at %v, as before it (%v)", after, before)
	}
}
