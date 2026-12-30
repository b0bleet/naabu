package scan

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// contextConnector is checked at runtime for the other tests to not depend on it
type contextConnector interface {
	ConnectPortContext(ctx context.Context, host, payload string, p *port.Port, timeout time.Duration) (bool, error)
}

// newContextConnector returns a scanner, that connects through a proxy unless it's empty
func newContextConnector(t *testing.T, proxy string) contextConnector {
	t.Helper()

	scanner, err := NewScanner(&Options{ScanType: "c", Proxy: proxy, Timeout: 5 * time.Second})
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, scanner.IPRanger.Hosts.Close())
		assert.NoError(t, scanner.Close())
	})

	connector, ok := any(scanner).(contextConnector)
	require.True(t, ok, "the connections can't be cancelled")
	return connector
}

// listenConns listens on 127.0.0.1 until the end of the test. The connections are sent to
// the returned channel and never replied to.
func listenConns(t *testing.T) (*net.TCPAddr, <-chan net.Conn) {
	t.Helper()

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)

	conns := make(chan net.Conn, 10)
	go func() {
		defer close(conns)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conns <- conn
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		for conn := range conns {
			_ = conn.Close()
		}
	})
	return listener.Addr().(*net.TCPAddr), conns
}

func TestConnectPortContext(t *testing.T) {
	const timeout = 5 * time.Second

	t.Run("open", func(t *testing.T) {
		addr, _ := listenConns(t)
		connector := newContextConnector(t, "")

		open, err := connector.ConnectPortContext(context.Background(), addr.IP.String(), "",
			&port.Port{Port: addr.Port, Protocol: protocol.TCP}, timeout)
		assert.NoError(t, err)
		assert.True(t, open)
	})

	t.Run("already cancelled", func(t *testing.T) {
		addr, conns := listenConns(t)
		connector := newContextConnector(t, "")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		open, err := connector.ConnectPortContext(ctx, addr.IP.String(), "",
			&port.Port{Port: addr.Port, Protocol: protocol.TCP}, timeout)
		assert.ErrorIs(t, err, context.Canceled)
		assert.False(t, open)
		select {
		case conn := <-conns:
			_ = conn.Close()
			assert.Fail(t, "it connected despite being cancelled")
		case <-time.After(100 * time.Millisecond):
		}
	})

	// the proxy accepted the connection, but it will never tell whether the port is open
	t.Run("cancelled while connecting", func(t *testing.T) {
		addr, conns := listenConns(t)
		connector := newContextConnector(t, addr.String())
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		type outcome struct {
			open bool
			err  error
		}
		done := make(chan outcome, 1)
		go func() {
			open, err := connector.ConnectPortContext(ctx, "127.0.0.1", "",
				&port.Port{Port: 80, Protocol: protocol.TCP}, timeout)
			done <- outcome{open: open, err: err}
		}()

		select {
		case conn := <-conns:
			defer func() { _ = conn.Close() }()
		case got := <-done:
			require.FailNowf(t, "not connecting", "returned %+v without reaching the proxy", got)
		case <-time.After(10 * time.Second):
			require.FailNow(t, "nothing connected to the proxy")
		}

		cancel()
		select {
		case got := <-done:
			assert.ErrorIs(t, got.err, context.Canceled)
			assert.False(t, got.open)
		case <-time.After(time.Second):
			assert.Fail(t, "it did not give up promptly")
		}
	})
}
