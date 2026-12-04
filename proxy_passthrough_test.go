package martian

import (
	"bufio"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestTLSPassthroughFuncWithoutMITMTunnels(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		c, err := target.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()

	p := NewProxy()
	defer p.Close()
	// No MITM config: a passthrough callback must not turn interception on.
	p.TLSPassthroughFunc = func(*http.Request) bool { return false }
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Serve(l) }()

	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req, _ := http.NewRequest(http.MethodConnect, "//"+target.Addr().String(), nil)
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	// Send a TLS-looking first byte; with the bug this reaches p.mitm (nil).
	_, _ = conn.Write([]byte{0x16, 0x03, 0x01})
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	_, _ = conn.Read(buf)
}
