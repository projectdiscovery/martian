package martian

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
)

// serveSOCKS5 is a minimal no-auth SOCKS5 CONNECT server for tests.
func serveSOCKS5(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			buf := make([]byte, 262)
			if _, err := io.ReadFull(c, buf[:2]); err != nil {
				return
			}
			if _, err := io.ReadFull(c, buf[:buf[1]]); err != nil {
				return
			}
			_, _ = c.Write([]byte{5, 0})
			if _, err := io.ReadFull(c, buf[:4]); err != nil {
				return
			}
			var host string
			switch buf[3] {
			case 1:
				_, _ = io.ReadFull(c, buf[:4])
				host = net.IP(buf[:4]).String()
			case 3:
				_, _ = io.ReadFull(c, buf[:1])
				n := int(buf[0])
				_, _ = io.ReadFull(c, buf[:n])
				host = string(buf[:n])
			default:
				return
			}
			_, _ = io.ReadFull(c, buf[:2])
			port := binary.BigEndian.Uint16(buf[:2])
			target, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
			if err != nil {
				_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
				return
			}
			defer target.Close()
			_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			go func() { _, _ = io.Copy(target, c) }()
			_, _ = io.Copy(c, target)
		}(c)
	}
}

// serveEchoOnce echoes four bytes and closes, so tunnels end without
// relying on half-close propagation.
func serveEchoOnce(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			buf := make([]byte, 4)
			if _, err := io.ReadFull(c, buf); err == nil {
				_, _ = c.Write(buf)
			}
		}()
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestConnectThroughSOCKS5DownstreamProxy(t *testing.T) {
	echo := listen(t)
	go serveEchoOnce(echo)
	socks := listen(t)
	go serveSOCKS5(socks)

	p := NewProxy()
	defer p.Close()
	var dials atomic.Int32
	p.SetDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	})
	p.SetDownstreamProxy(&url.URL{Scheme: "socks5", Host: socks.Addr().String()})
	pl := listen(t)
	go func() { _ = p.Serve(pl) }()

	conn, err := net.Dial("tcp", pl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req, _ := http.NewRequest(http.MethodConnect, "//"+echo.Addr().String(), nil)
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "ping" {
		t.Fatalf("tunnel echo = %q, %v", got, err)
	}
	if dials.Load() == 0 {
		t.Error("SOCKS5 tunnel bypassed the configured dialer")
	}
}

func TestConnectThroughHTTPDownstreamProxySendsCredentials(t *testing.T) {
	downstream := listen(t)
	gotAuth := make(chan string, 1)
	go func() {
		c, err := downstream.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		gotAuth <- r.Header.Get("Proxy-Authorization")
		_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
	}()

	p := NewProxy()
	defer p.Close()
	p.SetDownstreamProxy(&url.URL{Scheme: "http", User: url.UserPassword("user", "p@ss"), Host: downstream.Addr().String()})
	pl := listen(t)
	go func() { _ = p.Serve(pl) }()

	conn, err := net.Dial("tcp", pl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req, _ := http.NewRequest(http.MethodConnect, "//example.com:443", nil)
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Basic dXNlcjpwQHNz"; <-gotAuth != want {
		t.Errorf("downstream did not receive Proxy-Authorization %q", want)
	}
	if res.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("status = %d, want the downstream proxy's 407", res.StatusCode)
	}
}
