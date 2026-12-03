package martian

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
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
	done := make(chan struct{})
	defer close(done)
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
		// Keep the connection alive, as a real proxy would.
		<-done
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
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Basic dXNlcjpwQHNz"; <-gotAuth != want {
		t.Errorf("downstream did not receive Proxy-Authorization %q", want)
	}
	if res.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("status = %d, want the downstream proxy's 407", res.StatusCode)
	}
	// A refused CONNECT must not turn into a tunnel to the downstream.
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Errorf("after refused CONNECT: got %v, want connection closed", err)
	}
}

// serveConnectEcho accepts one CONNECT, checks its credentials, replies 200
// without Content-Length and echoes four bytes through the tunnel.
func serveConnectEcho(l net.Listener, gotAuth chan<- string) {
	c, err := l.Accept()
	if err != nil {
		return
	}
	defer c.Close()
	br := bufio.NewReader(c)
	r, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	gotAuth <- r.Header.Get("Proxy-Authorization")
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err == nil {
		_, _ = c.Write(buf)
	}
}

func connectAndPing(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req, _ := http.NewRequest(http.MethodConnect, "//example.com:443", nil)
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
}

func TestConnectThroughHTTPDownstreamProxyTunnels(t *testing.T) {
	downstream := listen(t)
	gotAuth := make(chan string, 1)
	go serveConnectEcho(downstream, gotAuth)

	p := NewProxy()
	defer p.Close()
	var sawRequest atomic.Bool
	p.SetResponseModifier(ResponseModifierFunc(func(res *http.Response) error {
		// Modifiers such as the Via modifier rely on the client's request
		// and its context.
		if res.Request != nil && NewContext(res.Request) != nil {
			sawRequest.Store(true)
		}
		return nil
	}))
	p.SetDownstreamProxy(&url.URL{Scheme: "http", Host: downstream.Addr().String()})
	pl := listen(t)
	go func() { _ = p.Serve(pl) }()

	connectAndPing(t, pl.Addr().String())
	if got := <-gotAuth; got != "" {
		t.Errorf("Proxy-Authorization = %q, want none", got)
	}
	if !sawRequest.Load() {
		t.Error("response modifier did not get the client's CONNECT request")
	}
}

func TestConnectThroughHTTPSDownstreamProxy(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	downstream := tls.NewListener(listen(t), srv.TLS)
	gotAuth := make(chan string, 1)
	go serveConnectEcho(downstream, gotAuth)

	p := NewProxy()
	defer p.Close()
	p.SetRoundTripper(&http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}})
	p.SetDownstreamProxy(&url.URL{Scheme: "https", User: url.UserPassword("user", "p@ss"), Host: downstream.Addr().String()})
	pl := listen(t)
	go func() { _ = p.Serve(pl) }()

	connectAndPing(t, pl.Addr().String())
	if want := "Basic dXNlcjpwQHNz"; <-gotAuth != want {
		t.Errorf("downstream did not receive Proxy-Authorization %q", want)
	}
}

func TestConnectThroughUnsupportedDownstreamProxyScheme(t *testing.T) {
	p := NewProxy()
	defer p.Close()
	p.SetDownstreamProxy(&url.URL{Scheme: "ftp", Host: "127.0.0.1:1"})
	pl := listen(t)
	go func() { _ = p.Serve(pl) }()

	conn, err := net.Dial("tcp", pl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req, _ := http.NewRequest(http.MethodConnect, "//example.com:443", nil)
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", res.StatusCode)
	}
}
