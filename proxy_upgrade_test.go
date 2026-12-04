package martian

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/martian/v3/mitm"
	"golang.org/x/net/http/httpguts"
)

// upgradeEchoHandler answers an upgrade with 101 and then echoes every byte.
func upgradeEchoHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Real servers require both headers, as RFC 6455 section 4.2.1 does.
		if r.Header.Get("Upgrade") != "websocket" || !httpguts.HeaderValuesContainsToken(r.Header["Connection"], "upgrade") {
			http.Error(w, "not an upgrade request", http.StatusBadRequest)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(conn, brw)
	})
}

// assertUpgradeEcho sends an upgrade request on conn and checks that the 101
// arrives and that bytes are relayed both ways afterwards.
func assertUpgradeEcho(t *testing.T, conn net.Conn, target, host string) {
	t.Helper()
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", target, host)
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("reading upgrade response: %v", err)
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", res.StatusCode)
	}
	for _, msg := range []string{"ping", "second message"} {
		if _, err := io.WriteString(conn, msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(br, got); err != nil {
			t.Fatalf("reading echo of %q: %v", msg, err)
		}
		if string(got) != msg {
			t.Fatalf("echo = %q, want %q", got, msg)
		}
	}
}

func startUpgradeProxy(t *testing.T, configure func(*Proxy)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy()
	t.Cleanup(p.Close)
	p.Miscellaneous.SetH1ConnectionHeader = true
	configure(p)
	go func() { _ = p.Serve(l) }()
	return l.Addr().String()
}

func TestUpgradeIsRelayedBothWays(t *testing.T) {
	upstream := httptest.NewServer(upgradeEchoHandler())
	defer upstream.Close()

	modified := make(chan int, 1)
	addr := startUpgradeProxy(t, func(p *Proxy) {
		p.SetResponseModifier(responseModifierFunc(func(res *http.Response) error {
			modified <- res.StatusCode
			return nil
		}))
	})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	assertUpgradeEcho(t, conn, upstream.URL+"/ws", upstream.Listener.Addr().String())
	if got := <-modified; got != http.StatusSwitchingProtocols {
		t.Fatalf("response modifier saw %d", got)
	}
}

func TestUpgradeIsRelayedThroughMITM(t *testing.T) {
	upstream := httptest.NewTLSServer(upgradeEchoHandler())
	defer upstream.Close()

	ca, priv, err := mitm.NewAuthority("martian.proxy", "Martian Authority", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mc, err := mitm.NewConfig(ca, priv)
	if err != nil {
		t.Fatal(err)
	}
	addr := startUpgradeProxy(t, func(p *Proxy) {
		p.SetMITM(mc)
		p.SetRoundTripper(&http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}})
	})
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))

	host := upstream.Listener.Addr().String()
	fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	res, err := http.ReadResponse(bufio.NewReader(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", res.StatusCode)
	}
	assertUpgradeEcho(t, tls.Client(raw, &tls.Config{InsecureSkipVerify: true}), "/ws", host)
}

type responseModifierFunc func(*http.Response) error

func (f responseModifierFunc) ModifyResponse(res *http.Response) error { return f(res) }
