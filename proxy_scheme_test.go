package martian

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/projectdiscovery/martian/v3/mitm"
)

func TestPlainHTTPInsideConnectTunnel(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "plain ok")
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)

	ca, key, err := mitm.NewAuthority("martian.proxy", "Martian Authority", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mc, err := mitm.NewConfig(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy()
	defer p.Close()
	p.SetRoundTripper(&http.Transport{})
	// With MITM on, non-TLS bytes in a tunnel are parsed as HTTP requests.
	p.SetMITM(mc)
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
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	connect, _ := http.NewRequest(http.MethodConnect, "//"+target.Host, nil)
	if err := connect.Write(conn); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, connect)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %v, %v", res, err)
	}

	get, _ := http.NewRequest(http.MethodGet, "/", nil)
	get.Host = target.Host
	if err := get.Write(conn); err != nil {
		t.Fatal(err)
	}
	res, err = http.ReadResponse(br, get)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || string(body) != "plain ok" {
		t.Fatalf("plain HTTP in tunnel = %d %q, want 200 \"plain ok\"", res.StatusCode, body)
	}
}

func TestHTTPSRequestsInsideInterceptedTunnel(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, "tls ok "+r.URL.Path)
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)

	ca, key, err := mitm.NewAuthority("martian.proxy", "Martian Authority", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mc, err := mitm.NewConfig(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy()
	defer p.Close()
	p.SetRoundTripper(&http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}})
	p.SetMITM(mc)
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
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	connect, _ := http.NewRequest(http.MethodConnect, "//"+target.Host, nil)
	if err := connect.Write(conn); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), connect)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %v, %v", res, err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	tlsconn := tls.Client(conn, &tls.Config{ServerName: target.Hostname(), RootCAs: roots})
	defer tlsconn.Close()
	br := bufio.NewReader(tlsconn)

	for _, path := range []string{"/first", "/second"} {
		get, _ := http.NewRequest(http.MethodGet, path, nil)
		get.Host = target.Host
		if err := get.Write(tlsconn); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(br, get)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK || string(body) != "tls ok "+path {
			t.Fatalf("%s through intercepted tunnel = %d %q, want 200 %q", path, res.StatusCode, body, "tls ok "+path)
		}
	}
}
