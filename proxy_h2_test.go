package martian_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/martian/v3"
	h2testing "github.com/projectdiscovery/martian/v3/h2/testing"
	tspb "github.com/projectdiscovery/martian/v3/h2/testservice"
	"github.com/projectdiscovery/martian/v3/mitm"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

// recorder lists the requests it sees and tags every response.
type recorder struct {
	mu    sync.Mutex
	paths []string
}

func (r *recorder) ModifyRequest(req *http.Request) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.paths = append(r.paths, req.Method+" "+req.Proto+" "+req.URL.String())
	return nil
}

func (r *recorder) ModifyResponse(res *http.Response) error {
	res.Header.Set("X-Martian", "seen")
	return nil
}

func (r *recorder) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.paths...)
}

func TestInterceptHTTP2GRPC(t *testing.T) {
	server := grpc.NewServer(grpc.Creds(credentials.NewServerTLSFromCert(h2testing.Localhost)))
	tspb.RegisterTestServiceServer(server, &h2testing.Server{})
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(lis) }()
	defer server.Stop()

	// The test certificates are issued for the hostname, which need not resolve.
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	target := fmt.Sprintf("%s:%d", hostname, lis.Addr().(*net.TCPAddr).Port)

	p := martian.NewProxy()
	defer p.Close()
	mc, err := mitm.NewConfig(h2testing.CA, h2testing.CAKey)
	if err != nil {
		t.Fatal(err)
	}
	p.SetMITM(mc)
	p.SetRoundTripper(&http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: h2testing.RootCAs},
		ForceAttemptHTTP2: true,
	})
	p.SetDialContext(func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, lis.Addr().String())
	})
	rec := &recorder{}
	p.SetRequestModifier(rec)
	p.SetResponseModifier(rec)
	p.Miscellaneous.InterceptHTTP2 = true

	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Serve(pl) }()

	conn, err := grpc.NewClient("passthrough:///"+target,
		grpc.WithTransportCredentials(h2testing.ClientTLS),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return dialConnect(ctx, pl.Addr().String(), addr)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := tspb.NewTestServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var header metadata.MD
	echo, err := client.Echo(ctx, &tspb.EchoRequest{Payload: "hello"}, grpc.Header(&header))
	if err != nil {
		t.Fatalf("Echo: %v", err)
	}
	if echo.GetPayload() != "hello" {
		t.Fatalf("Echo payload = %q, want hello", echo.GetPayload())
	}
	if got := header.Get("x-martian"); len(got) != 1 || got[0] != "seen" {
		t.Fatalf("x-martian header = %v, want the response modifier's value", got)
	}

	sum, err := client.Sum(ctx, &tspb.SumRequest{Values: []int32{1, 2, 3}})
	if err != nil {
		t.Fatalf("Sum: %v", err)
	}
	if sum.GetValue() != 6 {
		t.Fatalf("Sum = %d, want 6", sum.GetValue())
	}

	stream, err := client.DoubleEcho(ctx)
	if err != nil {
		t.Fatalf("DoubleEcho: %v", err)
	}
	for _, msg := range []string{"one", "two"} {
		if err := stream.Send(&tspb.EchoRequest{Payload: msg}); err != nil {
			t.Fatal(err)
		}
		// Replies arrive while the request body is still open.
		for i := 0; i < 2; i++ {
			res, err := stream.Recv()
			if err != nil {
				t.Fatalf("DoubleEcho Recv: %v", err)
			}
			if res.GetPayload() != msg {
				t.Fatalf("DoubleEcho payload = %q, want %q", res.GetPayload(), msg)
			}
		}
	}
	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != io.EOF {
		t.Fatalf("DoubleEcho end = %v, want io.EOF", err)
	}

	want := []string{
		"CONNECT HTTP/1.1 https://" + target,
		"POST HTTP/2.0 https://" + target + "/test_service.TestService/Echo",
		"POST HTTP/2.0 https://" + target + "/test_service.TestService/Sum",
		"POST HTTP/2.0 https://" + target + "/test_service.TestService/DoubleEcho",
	}
	got := rec.seen()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("requests seen by the modifier:\n got %q\nwant %q", got, want)
	}
}

// dialConnect opens a tunnel to addr through the proxy at proxyAddr.
func dialConnect(ctx context.Context, proxyAddr, addr string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("CONNECT status %d", res.StatusCode)
	}
	if br.Buffered() > 0 {
		conn.Close()
		return nil, fmt.Errorf("unexpected bytes after CONNECT response")
	}
	return conn, nil
}

func TestInterceptHTTP2(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Trailer")
		w.Header().Set("Keep-Alive", "timeout=5")
		w.Header().Set("X-Session", r.Header.Get("X-Session"))
		_, _ = io.WriteString(w, "body")
		w.Header().Set("X-Trailer", "done")
	}))
	defer upstream.Close()

	p := martian.NewProxy()
	defer p.Close()
	mc, err := mitm.NewConfig(h2testing.CA, h2testing.CAKey)
	if err != nil {
		t.Fatal(err)
	}
	p.SetMITM(mc)
	p.SetRoundTripper(&http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}})
	p.Miscellaneous.InterceptHTTP2 = true

	var connects atomic.Int32
	p.SetRequestModifier(martian.RequestModifierFunc(func(req *http.Request) error {
		session := martian.NewContext(req).Session()
		if req.Method == http.MethodConnect {
			connects.Add(1)
			session.Set("user", "alice")
			return nil
		}
		user, _ := session.Get("user")
		req.Header.Set("X-Session", fmt.Sprint(user))
		if req.URL.Path != "/hijack" {
			return nil
		}
		conn, brw, err := session.Hijack()
		if err != nil {
			return err
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\nProxy-Authenticate: Basic\r\nContent-Length: 6\r\n\r\ndenied")
		return brw.Flush()
	}))

	// Go's transport drops Connection from upstream responses, but modifiers
	// may set it, as proxify does on redirects.
	p.SetResponseModifier(martian.ResponseModifierFunc(func(res *http.Response) error {
		res.Header.Set("Connection", "close, X-Hop")
		res.Header.Set("X-Hop", "1")
		return nil
	}))

	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Serve(pl) }()

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: pl.Addr().String()}),
			TLSClientConfig:   &tls.Config{RootCAs: h2testing.RootCAs},
			ForceAttemptHTTP2: true,
		},
	}
	defer client.CloseIdleConnections()
	get := func(path string) (*http.Response, string) {
		t.Helper()
		res, err := client.Get(upstream.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if res.ProtoMajor != 2 {
			t.Fatalf("%s: proto = %s, want HTTP/2", path, res.Proto)
		}
		return res, string(body)
	}

	for i := 0; i < 2; i++ {
		res, body := get("/")
		if body != "body" || res.Header.Get("X-Session") != "alice" || res.Trailer.Get("X-Trailer") != "done" {
			t.Fatalf("body %q, X-Session %q, trailer %q", body, res.Header.Get("X-Session"), res.Trailer.Get("X-Trailer"))
		}
		for _, k := range []string{"Connection", "X-Hop", "Keep-Alive"} {
			if v, ok := res.Header[k]; ok {
				t.Fatalf("connection specific header %s: %q reached the client", k, v)
			}
		}
	}
	res, body := get("/hijack")
	if res.StatusCode != http.StatusProxyAuthRequired || body != "denied" || res.Header.Get("Proxy-Authenticate") != "Basic" {
		t.Fatalf("hijacked response: %d %q %v", res.StatusCode, body, res.Header)
	}
	// The response had neither, so the proxy must not add them.
	for _, k := range []string{"Content-Type", "Date"} {
		if v, ok := res.Header[k]; ok {
			t.Fatalf("%s: %q was added to the hijacked response", k, v)
		}
	}
	if n := connects.Load(); n != 1 {
		t.Fatalf("CONNECT requests = %d, want every request on one connection", n)
	}
}

func TestInterceptHTTP2CloseFinishesStreams(t *testing.T) {
	arrived := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-release
		_, _ = io.WriteString(w, "late")
	}))
	defer upstream.Close()
	// Close waits for the handler, so a failure must release it first.
	defer unblock()

	p := martian.NewProxy()
	mc, err := mitm.NewConfig(h2testing.CA, h2testing.CAKey)
	if err != nil {
		t.Fatal(err)
	}
	p.SetMITM(mc)
	p.SetRoundTripper(&http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}})
	p.Miscellaneous.InterceptHTTP2 = true
	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Serve(pl) }()

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: pl.Addr().String()}),
			TLSClientConfig:   &tls.Config{RootCAs: h2testing.RootCAs},
			ForceAttemptHTTP2: true,
		},
	}
	defer client.CloseIdleConnections()
	type result struct {
		body string
		err  error
	}
	got := make(chan result, 1)
	go func() {
		res, err := client.Get(upstream.URL)
		if err != nil {
			got <- result{err: err}
			return
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		got <- result{string(body), err}
	}()
	select {
	case <-arrived:
	case r := <-got:
		t.Fatalf("request did not reach upstream: %q, %v", r.body, r.err)
	}

	closed := make(chan struct{})
	go func() {
		p.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned while a stream was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	unblock()

	if r := <-got; r.err != nil || r.body != "late" {
		t.Fatalf("in flight request: %q, %v", r.body, r.err)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the stream finished")
	}
}

// interceptH2 starts a proxy that intercepts HTTP/2 and returns a client that
// talks HTTP/2 to it.
func interceptH2(t *testing.T, configure func(*martian.Proxy)) *http.Client {
	t.Helper()
	p := martian.NewProxy()
	t.Cleanup(p.Close)
	mc, err := mitm.NewConfig(h2testing.CA, h2testing.CAKey)
	if err != nil {
		t.Fatal(err)
	}
	p.SetMITM(mc)
	p.SetRoundTripper(&http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}})
	p.Miscellaneous.InterceptHTTP2 = true
	configure(p)
	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Serve(pl) }()
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: pl.Addr().String()}),
			TLSClientConfig:   &tls.Config{RootCAs: h2testing.RootCAs},
			ForceAttemptHTTP2: true,
		},
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func TestInterceptHTTP2StripProxyHeaders(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proxy-Foo", r.Header.Get("Proxy-Foo"))
		w.Header().Set("X-Other", r.Header.Get("X-Other"))
	}))
	defer upstream.Close()
	client := interceptH2(t, func(p *martian.Proxy) { p.Miscellaneous.StripProxyHeaders = true })

	req, err := http.NewRequest(http.MethodGet, upstream.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Proxy-Foo", "secret")
	req.Header.Set("X-Other", "kept")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.ProtoMajor != 2 {
		t.Fatalf("proto = %s, want HTTP/2", res.Proto)
	}
	if v := res.Header.Get("X-Proxy-Foo"); v != "" {
		t.Fatalf("Proxy-Foo: %q reached upstream", v)
	}
	if v := res.Header.Get("X-Other"); v != "kept" {
		t.Fatalf("X-Other = %q, want kept", v)
	}
}

func TestInterceptHTTP2NilBody(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "dropped")
	}))
	defer upstream.Close()
	client := interceptH2(t, func(p *martian.Proxy) {
		p.SetResponseModifier(martian.ResponseModifierFunc(func(res *http.Response) error {
			_ = res.Body.Close()
			res.Body = nil
			res.ContentLength = 0
			return nil
		}))
	})

	res, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK || len(body) != 0 {
		t.Fatalf("response: %d %q %v", res.StatusCode, body, err)
	}
}

func TestInterceptHTTP2NoContentLengthWithoutBody(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/not-modified" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	client := interceptH2(t, func(*martian.Proxy) {})

	for path, status := range map[string]int{"/no-content": http.StatusNoContent, "/not-modified": http.StatusNotModified} {
		res, err := client.Get(upstream.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.ProtoMajor != 2 || res.StatusCode != status {
			t.Fatalf("%s: %s %d, want HTTP/2 %d", path, res.Proto, res.StatusCode, status)
		}
		if v, ok := res.Header["Content-Length"]; ok {
			t.Fatalf("%s: Content-Length %q sent with %d", path, v, status)
		}
	}
}
