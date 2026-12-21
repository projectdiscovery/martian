package martian

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/projectdiscovery/martian/v3/martiantest"
	"github.com/projectdiscovery/martian/v3/mitm"
	"github.com/projectdiscovery/martian/v3/proxyutil"
)

func rawClientHello(t *testing.T) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		_ = tls.Client(client, &tls.Config{ServerName: "example.com", NextProtos: []string{"h2", "http/1.1"}}).Handshake()
		client.Close()
	}()
	header := make([]byte, recordHeaderLen)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatalf("reading record header: %v", err)
	}
	body := make([]byte, binary.BigEndian.Uint16(header[3:5]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatalf("reading record body: %v", err)
	}
	return append(header, body...)
}

// fragment splits a single-record ClientHello into records of at most n bytes.
func fragment(record []byte, n int) []byte {
	var out []byte
	for msg := record[recordHeaderLen:]; len(msg) > 0; {
		k := min(n, len(msg))
		out = append(out, recordTypeHandshake, record[1], record[2], byte(k>>8), byte(k))
		out = append(out, msg[:k]...)
		msg = msg[k:]
	}
	return out
}

func TestClientHelloRecord(t *testing.T) {
	hello := rawClientHello(t)

	tests := []struct {
		name     string
		in       []byte
		want     []byte
		complete bool
	}{
		{"single record", hello, hello, true},
		{"trailing bytes", append(bytes.Clone(hello), 20, 3, 3, 0, 1, 1), hello, true},
		{"fragmented", fragment(hello, 3), hello, true},
		{"partial record", hello[:len(hello)-1], nil, false},
		{"partial header", hello[:3], nil, false},
		{"not a handshake", []byte{23, 3, 3, 0, 1, 0}, nil, true},
		{"not a ClientHello", []byte{22, 3, 3, 0, 4, 2, 0, 0, 0}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, complete := clientHelloRecord(tt.in)
			if !bytes.Equal(got, tt.want) || complete != tt.complete {
				t.Errorf("clientHelloRecord() = %x, %v; want %x, %v", got, complete, tt.want, tt.complete)
			}
		})
	}
}

func TestSessionClientHello(t *testing.T) {
	t.Parallel()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}

	p := NewProxy()
	defer p.Close()

	tr := martiantest.NewTransport()
	tr.Func(func(req *http.Request) (*http.Response, error) {
		return proxyutil.NewResponse(200, nil, req), nil
	})
	p.SetRoundTripper(tr)
	p.SetTimeout(time.Second)

	ca, priv, err := mitm.NewAuthority("martian.proxy", "Martian Authority", time.Hour)
	if err != nil {
		t.Fatalf("mitm.NewAuthority(): %v", err)
	}
	mc, err := mitm.NewConfig(ca, priv)
	if err != nil {
		t.Fatalf("mitm.NewConfig(): %v", err)
	}
	p.SetMITM(mc)

	hellos := make(chan []byte, 2)
	p.SetRequestModifier(RequestModifierFunc(func(req *http.Request) error {
		hellos <- NewContext(req).Session().ClientHello()
		return nil
	}))

	go p.Serve(l)

	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("net.Dial(): %v", err)
	}
	defer conn.Close()

	req, err := http.NewRequest(http.MethodConnect, "//example.com:443", nil)
	if err != nil {
		t.Fatalf("http.NewRequest(): %v", err)
	}
	if err := req.Write(conn); err != nil {
		t.Fatalf("req.Write(): %v", err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("http.ReadResponse(): %v", err)
	}
	res.Body.Close()
	if got := <-hellos; got != nil {
		t.Errorf("CONNECT ClientHello() = %x, want nil", got)
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	tlsconn := tls.Client(conn, &tls.Config{ServerName: "example.com", RootCAs: roots})
	defer tlsconn.Close()

	req, err = http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatalf("http.NewRequest(): %v", err)
	}
	if err := req.Write(tlsconn); err != nil {
		t.Fatalf("req.Write(): %v", err)
	}
	res, err = http.ReadResponse(bufio.NewReader(tlsconn), req)
	if err != nil {
		t.Fatalf("http.ReadResponse(): %v", err)
	}
	res.Body.Close()

	hello := <-hellos
	if len(hello) == 0 {
		t.Fatal("ClientHello() = nil after the MITM handshake")
	}
	if got, complete := clientHelloRecord(hello); !complete || !bytes.Equal(got, hello) {
		t.Errorf("ClientHello() is not a single complete ClientHello record: %x", hello)
	}
	if !bytes.Contains(hello, []byte("example.com")) {
		t.Error("ClientHello() does not carry the client's SNI")
	}
}

func TestSessionClientHelloTransparentTLS(t *testing.T) {
	t.Parallel()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}

	p := NewProxy()
	defer p.Close()

	tr := martiantest.NewTransport()
	tr.Func(func(req *http.Request) (*http.Response, error) {
		return proxyutil.NewResponse(200, nil, req), nil
	})
	p.SetRoundTripper(tr)
	p.SetTimeout(time.Second)

	ca, priv, err := mitm.NewAuthority("martian.proxy", "Martian Authority", time.Hour)
	if err != nil {
		t.Fatalf("mitm.NewAuthority(): %v", err)
	}
	mc, err := mitm.NewConfig(ca, priv)
	if err != nil {
		t.Fatalf("mitm.NewConfig(): %v", err)
	}

	hellos := make(chan []byte, 1)
	p.SetRequestModifier(RequestModifierFunc(func(req *http.Request) error {
		hellos <- NewContext(req).Session().ClientHello()
		return nil
	}))

	go p.ServeTLS(l, mc.TLS())

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	tlsconn, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{ServerName: "example.com", RootCAs: roots})
	if err != nil {
		t.Fatalf("tls.Dial(): %v", err)
	}
	defer tlsconn.Close()

	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatalf("http.NewRequest(): %v", err)
	}
	if err := req.Write(tlsconn); err != nil {
		t.Fatalf("req.Write(): %v", err)
	}
	res, err := http.ReadResponse(bufio.NewReader(tlsconn), req)
	if err != nil {
		t.Fatalf("http.ReadResponse(): %v", err)
	}
	res.Body.Close()

	hello := <-hellos
	if len(hello) == 0 {
		t.Fatal("ClientHello() = nil after the transparent MITM handshake")
	}
	if got, complete := clientHelloRecord(hello); !complete || !bytes.Equal(got, hello) {
		t.Errorf("ClientHello() is not a single complete ClientHello record: %x", hello)
	}
	if !bytes.Contains(hello, []byte("example.com")) {
		t.Error("ClientHello() does not carry the client's SNI")
	}
}

func TestSessionClientHelloFromParent(t *testing.T) {
	parent := &Session{}
	parent.setClientHello([]byte{22})
	if got := (&Session{parent: parent}).ClientHello(); !bytes.Equal(got, []byte{22}) {
		t.Errorf("HTTP/2 stream ClientHello() = %x, want the connection's", got)
	}
}

// tinyRecords splits a ClientHello of size bytes into records of one payload
// byte each, the slowest framing crypto/tls accepts.
func tinyRecords(size int) []byte {
	msg := make([]byte, size)
	msg[0] = handshakeClientHello
	body := size - handshakeHeaderLen
	msg[1], msg[2], msg[3] = byte(body>>16), byte(body>>8), byte(body)
	var out []byte
	for _, c := range msg {
		out = append(out, recordTypeHandshake, 3, 1, 0, 1, c)
	}
	return out
}

// recordTiny feeds in to a recorder one record per read, as a client pacing
// its records would.
func recordTiny(in []byte) ([]byte, error) {
	h := &helloRecorder{r: bytes.NewReader(in)}
	p := make([]byte, recordHeaderLen+1)
	for !h.done {
		if _, err := h.Read(p); err != nil {
			return nil, err
		}
	}
	return h.hello, nil
}

func TestHelloRecorderTinyRecords(t *testing.T) {
	const size = 40000
	start := time.Now()
	hello, err := recordTiny(tinyRecords(size))
	if err != nil {
		t.Fatal(err)
	}
	if len(hello) != recordHeaderLen+size {
		t.Fatalf("hello of %d bytes, want %d", len(hello), recordHeaderLen+size)
	}
	// Parsing every record once takes about a millisecond; re-parsing the
	// buffer on each read took seconds.
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("recording %d one-byte records took %v", size, elapsed)
	}
}

func BenchmarkHelloRecorderTinyRecords(b *testing.B) {
	for _, size := range []int{4000, 16000, 40000} {
		in := tinyRecords(size)
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			for b.Loop() {
				if _, err := recordTiny(in); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
