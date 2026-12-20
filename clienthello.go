package martian

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
)

const (
	recordTypeHandshake   = 22
	handshakeClientHello  = 1
	recordHeaderLen       = 5
	handshakeHeaderLen    = 4
	maxRecordPayload      = 1<<16 - 1
	maxClientHelloCapture = 1 << 18
)

// helloRecorder copies what the TLS server reads until it holds a complete
// ClientHello, so the client's TLS fingerprint can be replayed upstream.
type helloRecorder struct {
	r     io.Reader
	asm   helloAssembler
	read  int
	hello []byte
	done  bool
}

func (h *helloRecorder) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if !h.done && n > 0 {
		h.read += n
		h.hello, h.done = h.asm.feed(p[:n])
		if h.done || h.read > maxClientHelloCapture {
			h.asm, h.done = helloAssembler{}, true
		}
	}
	return n, err
}

// ServeTLS accepts TLS connections on l using config and serves requests
// from them, recording each client's ClientHello on its session.
func (p *Proxy) ServeTLS(l net.Listener, config *tls.Config) error {
	return p.Serve(&helloListener{Listener: l, config: config})
}

// helloListener terminates TLS with config and wraps accepted connections so
// the ClientHello recorder sees the handshake bytes.
type helloListener struct {
	net.Listener
	config *tls.Config
}

func (l *helloListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	hello := &helloRecorder{r: conn}
	return tls.Server(&helloConn{Conn: conn, hello: hello}, l.config), nil
}

// helloConn passes reads through a helloRecorder.
type helloConn struct {
	net.Conn
	hello *helloRecorder
}

func (c *helloConn) Read(b []byte) (int, error) {
	return c.hello.Read(b)
}

// clientHelloRecord reassembles the ClientHello from the leading TLS records
// into a single record, the form TLS fingerprinting libraries parse. It
// reports false while more records are needed, and true with a nil record
// once the input cannot hold a usable ClientHello.
func clientHelloRecord(b []byte) ([]byte, bool) {
	var a helloAssembler
	return a.feed(b)
}

// helloAssembler keeps its parse position between reads, so each record is
// parsed once however finely the client splits the hello.
type helloAssembler struct {
	pending []byte // the start of a record not yet complete
	version [2]byte
	started bool
	msg     []byte
}

func (a *helloAssembler) feed(b []byte) ([]byte, bool) {
	a.pending = append(a.pending, b...)
	for len(a.pending) >= recordHeaderLen {
		rec := a.pending
		if rec[0] != recordTypeHandshake {
			return nil, true
		}
		if !a.started {
			copy(a.version[:], rec[1:3])
			a.started = true
		}
		n := int(binary.BigEndian.Uint16(rec[3:5]))
		if len(rec) < recordHeaderLen+n {
			return nil, false
		}
		a.msg = append(a.msg, rec[recordHeaderLen:recordHeaderLen+n]...)
		a.pending = rec[recordHeaderLen+n:]
		if len(a.msg) < handshakeHeaderLen {
			continue
		}
		if a.msg[0] != handshakeClientHello {
			return nil, true
		}
		size := handshakeHeaderLen + (int(a.msg[1])<<16 | int(a.msg[2])<<8 | int(a.msg[3]))
		if size > maxRecordPayload {
			return nil, true
		}
		if len(a.msg) < size {
			continue
		}
		record := make([]byte, recordHeaderLen, recordHeaderLen+size)
		record[0] = recordTypeHandshake
		copy(record[1:3], a.version[:])
		binary.BigEndian.PutUint16(record[3:5], uint16(size))
		return append(record, a.msg[:size]...), true
	}
	return nil, false
}
