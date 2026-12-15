package martian

import (
	"encoding/binary"
	"io"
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
	buf   []byte
	hello []byte
	done  bool
}

func (h *helloRecorder) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if !h.done && n > 0 {
		h.buf = append(h.buf, p[:n]...)
		h.hello, h.done = clientHelloRecord(h.buf)
		if h.done || len(h.buf) > maxClientHelloCapture {
			h.buf, h.done = nil, true
		}
	}
	return n, err
}

// clientHelloRecord reassembles the ClientHello from the leading TLS records
// into a single record, the form TLS fingerprinting libraries parse. It
// reports false while more records are needed, and true with a nil record
// once the input cannot hold a usable ClientHello.
func clientHelloRecord(b []byte) ([]byte, bool) {
	if len(b) < recordHeaderLen {
		return nil, false
	}
	version := b[1:3]
	var msg []byte
	for len(b) >= recordHeaderLen {
		if b[0] != recordTypeHandshake {
			return nil, true
		}
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if len(b) < recordHeaderLen+n {
			return nil, false
		}
		msg = append(msg, b[recordHeaderLen:recordHeaderLen+n]...)
		b = b[recordHeaderLen+n:]
		if len(msg) < handshakeHeaderLen {
			continue
		}
		if msg[0] != handshakeClientHello {
			return nil, true
		}
		size := handshakeHeaderLen + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3]))
		if size > maxRecordPayload {
			return nil, true
		}
		if len(msg) < size {
			continue
		}
		record := make([]byte, recordHeaderLen, recordHeaderLen+size)
		record[0] = recordTypeHandshake
		copy(record[1:3], version)
		binary.BigEndian.PutUint16(record[3:5], uint16(size))
		return append(record, msg[:size]...), true
	}
	return nil, false
}
