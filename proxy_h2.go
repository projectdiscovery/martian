package martian

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/martian/v3/log"
	"github.com/projectdiscovery/martian/v3/proxyutil"
	"golang.org/x/net/http2"
)

// serveH2 serves an intercepted connection on which the client negotiated
// HTTP/2. Every stream goes through the modifiers and the round tripper the
// same way an HTTP/1 request does.
func (p *Proxy) serveH2(session *Session, conn *tls.Conn) error {
	// Streams are long lived and multiplexed, so the per request deadline set
	// for HTTP/1 does not apply. The idle timeout below replaces it.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		log.Debugf("martian: failed to clear deadline: %v", err)
	}

	hs := &http.Server{}
	h2s := &http2.Server{IdleTimeout: p.timeout}
	if err := http2.ConfigureServer(hs, h2s); err != nil {
		return err
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-p.closing:
			// Sends GOAWAY and lets the streams in flight finish.
			_ = hs.Shutdown(context.Background())
		case <-done:
		}
	}()

	h2s.ServeConn(conn, &http2.ServeConnOpts{
		BaseConfig: hs,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			p.serveH2Stream(session, conn, w, req)
		}),
	})
	return errClose
}

func (p *Proxy) serveH2Stream(parent *Session, conn net.Conn, w http.ResponseWriter, req *http.Request) {
	hijackConn := &streamConn{local: conn.LocalAddr(), remote: conn.RemoteAddr()}
	session, err := newSession(hijackConn, nil)
	if err != nil {
		log.Errorf("martian: failed to create session: %v", err)
		panic(http.ErrAbortHandler)
	}
	session.parent = parent
	ctx, err := withSession(session)
	if err != nil {
		log.Errorf("martian: failed to build new context: %v", err)
		panic(http.ErrAbortHandler)
	}

	// The server fills in a request as it arrived, the transport needs one
	// to send.
	req.URL.Scheme = "https"
	req.URL.Host = req.Host
	req.RequestURI = ""

	link(req, ctx)
	defer unlink(req)

	if err := p.reqmod.ModifyRequest(req); err != nil {
		log.Errorf("martian: error modifying request: %v", err)
		proxyutil.Warning(req.Header, err)
	}
	if session.Hijacked() {
		writeHijackedResponse(w, hijackConn, req)
		return
	}

	res, err := p.roundTrip(ctx, req)
	if err != nil {
		log.Errorf("martian: failed to round trip: %v", err)
		res = proxyutil.NewResponse(http.StatusBadGateway, nil, req)
		proxyutil.Warning(res.Header, err)
	}
	defer res.Body.Close()

	if chunked(res.TransferEncoding) && !p.Miscellaneous.StreamChunkedResponses {
		bufferBody(res)
	}
	res.Request = req

	if err := p.resmod.ModifyResponse(res); err != nil {
		log.Errorf("martian: error modifying response: %v", err)
		proxyutil.Warning(res.Header, err)
	}
	if session.Hijacked() {
		writeHijackedResponse(w, hijackConn, req)
		return
	}
	writeH2Response(w, res)
}

// writeHijackedResponse sends the HTTP/1 response a hijacking modifier wrote.
func writeHijackedResponse(w http.ResponseWriter, conn *streamConn, req *http.Request) {
	res, err := http.ReadResponse(bufio.NewReader(&conn.buf), req)
	if err != nil {
		log.Debugf("martian: no response from hijacked stream: %v", err)
		panic(http.ErrAbortHandler)
	}
	defer res.Body.Close()
	writeH2Response(w, res)
}

// connectionHeaders are not allowed in HTTP/2 (RFC 9113, section 8.2.2).
// The server only drops some of them, and treats "Connection: close" as a
// request to tear down the whole connection.
var connectionHeaders = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding", "Upgrade"}

func writeH2Response(w http.ResponseWriter, res *http.Response) {
	h := w.Header()
	for k, vv := range res.Header {
		h[k] = vv
	}
	for _, v := range h["Connection"] {
		for name := range strings.SplitSeq(v, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for _, k := range connectionHeaders {
		h.Del(k)
	}
	// As with HTTP/1, the length comes from the response, which modifiers
	// keep in step with the body they set.
	h.Del("Content-Length")
	if res.ContentLength >= 0 {
		h.Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
	}
	w.WriteHeader(res.StatusCode)

	if res.Body != nil {
		if err := copyFlushing(w, res.Body); err != nil {
			log.Debugf("martian: failed to copy response body: %v", err)
			// Resets the stream so the client does not take a cut off body
			// for a complete one.
			panic(http.ErrAbortHandler)
		}
	}
	for k, vv := range res.Trailer {
		for _, v := range vv {
			h.Add(http.TrailerPrefix+k, v)
		}
	}
}

// copyFlushing copies body to w, flushing after every read so streamed
// responses such as gRPC and server-sent events reach the client as they
// arrive.
func copyFlushing(w http.ResponseWriter, body io.Reader) error {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32*1024)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
			if ferr := rc.Flush(); ferr != nil {
				return ferr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// streamConn is the connection a modifier gets when it hijacks an HTTP/2
// stream. It collects the HTTP/1 response the modifier writes, which is then
// sent on the stream. There is no raw byte stream to read in HTTP/2.
type streamConn struct {
	buf           bytes.Buffer
	local, remote net.Addr
}

func (c *streamConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *streamConn) Write(b []byte) (int, error)      { return c.buf.Write(b) }
func (c *streamConn) Close() error                     { return nil }
func (c *streamConn) LocalAddr() net.Addr              { return c.local }
func (c *streamConn) RemoteAddr() net.Addr             { return c.remote }
func (c *streamConn) SetDeadline(time.Time) error      { return nil }
func (c *streamConn) SetReadDeadline(time.Time) error  { return nil }
func (c *streamConn) SetWriteDeadline(time.Time) error { return nil }
