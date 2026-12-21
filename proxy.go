// Copyright 2015 Google Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package martian

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/projectdiscovery/martian/v3/log"
	"github.com/projectdiscovery/martian/v3/mitm"
	"github.com/projectdiscovery/martian/v3/nosigpipe"
	"github.com/projectdiscovery/martian/v3/proxyutil"
	"github.com/projectdiscovery/martian/v3/trafficshape"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/proxy"
)

var (
	errClientClosedConnection = errors.New("client closed connections")
	errWebSocketNotSupported  = errors.New("web socket not supported")
	errClose                  = errors.New("closing connection")
	errWinWsa                 = errors.New("windows wsarecv/wsasend")
)

var (
	noop                   = Noop("martian")
	DefaultLingerTimeinSec = 3
)

func isCloseable(err error) bool {
	if err == nil {
		return false
	}

	if neterr, ok := err.(net.Error); ok && neterr.Timeout() {
		return true
	}

	if errors.Is(err, errWebSocketNotSupported) {
		return true
	}

	// ignore client aborted websocket connection (due to websocket)
	if errors.Is(err, errClientClosedConnection) {
		return true
	}

	// Ignore windows wsarecv/wsasend trying to send data on websocket aborted connection
	if errors.Is(err, errWinWsa) {
		return true
	}

	switch err {
	case io.EOF, io.ErrClosedPipe, errClose:
		return true
	}

	return false
}

type Miscellaneous struct {
	// Set "Connection" header on incoming requests when using HTTP/1
	SetH1ConnectionHeader bool
	// Strip Proxy-* headers in incoming requests
	StripProxyHeaders bool
	// Ignore web socket errors
	IgnoreWebSocketError bool
	// Ignore client closed connections
	IgnoreClientClosedConnection bool
	// Forward chunked response bodies as they arrive instead of buffering
	// them first. Needed for streaming responses such as server-sent events;
	// response modifiers then see a body that is still being received.
	StreamChunkedResponses bool
	// Offer HTTP/2 to clients on intercepted TLS connections and pass every
	// stream through the modifiers like an HTTP/1 request. Hosts allowed by
	// the MITM config's HTTP/2 relay keep using the relay. StripProxyHeaders
	// applies to the streams, SetH1ConnectionHeader does not. gRPC also needs
	// HTTP/2 upstream, which an *http.Transport with a custom dialer or TLS
	// config only attempts with ForceAttemptHTTP2. The default round tripper
	// has a custom dialer, so without ForceAttemptHTTP2 or another HTTP/2
	// capable round tripper gRPC calls get a 502.
	InterceptHTTP2 bool
}

// Proxy is an HTTP proxy with support for TLS MITM and customizable behavior.
type Proxy struct {
	Miscellaneous      Miscellaneous
	TLSPassthroughFunc func(req *http.Request) bool // Callback function to skip mitm
	roundTripper       http.RoundTripper
	dialContext        func(context.Context, string, string) (net.Conn, error)
	timeout            time.Duration
	mitm               *mitm.Config
	proxyURL           *url.URL
	conns              sync.WaitGroup
	connsMu            sync.Mutex // protects conns.Add/Wait from concurrent access
	closing            chan bool
	reqmod             RequestModifier
	resmod             ResponseModifier
}

// NewProxy returns a new HTTP proxy.
func NewProxy() *Proxy {
	proxy := &Proxy{
		roundTripper: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
		},
		timeout: 5 * time.Minute,
		closing: make(chan bool),
		reqmod:  noop,
		resmod:  noop,
	}
	proxy.SetDialContext((&net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext)
	return proxy
}

// GetRoundTripper gets the http.RoundTripper of the proxy.
func (p *Proxy) GetRoundTripper() http.RoundTripper {
	return p.roundTripper
}

// SetRoundTripper sets the http.RoundTripper of the proxy.
func (p *Proxy) SetRoundTripper(rt http.RoundTripper) {
	p.roundTripper = rt

	if tr, ok := p.roundTripper.(*http.Transport); ok {
		tr.Proxy = http.ProxyURL(p.proxyURL)
		tr.DialContext = p.dialContext
	}
}

// SetDownstreamProxy sets the proxy that receives requests from the upstream
// proxy.
func (p *Proxy) SetDownstreamProxy(proxyURL *url.URL) {
	p.proxyURL = proxyURL

	if tr, ok := p.roundTripper.(*http.Transport); ok {
		tr.Proxy = http.ProxyURL(p.proxyURL)
	}
}

// SetTimeout sets the request timeout of the proxy.
func (p *Proxy) SetTimeout(timeout time.Duration) {
	p.timeout = timeout
}

// SetMITM sets the config to use for MITMing of CONNECT requests.
func (p *Proxy) SetMITM(config *mitm.Config) {
	p.mitm = config
}

type DialFunc func(context.Context, string, string) (net.Conn, error)

// SetDial sets the dial func used to establish a connection.
func (p *Proxy) SetDialContext(dialContext DialFunc) {
	p.dialContext = func(ctx context.Context, a, b string) (net.Conn, error) {
		c, e := dialContext(ctx, a, b)
		nosigpipe.IgnoreSIGPIPE(c)
		return c, e
	}

	if tr, ok := p.roundTripper.(*http.Transport); ok {
		tr.DialContext = p.dialContext
	}
}

// Close sets the proxy to the closing state so it stops receiving new connections,
// finishes processing any inflight requests, and closes existing connections without
// reading anymore requests from them.
func (p *Proxy) Close() {
	log.Infof("martian: closing down proxy")

	close(p.closing)

	// Let any admission already holding connsMu finish; later ones see
	// Closing and close their connection. Wait without holding the lock so
	// Serve can keep rejecting late connections while requests drain.
	p.connsMu.Lock()
	p.connsMu.Unlock()

	log.Infof("martian: waiting for connections to close")
	p.conns.Wait()
	log.Infof("martian: all connections closed")
}

// Closing returns whether the proxy is in the closing state.
func (p *Proxy) Closing() bool {
	select {
	case <-p.closing:
		return true
	default:
		return false
	}
}

// SetRequestModifier sets the request modifier.
func (p *Proxy) SetRequestModifier(reqmod RequestModifier) {
	if reqmod == nil {
		reqmod = noop
	}

	p.reqmod = reqmod
}

// SetResponseModifier sets the response modifier.
func (p *Proxy) SetResponseModifier(resmod ResponseModifier) {
	if resmod == nil {
		resmod = noop
	}

	p.resmod = resmod
}

// Serve accepts connections from the listener and handles the requests.
func (p *Proxy) Serve(l net.Listener) error {
	defer l.Close()

	var delay time.Duration
	for {
		if p.Closing() {
			return nil
		}

		conn, err := l.Accept()
		nosigpipe.IgnoreSIGPIPE(conn)
		if err != nil {
			if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else {
					delay *= 2
				}
				if max := time.Second; delay > max {
					delay = max
				}

				log.Debugf("martian: temporary error on accept: %v", err)
				time.Sleep(delay)
				continue
			}

			if errors.Is(err, net.ErrClosed) {
				log.Debugf("martian: listener closed, returning")
				return err
			}

			log.Errorf("martian: failed to accept: %v", err)
			return err
		}
		delay = 0
		log.Debugf("martian: accepted connection from %s", conn.RemoteAddr())

		if tconn, ok := conn.(*net.TCPConn); ok {
			if err := tconn.SetKeepAlive(true); err != nil {
				log.Debugf("%s\n", err)
			}
			if err := tconn.SetKeepAlivePeriod(3 * time.Second); err != nil {
				log.Debugf("%s\n", err)
			}
		}

		// Add under connsMu so it cannot race with Close's Wait, and stop
		// tracking new connections once Close has started.
		p.connsMu.Lock()
		if p.Closing() {
			p.connsMu.Unlock()
			_ = conn.Close()
			continue
		}
		p.conns.Add(1)
		p.connsMu.Unlock()

		go p.handleLoop(conn)
	}
}

func (p *Proxy) handleLoop(conn net.Conn) {
	defer p.conns.Done()
	defer conn.Close()
	if p.Closing() {
		return
	}

	brw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		if err := tcpConn.SetLinger(DefaultLingerTimeinSec); err != nil {
			log.Debugf("martian: failed to set linger on connection: %v", err)
		}
	}

	s, err := newSession(conn, brw)
	if err != nil {
		log.Errorf("martian: failed to create session: %v", err)
		return
	}

	ctx, err := withSession(s)
	if err != nil {
		log.Errorf("martian: failed to create context: %v", err)
		return
	}

	for {
		deadline := time.Now().Add(p.timeout)
		if err := conn.SetDeadline(deadline); err != nil {
			log.Debugf("%s\n", err)
		}

		if err := p.handle(ctx, conn, brw); isCloseable(err) {
			log.Debugf("martian: closing connection: %v", conn.RemoteAddr())
			return
		}
	}
}

func (p *Proxy) readRequest(ctx *Context, conn net.Conn, brw *bufio.ReadWriter) (*http.Request, error) {
	var req *http.Request
	reqc := make(chan *http.Request, 1)
	errc := make(chan error, 1)
	go func() {
		r, err := http.ReadRequest(brw.Reader)

		hasWebSocket := r != nil && r.Header.Get("upgrade") == "websocket"
		if hasWebSocket && p.Miscellaneous.IgnoreWebSocketError {
			err = errWebSocketNotSupported
		}

		// Ref: https://groups.google.com/g/golang-nuts/c/QDyL1fz8FNQ/m/0yT7NunPGY8J
		clientClosedConnection := r == nil && errors.Is(err, io.EOF)
		if clientClosedConnection && p.Miscellaneous.IgnoreClientClosedConnection {
			err = errors.Join(err, errClientClosedConnection)
		}

		// win trying to wsasend/wsarecv on websocket aborted conn
		if err != nil && stringsutil.ContainsAnyI(err.Error(), "wsarecv", "wsasend") {
			err = errors.Join(err, errWinWsa)
		}

		if err != nil {
			errc <- err
			return
		}

		// Miscellaneous Changes
		// An upgrade needs "Connection: Upgrade" to reach the server intact.
		if p.Miscellaneous.SetH1ConnectionHeader && r.Header != nil && !isUpgradeRequest(r) {
			r.Header.Set("Connection", "close")
		}
		if p.Miscellaneous.StripProxyHeaders && r.Header != nil {
			stripProxyHeaders(r.Header)
		}
		reqc <- r
	}()
	select {
	case err := <-errc:
		if isCloseable(err) {
			log.Debugf("martian: connection closed prematurely: %v", err)
		} else {
			log.Errorf("martian: failed to read request: %v", err)
		}

		// TODO: TCPConn.WriteClose() to avoid sending an RST to the client.

		return nil, errClose
	case req = <-reqc:
	case <-p.closing:
		return nil, errClose
	}

	// Setup a Reusable request body
	var tempBody io.ReadCloser = nil
	if req.ContentLength > 0 {
		bin, err := io.ReadAll(req.Body)
		if err == nil {
			tempBody = io.NopCloser(bytes.NewReader(bin))
		}
	}
	if tempBody != nil {
		req.Body = tempBody
	}
	return req, nil
}

func stripProxyHeaders(h http.Header) {
	for k := range h {
		if stringsutil.HasPrefixI(k, "Proxy-") {
			h.Del(k)
		}
	}
}

func (p *Proxy) handleConnectRequest(ctx *Context, req *http.Request, session *Session, brw *bufio.ReadWriter, conn net.Conn) error {
	if err := p.reqmod.ModifyRequest(req); err != nil {
		log.Errorf("martian: error modifying CONNECT request: %v", err)
		proxyutil.Warning(req.Header, err)
	}
	if session.Hijacked() {
		log.Debugf("martian: connection hijacked by request modifier")
		return nil
	}

	shouldMitm := p.mitm != nil && (p.TLSPassthroughFunc == nil || !p.TLSPassthroughFunc(req))

	// Setup Mitm Connection
	if shouldMitm {
		log.Debugf("martian: attempting MITM for connection: %s / %s", req.Host, req.URL.String())

		res := proxyutil.NewResponse(http.StatusOK, nil, req)

		if err := p.resmod.ModifyResponse(res); err != nil {
			log.Debugf("martian: error modifying CONNECT response: %v", err)
			proxyutil.Warning(res.Header, err)
		}
		if session.Hijacked() {
			log.Debugf("martian: connection hijacked by response modifier")
			return nil
		}

		if err := res.Write(brw); err != nil {
			log.Debugf("martian: got error while writing response back to client: %v", err)
		}
		if err := brw.Flush(); err != nil {
			log.Debugf("martian: got error while flushing response back to client: %v", err)
		}

		log.Debugf("martian: completed MITM for connection: %s", req.Host)

		var (
			b   []byte
			err error
		)
		b, err = brw.Peek(1)
		if err != nil {
			log.Debugf("martian: error peeking message through CONNECT tunnel to determine type: %v", err)
			return err
		}

		// Drain all of the rest of the buffered data.
		buf := make([]byte, brw.Reader.Buffered())
		if _, err := brw.Read(buf); err != nil {
			log.Debugf("%s\n", err)
		}

		// 22 is the TLS handshake.
		// https://tools.ietf.org/html/rfc5246#section-6.2.1
		// change_cipher_spec(20), alert(21), handshake(22),
		// application_data(23), (255)
		if b[0] == 22 {
			// Prepend the previously read data to be read again by
			// http.ReadRequest.
			tlsConfig := p.mitm.TLSForHost(req.Host)
			relayH2 := slices.Contains(tlsConfig.NextProtos, "h2")
			if p.Miscellaneous.InterceptHTTP2 && !relayH2 {
				tlsConfig.NextProtos = append([]string{"h2"}, tlsConfig.NextProtos...)
			}
			hello := &helloRecorder{r: io.MultiReader(bytes.NewReader(buf), conn)}
			tlsconn := tls.Server(&peekedConn{conn, hello}, tlsConfig)

			if err := tlsconn.Handshake(); err != nil {
				p.mitm.HandshakeErrorCallback(req, err)
				return err
			}
			session.setClientHello(hello.hello)
			if tlsconn.ConnectionState().NegotiatedProtocol == "h2" {
				if relayH2 {
					return p.mitm.H2Config().Proxy(p.closing, tlsconn, req.URL)
				}
				return p.serveH2(session, tlsconn)
			}

			var nconn net.Conn
			nconn = tlsconn
			// If the original connection is a traffic shaped connection, wrap the tls
			// connection inside a traffic shaped connection too.
			if ptsconn, ok := conn.(*trafficshape.Conn); ok {
				nconn = ptsconn.Listener.GetTrafficShapedConn(tlsconn)
			}
			brw.Writer.Reset(nconn)
			brw.Reader.Reset(nconn)
			// Keep reading requests from the TLS connection; the caller's loop
			// only knows the original connection.
			for {
				if err := nconn.SetDeadline(time.Now().Add(p.timeout)); err != nil {
					log.Debugf("%s\n", err)
				}
				if err := p.handle(ctx, nconn, brw); isCloseable(err) {
					return err
				}
			}
		}

		// Prepend the previously read data to be read again by http.ReadRequest.
		brw.Reader.Reset(io.MultiReader(bytes.NewReader(buf), conn))
		return p.handle(ctx, conn, brw)
	}

	log.Debugf("martian: attempting to establish CONNECT tunnel: %s", req.URL.Host)
	res, cconn, cerr := p.connect(req)
	if cerr != nil {
		log.Errorf("martian: failed to CONNECT: %v", cerr)
		res = proxyutil.NewResponse(http.StatusBadGateway, nil, req)
		proxyutil.Warning(res.Header, cerr)

		if err := p.resmod.ModifyResponse(res); err != nil {
			log.Errorf("martian: error modifying CONNECT response: %v", err)
			proxyutil.Warning(res.Header, err)
		}
		if session.Hijacked() {
			log.Debugf("martian: connection hijacked by response modifier")
			return nil
		}

		if err := res.Write(brw); err != nil {
			log.Debugf("martian: got error while writing response back to client: %v", err)
		}
		err := brw.Flush()
		if err != nil {
			log.Debugf("martian: got error while flushing response back to client: %v", err)
		}
		return err
	}
	defer res.Body.Close()
	defer cconn.Close()

	tunnel := res.StatusCode/100 == 2
	if tunnel {
		// A 2xx CONNECT response has no body; everything after the
		// headers belongs to the tunnel.
		res.Body = http.NoBody
		res.ContentLength = 0
		res.TransferEncoding = nil
		res.Header.Del("Content-Length")
		res.Header.Del("Transfer-Encoding")
	}

	if err := p.resmod.ModifyResponse(res); err != nil {
		log.Debugf("martian: error modifying CONNECT response: %v", err)
		proxyutil.Warning(res.Header, err)
	}
	if session.Hijacked() {
		log.Debugf("martian: connection hijacked by response modifier")
		return nil
	}

	res.ContentLength = -1
	if err := res.Write(brw); err != nil {
		log.Debugf("martian: got error while writing response back to client: %v", err)
	}
	if err := brw.Flush(); err != nil {
		log.Debugf("martian: got error while flushing response back to client: %v", err)
	}
	if !tunnel {
		log.Debugf("martian: downstream proxy refused CONNECT: %s", res.Status)
		return errClose
	}

	cbr := bufio.NewReader(cconn)

	// When one side stops sending, pass the EOF on to the other side. Without
	// it a peer that waits for EOF before closing keeps both copies blocked.
	copySync := func(w io.Writer, r io.Reader, dst net.Conn, donec chan<- bool, hostname string) {
		if _, err := io.Copy(w, r); err != nil && err != io.EOF {
			log.Debugf("martian: failed to copy CONNECT tunnel for %v: %v", hostname, err)
		}
		closeWrite(dst)

		log.Debugf("martian: CONNECT tunnel finished copying")
		donec <- true
	}

	donec := make(chan bool, 2)
	// Write to cconn directly: a bufio.Writer only flushes when full unless
	// the conn implements io.ReaderFrom, which TLS conns do not. Flush each
	// chunk toward the client so interactive replies are not held back.
	go copySync(cconn, brw, cconn, donec, req.Host)
	go copySync(flushWriter{brw.Writer}, cbr, conn, donec, req.Host)

	log.Debugf("martian: established CONNECT tunnel, proxying traffic")
	<-donec
	<-donec
	log.Debugf("martian: closed CONNECT tunnel")

	return errClose
}

// closeWrite half-closes c when it supports it, and fully closes it otherwise.
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

func (p *Proxy) handle(ctx *Context, conn net.Conn, brw *bufio.ReadWriter) error {
	log.Debugf("martian: waiting for request: %v", conn.RemoteAddr())

	req, err := p.readRequest(ctx, conn, brw)
	if err != nil {
		return err
	}
	defer req.Body.Close()

	session := ctx.Session()
	ctx, err = withSession(session)
	if err != nil {
		log.Errorf("martian: failed to build new context: %v", err)
		return err
	}

	link(req, ctx)
	defer unlink(req)

	if tsconn, ok := conn.(*trafficshape.Conn); ok {
		if sconn, ok := tsconn.GetWrappedConn().(*tls.Conn); ok {
			cs := sconn.ConnectionState()
			req.TLS = &cs
		}
	}

	if tconn, ok := conn.(*tls.Conn); ok {
		// session.MarkSecure()
		if hc, ok := tconn.NetConn().(*helloConn); ok {
			session.setClientHello(hc.hello.hello)
		}

		cs := tconn.ConnectionState()
		req.TLS = &cs
	}

	// Requests without a scheme arrive inside a CONNECT tunnel. Only those
	// read from an intercepted TLS connection are HTTPS. CONNECT itself keeps
	// https, since its URL is handed to the HTTP/2 relay after TLS is set up.
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
		if req.TLS != nil || req.Method == http.MethodConnect {
			req.URL.Scheme = "https"
		}
	}
	// do not alter scheme
	// req.URL.Scheme = "http"
	// if session.IsSecure() {
	// 	log.Debugf("martian: forcing HTTPS inside secure session")
	// 	req.URL.Scheme = "https"
	// }

	req.RemoteAddr = conn.RemoteAddr().String()
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}

	if req.Method == "CONNECT" {
		return p.handleConnectRequest(ctx, req, session, brw, conn)
	}

	// Not a CONNECT request
	if err := p.reqmod.ModifyRequest(req); err != nil {
		log.Errorf("martian: error modifying request: %v", err)
		proxyutil.Warning(req.Header, err)
	}
	if session.Hijacked() {
		// when hijacked, return io.EOF to exit from infinite read loop
		return io.EOF
	}

	// perform the HTTP roundtrip
	res, err := p.roundTrip(ctx, req)
	if err != nil {
		log.Errorf("martian: failed to round trip: %v", err)
		res = proxyutil.NewResponse(502, nil, req)
		proxyutil.Warning(res.Header, err)
	}
	defer res.Body.Close()

	// Note: documentation on handling chunked encoding is at Notes.md
	wasChunked := false
	streaming := p.Miscellaneous.StreamChunkedResponses && chunked(res.TransferEncoding)
	if chunked(res.TransferEncoding) && !streaming {
		bufferBody(res)
		wasChunked = true
	}

	// set request to original request manually, res.Request may be changed in transport.
	// see https://github.com/projectdiscovery/martian/issues/298
	res.Request = req

	if err := p.resmod.ModifyResponse(res); err != nil {
		log.Errorf("martian: error modifying response: %v", err)
		proxyutil.Warning(res.Header, err)
	}
	if session.Hijacked() {
		log.Debugf("martian: connection hijacked by response modifier")
		return nil
	}
	if res.StatusCode == http.StatusSwitchingProtocols {
		return relayUpgrade(res, conn, brw)
	}

	var closing error
	if req.Close || res.Close || p.Closing() {
		log.Debugf("martian: received close request: %v", req.RemoteAddr)
		res.Close = true
		closing = errClose
	}

	// check if conn is a traffic shaped connection.
	if ptsconn, ok := conn.(*trafficshape.Conn); ok {
		ptsconn.Context = &trafficshape.Context{}
		// Check if the request URL matches any URLRegex in Shapes. If so, set the connections's Context
		// with the required information, so that the Write() method of the Conn has access to it.
		for urlregex, buckets := range ptsconn.LocalBuckets {
			if match, _ := regexp.MatchString(urlregex, req.URL.String()); match {
				if rangeStart := proxyutil.GetRangeStart(res); rangeStart > -1 {
					dump, err := httputil.DumpResponse(res, false)
					if err != nil {
						return err
					}
					ptsconn.Context = &trafficshape.Context{
						Shaping:            true,
						Buckets:            buckets,
						GlobalBucket:       ptsconn.GlobalBuckets[urlregex],
						URLRegex:           urlregex,
						RangeStart:         rangeStart,
						ByteOffset:         rangeStart,
						HeaderLen:          int64(len(dump)),
						HeaderBytesWritten: 0,
					}
					// Get the next action to perform, if there.
					ptsconn.Context.NextActionInfo = ptsconn.GetNextActionFromByte(rangeStart)
					// Check if response lies in a throttled byte range.
					ptsconn.Context.ThrottleContext = ptsconn.GetCurrentThrottle(rangeStart)
					if ptsconn.Context.ThrottleContext.ThrottleNow {
						ptsconn.Context.Buckets.WriteBucket.SetCapacity(
							ptsconn.Context.ThrottleContext.Bandwidth)
					}
					log.Infof(
						"trafficshape: Request %s with Range Start: %d matches a Shaping request %s. Enforcing Traffic shaping.",
						req.URL, rangeStart, urlregex)
				}
				break
			}
		}
	}

	// if original response was a chunked encoding preserve it
	if wasChunked {
		res.ContentLength = -1
		res.TransferEncoding = []string{"chunked"}
		res.Close = false
	}

	if res.Request.Method == http.MethodConnect {
		res.ContentLength = -1
	}
	if streaming {
		err = res.Write(flushWriter{brw.Writer})
	} else {
		err = res.Write(brw)
	}
	if err != nil {
		log.Errorf("martian: got error while writing response back to client: %v", err)
		if _, ok := err.(*trafficshape.ErrForceClose); ok {
			closing = errClose
		}
		// closes if upstream stop responding, or on any error mid-body while
		// streaming since part of the response has already reached the client
		if streaming || errors.Is(err, io.ErrUnexpectedEOF) {
			closing = errClose
		}
	}
	err = brw.Flush()
	if err != nil {
		log.Debugf("martian: got error while flushing response back to client: %v", err)
		if _, ok := err.(*trafficshape.ErrForceClose); ok {
			closing = errClose
		}
	}
	return closing
}

// bufferBody reads a chunked body into memory and switches the response to
// a known length, so response modifiers see the body whole.
func bufferBody(res *http.Response) {
	bin, err := io.ReadAll(res.Body)
	if err != nil && err != io.EOF {
		log.Errorf("martian: failed to read chunked response got %v", err)
	}
	res.TransferEncoding = nil
	res.ContentLength = int64(len(bin))
	res.Body = io.NopCloser(bytes.NewReader(bin))
}

// relayUpgrade writes a 101 response and copies bytes both ways between the
// client and the upgraded upstream connection until either side closes. It
// uses res.Body as the upstream after response modifiers ran, so a modifier
// can wrap it to observe the upgraded traffic.
func relayUpgrade(res *http.Response, conn net.Conn, brw *bufio.ReadWriter) error {
	upstream, ok := res.Body.(io.ReadWriteCloser)
	if !ok {
		return errors.New("martian: 101 response body is not writable")
	}
	res.Body = nil
	res.ContentLength = 0
	if err := res.Write(brw); err != nil {
		return err
	}
	if err := brw.Flush(); err != nil {
		return err
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, brw.Reader)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, upstream)
		done <- struct{}{}
	}()
	<-done
	_ = upstream.Close()
	_ = conn.Close()
	<-done
	return errClose
}

// flushWriter flushes after every write so each chunk reaches the client
// as soon as it is received.
type flushWriter struct{ w *bufio.Writer }

func (f flushWriter) Write(b []byte) (int, error) {
	n, err := f.w.Write(b)
	if err != nil {
		return n, err
	}
	return n, f.w.Flush()
}

func isUpgradeRequest(r *http.Request) bool {
	return r.Header.Get("Upgrade") != "" && httpguts.HeaderValuesContainsToken(r.Header["Connection"], "upgrade")
}

// Checks whether chunked is part of the encodings stack. (taken from std lib)
func chunked(te []string) bool { return len(te) > 0 && te[0] == "chunked" }

// A peekedConn subverts the net.Conn.Read implementation, primarily so that
// sniffed bytes can be transparently prepended.
type peekedConn struct {
	net.Conn
	r io.Reader
}

// Read allows control over the embedded net.Conn's read data. By using an
// io.MultiReader one can read from a conn, and then replace what they read, to
// be read again.
func (c *peekedConn) Read(buf []byte) (int, error) { return c.r.Read(buf) }

func (p *Proxy) roundTrip(ctx *Context, req *http.Request) (*http.Response, error) {
	if ctx.SkippingRoundTrip() {
		log.Debugf("martian: skipping round trip")
		return proxyutil.NewResponse(200, nil, req), nil
	}

	return p.roundTripper.RoundTrip(req)
}

func (p *Proxy) connect(req *http.Request) (*http.Response, net.Conn, error) {
	if p.proxyURL == nil {
		log.Debugf("martian: CONNECT to host directly: %s", req.URL.Host)
		conn, err := p.dialContext(req.Context(), "tcp", req.URL.Host)
		if err != nil {
			return nil, nil, err
		}
		return proxyutil.NewResponse(http.StatusOK, nil, req), conn, nil
	}

	log.Debugf("martian: CONNECT with downstream proxy: %s", p.proxyURL.Host)
	switch p.proxyURL.Scheme {
	case "socks5", "socks5h":
		dialer, err := proxy.FromURL(p.proxyURL, contextDialer(p.dialContext))
		if err != nil {
			return nil, nil, err
		}
		conn, err := dialer.Dial("tcp", req.URL.Host)
		if err != nil {
			return nil, nil, err
		}
		return proxyutil.NewResponse(http.StatusOK, nil, req), conn, nil
	case "", "http", "https":
		return p.connectViaHTTPProxy(req)
	default:
		return nil, nil, fmt.Errorf("unsupported downstream proxy scheme %q", p.proxyURL.Scheme)
	}
}

// connectViaHTTPProxy forwards the CONNECT to an HTTP downstream proxy and
// returns its response, so the client sees the downstream proxy's verdict.
func (p *Proxy) connectViaHTTPProxy(req *http.Request) (*http.Response, net.Conn, error) {
	conn, err := p.dialContext(req.Context(), "tcp", p.proxyURL.Host)
	if err != nil {
		return nil, nil, err
	}
	if p.proxyURL.Scheme == "https" {
		var cfg *tls.Config
		if tr, ok := p.roundTripper.(*http.Transport); ok {
			cfg = tr.TLSClientConfig.Clone()
		}
		if cfg == nil {
			cfg = &tls.Config{}
		}
		if cfg.ServerName == "" {
			cfg.ServerName = p.proxyURL.Hostname()
		}
		tlsconn := tls.Client(conn, cfg)
		if err := tlsconn.HandshakeContext(req.Context()); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		conn = tlsconn
	}
	creq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: req.URL.Host},
		Host:   req.URL.Host,
		Header: make(http.Header),
	}
	if u := p.proxyURL.User; u != nil {
		password, _ := u.Password()
		creq.SetBasicAuth(u.Username(), password)
		creq.Header.Set("Proxy-Authorization", creq.Header.Get("Authorization"))
		creq.Header.Del("Authorization")
	}
	if err := creq.Write(conn); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, creq)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	res.Request = req
	// Tunnel bytes the downstream sent right after its response may already
	// be buffered in br.
	return res, &peekedConn{conn, br}, nil
}

// contextDialer adapts a DialFunc to the proxy.Dialer interfaces so SOCKS
// tunnels use the same dialer as direct connections.
type contextDialer DialFunc

func (d contextDialer) Dial(network, addr string) (net.Conn, error) {
	return d(context.Background(), network, addr)
}

func (d contextDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d(ctx, network, addr)
}
