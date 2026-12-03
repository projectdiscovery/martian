package martian

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestStreamChunkedResponses(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "data: second\n\n")
	}))
	defer upstream.Close()

	for _, stream := range []bool{true, false} {
		p := NewProxy()
		p.Miscellaneous.StreamChunkedResponses = stream
		p.SetRoundTripper(&http.Transport{})
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = p.Serve(l) }()
		proxyURL, _ := url.Parse("http://" + l.Addr().String())
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

		gotFirst := make(chan string, 1)
		go func() {
			res, err := client.Get(upstream.URL)
			if err != nil {
				gotFirst <- err.Error()
				return
			}
			defer res.Body.Close()
			line, _ := bufio.NewReader(res.Body).ReadString('\n')
			gotFirst <- line
		}()

		select {
		case line := <-gotFirst:
			if !stream {
				t.Errorf("buffered mode delivered %q before the stream ended", line)
			} else if line != "data: first\n" {
				t.Errorf("first line = %q", line)
			}
		case <-time.After(2 * time.Second):
			if stream {
				t.Error("streaming mode held the first event until the stream ended")
			}
		}
		release <- struct{}{}
		if !stream {
			<-gotFirst
		}
		_ = l.Close()
		p.Close()
	}
}

func TestStreamChunkedResponsesClosesOnBodyError(t *testing.T) {
	ul, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	go func() {
		c, err := ul.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = http.ReadRequest(bufio.NewReader(c))
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\nzz\r\n")
		time.Sleep(5 * time.Second)
	}()

	p := NewProxy()
	p.Miscellaneous.StreamChunkedResponses = true
	p.SetRoundTripper(&http.Transport{})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	defer l.Close()
	go func() { _ = p.Serve(l) }()

	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", ul.Addr(), ul.Addr())
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err = io.ReadAll(conn)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("proxy kept the client connection open after an invalid upstream chunk")
	}
}
