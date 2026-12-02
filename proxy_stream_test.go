package martian

import (
	"bufio"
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
