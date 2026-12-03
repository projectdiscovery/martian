package martian

import (
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestCloseWhileAcceptingConnections(t *testing.T) {
	for i := 0; i < 300; i++ {
		p := NewProxy()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { defer close(done); _ = p.Serve(l) }()

		var wg sync.WaitGroup
		for j := 0; j < 20; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if c, err := net.Dial("tcp", l.Addr().String()); err == nil {
					_ = c.Close()
				}
			}()
		}
		p.Close()
		wg.Wait()
		_ = l.Close()
		<-done
	}
}

type gatedRoundTripper struct {
	entered chan struct{}
	release chan struct{}
}

func (rt *gatedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	close(rt.entered)
	<-rt.release
	return &http.Response{
		StatusCode: http.StatusOK,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{},
		Body:       http.NoBody,
		Request:    req,
	}, nil
}

func TestCloseRejectsLateConnectionWhileDraining(t *testing.T) {
	p := NewProxy()
	rt := &gatedRoundTripper{entered: make(chan struct{}), release: make(chan struct{})}
	p.SetRoundTripper(rt)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() { defer close(served); _ = p.Serve(l) }()

	first, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err := first.Write([]byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	<-rt.entered

	closed := make(chan struct{})
	go func() { defer close(closed); p.Close() }()
	for !p.Closing() {
		time.Sleep(time.Millisecond)
	}

	late, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close()
	if err := late.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err = late.Read(make([]byte, 1))
	if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
		t.Fatal("late connection was not closed while an earlier request was draining")
	}
	if err == nil {
		t.Fatal("late connection: got data, want it closed")
	}

	select {
	case <-closed:
		t.Fatal("Close returned before the in-flight request finished")
	default:
	}

	close(rt.release)
	<-closed
	<-served
}
