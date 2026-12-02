package martian

import (
	"net"
	"sync"
	"testing"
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
