package netstack

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Closing while packets are still being written out must neither panic nor hang.
func TestCloseWhileWriting(t *testing.T) {
	for i := 0; i < 300; i++ {
		dev, tnet, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.2")}, nil, 1420)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("10.9.0.1:9"))
		if err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				payload := make([]byte, 512)
				for {
					select {
					case <-stop:
						return
					default:
					}
					if _, err := conn.Write(payload); err != nil {
						return
					}
				}
			}()
		}
		// Reads a few packets, then stops reading, as the device's reader does when it shuts down
		bufs := [][]byte{make([]byte, 2000)}
		sizes := []int{0}
		for r := 0; r < 3; r++ {
			if _, err := dev.Read(bufs, sizes, 0); err != nil {
				t.Fatal(err)
			}
		}
		closed := make(chan struct{})
		go func() { dev.Close(); close(closed) }()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatalf("iteration %d: Close did not return", i)
		}
		close(stop)
		conn.Close()
		wg.Wait()
	}
}

// TCP connects send while holding their endpoint's lock. Close must still return.
func TestCloseWhileConnecting(t *testing.T) {
	for i := 0; i < 200; i++ {
		dev, tnet, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.2")}, nil, 1420)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		for w := 0; w < 8; w++ {
			go func() {
				for ctx.Err() == nil {
					c, err := tnet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.9.0.1:80"))
					if err == nil {
						c.Close()
					}
				}
			}()
		}
		time.Sleep(2 * time.Millisecond)
		// Nobody reads, so senders block in WriteNotify
		closed := make(chan struct{})
		go func() { dev.Close(); close(closed) }()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatalf("iteration %d: Close did not return", i)
		}
		cancel()
	}
}
