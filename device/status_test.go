package device

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

type statusLog struct {
	mu     sync.Mutex
	events []StatusEvent
}

func (l *statusLog) record(ev StatusEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, ev)
}

func (l *statusLog) all() []StatusEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]StatusEvent(nil), l.events...)
}

func (l *statusLog) last() (StatusEvent, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.events) == 0 {
		return StatusEvent{}, false
	}
	return l.events[len(l.events)-1], true
}

// waitFor waits until an event matching match arrives, and returns it.
func (l *statusLog) waitFor(t *testing.T, timeout time.Duration, what string, match func(StatusEvent) bool) StatusEvent {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, ev := range l.all() {
			if match(ev) {
				return ev
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no %s event within %v, got %+v", what, timeout, l.all())
	return StatusEvent{}
}

func newHealthTestPeer(t *testing.T) (*Peer, *statusLog) {
	t.Helper()
	log := &statusLog{}
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, ""), log.record)
	t.Cleanup(dev.Close)
	return addHealthTestPeer(t, dev), log
}

func addHealthTestPeer(t *testing.T, dev *Device) *Peer {
	t.Helper()
	var pk NoisePublicKey
	if _, err := rand.Read(pk[:]); err != nil {
		t.Fatal(err)
	}
	peer, err := dev.NewPeer(pk)
	if err != nil {
		t.Fatal(err)
	}
	return peer
}

func TestHealthReportsOnlyChanges(t *testing.T) {
	peer, log := newHealthTestPeer(t)

	if _, _, ok := peer.health(); ok {
		t.Fatal("a new peer should have no reported health")
	}

	peer.healthRetryTick()
	peer.healthRetryTick()
	peer.healthDataQueued()
	peer.healthRetryTick()
	peer.healthRetryTick()
	peer.healthReceived()
	peer.healthReceived()

	want := []StatusEvent{
		{Peer: peer.handshake.remoteStatic, Code: StatusUnhealthy, Reason: StatusReasonNoResponse},
		{Peer: peer.handshake.remoteStatic, Code: StatusUnhealthy, Reason: StatusReasonNoResponse, Active: true},
		{Peer: peer.handshake.remoteStatic, Code: StatusHealthy},
	}
	got := log.all()
	if len(got) != len(want) {
		t.Fatalf("got %d events %+v, want %+v", len(got), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("event %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestHealthRetryTickSkipsWhilePacketsArrive(t *testing.T) {
	peer, log := newHealthTestPeer(t)

	peer.healthReceived()
	// Packets keep arriving on the current keys while a rekey goes unanswered
	peer.healthRetryTick()
	peer.healthReceived()
	peer.healthRetryTick()
	if n := len(log.all()); n != 1 {
		t.Fatalf("got %d events %+v, want only the first healthy", n, log.all())
	}

	// Nothing arrived since the last tick
	peer.healthRetryTick()
	if ev, _ := log.last(); ev.Code != StatusUnhealthy {
		t.Fatalf("last event %+v, want unhealthy", ev)
	}
}

func TestHealthSeriesIgnoresEarlierPackets(t *testing.T) {
	peer, log := newHealthTestPeer(t)

	peer.healthReceived()
	peer.healthSeriesStarted()
	peer.healthRetryTick()
	if ev, _ := log.last(); ev.Code != StatusUnhealthy || ev.Reason != StatusReasonNoResponse {
		t.Fatalf("last event %+v, want unhealthy no_response", ev)
	}
}

func TestHealthHandshakeClearsActive(t *testing.T) {
	peer, log := newHealthTestPeer(t)

	peer.healthDataQueued()
	peer.healthHandshakeComplete()
	peer.healthRetryTick()
	if ev, _ := log.last(); ev.Active {
		t.Fatalf("last event %+v, want inactive after a completed handshake", ev)
	}
}

func TestHealthReasons(t *testing.T) {
	peer, log := newHealthTestPeer(t)

	unreachable := fmt.Errorf("sendto: %w", syscall.ENETUNREACH)
	peer.healthSendResult(unreachable)
	peer.healthState.rejected.Store(true)
	peer.healthRetryTick()
	ev, _ := log.last()
	if ev.Reason != StatusReasonSendUnreachable || !errors.Is(ev.Err, syscall.ENETUNREACH) {
		t.Fatalf("event %+v, want send_unreachable with the send error, ahead of rejected", ev)
	}

	peer.healthSendResult(nil)
	peer.healthState.rejected.Store(true)
	peer.healthState.busy.Store(true)
	peer.healthRetryTick()
	if ev, _ := log.last(); ev.Reason != StatusReasonRejected || ev.Err != nil {
		t.Fatalf("event %+v, want rejected ahead of busy", ev)
	}

	peer.healthState.busy.Store(true)
	peer.healthRetryTick()
	if ev, _ := log.last(); ev.Reason != StatusReasonBusy {
		t.Fatalf("event %+v, want busy", ev)
	}

	// The flags last one tick
	peer.healthRetryTick()
	if ev, _ := log.last(); ev.Reason != StatusReasonNoResponse {
		t.Fatalf("event %+v, want no_response once the flags are used", ev)
	}
}

func TestClassifySendError(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want StatusReason
	}{
		{syscall.ENETUNREACH, StatusReasonSendUnreachable},
		{syscall.EHOSTUNREACH, StatusReasonSendUnreachable},
		{syscall.EADDRNOTAVAIL, StatusReasonSendUnreachable},
		{syscall.EAFNOSUPPORT, StatusReasonSendAddressFamily},
		{syscall.EPERM, StatusReasonSendBlocked},
		{syscall.EACCES, StatusReasonSendBlocked},
		{errors.New("no known endpoint for peer"), StatusReasonSendFailed},
	} {
		if got := classifySendError(fmt.Errorf("wrapped: %w", tc.err)); got != tc.want {
			t.Errorf("classifySendError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// Reports from the receive path and the retry timer race. Whatever order they run in, the last
// event the callback saw must match the peer's reported state.
func TestHealthConcurrentReportsStayOrdered(t *testing.T) {
	log := &statusLog{}
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, ""), log.record)
	t.Cleanup(dev.Close)
	for range 200 {
		peer := addHealthTestPeer(t, dev)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 50 {
				peer.healthReceived()
			}
		}()
		go func() {
			defer wg.Done()
			for range 50 {
				peer.healthRetryTick()
			}
		}()
		wg.Wait()
		last, ok := log.last()
		code, reason, reported := peer.health()
		if ok != reported || (ok && (last.Peer != peer.handshake.remoteStatic || last.Code != code || last.Reason != reason)) {
			t.Fatalf("last event %+v, reported %v %v %v", last, code, reason, reported)
		}
		dev.RemovePeer(peer.handshake.remoteStatic)
	}
}

func TestHealthInUAPI(t *testing.T) {
	peer, _ := newHealthTestPeer(t)
	get := func() string {
		uapi, err := peer.device.IpcGet()
		if err != nil {
			t.Fatal(err)
		}
		return uapi
	}

	if uapi := get(); strings.Contains(uapi, "health") {
		t.Fatalf("health shown before the first report:\n%s", uapi)
	}

	peer.healthRetryTick()
	if uapi := get(); !strings.Contains(uapi, "health=unhealthy\nhealth_reason=no_response\n") {
		t.Fatalf("missing unhealthy health:\n%s", uapi)
	}

	peer.healthReceived()
	uapi := get()
	if !strings.Contains(uapi, "health=healthy\n") || strings.Contains(uapi, "health_reason") {
		t.Fatalf("want healthy without a reason:\n%s", uapi)
	}
}

// fastTimings makes handshakes retry every second so the tests run quickly.
var fastTimings = []string{"rekey_timeout", "1", "keepalive_timeout", "1"}

func peerKey(t *testing.T, dev *Device) NoisePublicKey {
	t.Helper()
	dev.peers.RLock()
	defer dev.peers.RUnlock()
	for pk := range dev.peers.keyMap {
		return pk
	}
	t.Fatal("device has no peer")
	return NoisePublicKey{}
}

func TestHealthTwoDevicesNoResponse(t *testing.T) {
	log := &statusLog{}
	pair := genTestPairWithStatus(t, true, [2]StatusCallback{nil, log.record}, fastTimings...)
	peer0 := peerKey(t, pair[1].dev)

	// pair[1] sends to pair[0]
	pair.Send(t, Ping, nil)
	log.waitFor(t, 5*time.Second, "healthy", func(ev StatusEvent) bool {
		return ev.Peer == peer0 && ev.Code == StatusHealthy
	})

	if err := pair[0].dev.Down(); err != nil {
		t.Fatal(err)
	}
	pair[1].tun.Outbound <- tuntest.Ping(pair[0].ip, pair[1].ip)
	ev := log.waitFor(t, 10*time.Second, "unhealthy", func(ev StatusEvent) bool {
		return ev.Peer == peer0 && ev.Code == StatusUnhealthy
	})
	if ev.Reason != StatusReasonNoResponse || !ev.Active {
		t.Fatalf("event %+v, want active no_response", ev)
	}

	if err := pair[0].dev.Up(); err != nil {
		t.Fatal(err)
	}
	pair[1].tun.Outbound <- tuntest.Ping(pair[0].ip, pair[1].ip)
	log.waitFor(t, 10*time.Second, "healthy again", func(ev StatusEvent) bool {
		last, _ := log.last()
		return last.Peer == peer0 && last.Code == StatusHealthy
	})
}

func TestHealthTwoDevicesRejected(t *testing.T) {
	log := &statusLog{}
	pair := genTestPairWithStatus(t, true, [2]StatusCallback{nil, log.record}, fastTimings...)
	peer0 := peerKey(t, pair[1].dev)

	// A preshared key only pair[1] has makes every handshake response fail authentication
	var psk [32]byte
	if _, err := rand.Read(psk[:]); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf("public_key=%s\npreshared_key=%s\n", hex.EncodeToString(peer0[:]), hex.EncodeToString(psk[:]))
	if err := pair[1].dev.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}

	pair[1].tun.Outbound <- tuntest.Ping(pair[0].ip, pair[1].ip)
	ev := log.waitFor(t, 10*time.Second, "unhealthy", func(ev StatusEvent) bool {
		return ev.Peer == peer0 && ev.Code == StatusUnhealthy
	})
	if ev.Reason != StatusReasonRejected || !ev.Active {
		t.Fatalf("event %+v, want active rejected", ev)
	}
}

// A handshake forced on a peer with no new data, as recovery does, must report the peer as
// inactive, and on the first unanswered attempt rather than a later one.
func TestHealthTwoDevicesForcedHandshakeIsInactive(t *testing.T) {
	log := &statusLog{}
	// Slow enough retries that the first and second attempts can be told apart
	pair := genTestPairWithStatus(t, true, [2]StatusCallback{nil, log.record}, "rekey_timeout", "3")
	peer0 := peerKey(t, pair[1].dev)

	pair.Send(t, Ping, nil)
	log.waitFor(t, 5*time.Second, "healthy", func(ev StatusEvent) bool {
		return ev.Peer == peer0 && ev.Code == StatusHealthy
	})

	if err := pair[0].dev.Down(); err != nil {
		t.Fatal(err)
	}
	// An initiation within rekey_timeout of the last one is not sent
	time.Sleep(3500 * time.Millisecond)
	start := time.Now()
	if err := pair[1].dev.LookupPeer(peer0).SendHandshakeInitiation(false); err != nil {
		t.Fatal(err)
	}
	ev := log.waitFor(t, 10*time.Second, "unhealthy", func(ev StatusEvent) bool {
		return ev.Peer == peer0 && ev.Code == StatusUnhealthy
	})
	if ev.Active {
		t.Errorf("event %+v, want inactive, no data was queued since the handshake", ev)
	}
	// The first retry tick comes about 3 s after the initiation, the second about 6 s after
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("unhealthy after %v, want it on the first unanswered attempt", elapsed)
	}
}
