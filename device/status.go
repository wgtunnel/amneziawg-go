package device

import (
	"errors"
	"sync"
	"sync/atomic"
	"syscall"
)

// StatusCode is a peer's health.
type StatusCode int32

const (
	StatusHealthy   StatusCode = 0
	StatusUnhealthy StatusCode = 1
)

func (c StatusCode) String() string {
	switch c {
	case StatusHealthy:
		return "healthy"
	case StatusUnhealthy:
		return "unhealthy"
	default:
		return "unknown"
	}
}

// StatusReason is why a peer is unhealthy. It is StatusReasonNone while the peer is healthy.
type StatusReason int32

const (
	StatusReasonNone StatusReason = iota
	// Handshake initiations were sent, but nothing valid came back.
	StatusReasonNoResponse
	// The last initiation could not be sent because there is no route to the endpoint.
	StatusReasonSendUnreachable
	// The last initiation could not be sent because the endpoint's address family is not
	// available, such as an IPv6 endpoint on a network without IPv6.
	StatusReasonSendAddressFamily
	// The system refused to send the last initiation, such as a firewall rule.
	StatusReasonSendBlocked
	// The last initiation could not be sent for another reason.
	StatusReasonSendFailed
	// A handshake response came back but failed authentication, such as a wrong server key
	// or preshared key.
	StatusReasonRejected
	// The endpoint answered with a cookie reply, so it is under load and rate limiting.
	StatusReasonBusy
)

func (r StatusReason) String() string {
	switch r {
	case StatusReasonNone:
		return "none"
	case StatusReasonNoResponse:
		return "no_response"
	case StatusReasonSendUnreachable:
		return "send_unreachable"
	case StatusReasonSendAddressFamily:
		return "send_address_family"
	case StatusReasonSendBlocked:
		return "send_blocked"
	case StatusReasonSendFailed:
		return "send_failed"
	case StatusReasonRejected:
		return "rejected"
	case StatusReasonBusy:
		return "busy"
	default:
		return "unknown"
	}
}

// StatusEvent reports one peer's health. It is sent only when Code, Reason or Active changes
// for that peer.
type StatusEvent struct {
	Peer   NoisePublicKey
	Code   StatusCode
	Reason StatusReason
	// Active is set when the peer had data to send since its last completed handshake. A peer
	// that only retries handshakes for keepalives is not active.
	Active bool
	// Err is the send error behind a Send reason, and nil otherwise. Its text can include the
	// endpoint address.
	Err error
}

// StatusCallback receives peer health changes. Calls for one peer are serialized and arrive in
// the order the changes happened. It must not call back into the device.
type StatusCallback func(StatusEvent)

// healthUnknown is the reported state before a peer's first report.
const healthUnknown = ^uint32(0)

func packHealth(code StatusCode, reason StatusReason, active bool) uint32 {
	state := uint32(code)&0xff | (uint32(reason)&0xff)<<8
	if active {
		state |= 1 << 16
	}
	return state
}

func unpackHealth(state uint32) (StatusCode, StatusReason, bool) {
	return StatusCode(state & 0xff), StatusReason(state >> 8 & 0xff), state&(1<<16) != 0
}

var healthyState = packHealth(StatusHealthy, StatusReasonNone, false)

// peerHealth holds what a peer's health is decided from. Packets only set flags, and a failure
// is decided once per handshake retry, so a busy or noisy peer costs at most one report per
// retry.
type peerHealth struct {
	// Held while deciding and sending a report, so reports reach the callback in order.
	mu       sync.Mutex
	reported atomic.Uint32

	// An authenticated packet arrived since the last retry tick.
	rxSinceTick atomic.Bool
	// Data from the TUN was queued since the last completed handshake.
	dataSinceHandshake atomic.Bool
	// The last initiation's send error, nil after a successful send.
	sendErr atomic.Pointer[error]
	// A handshake response that failed authentication arrived since the last retry tick.
	rejected atomic.Bool
	// A cookie reply arrived since the last retry tick.
	busy atomic.Bool
}

func (h *peerHealth) reset() {
	h.reported.Store(healthUnknown)
	h.rxSinceTick.Store(false)
	h.dataSinceHandshake.Store(false)
	h.sendErr.Store(nil)
	h.rejected.Store(false)
	h.busy.Store(false)
}

// health returns the last reported state, and false before the first report.
func (peer *Peer) health() (StatusCode, StatusReason, bool) {
	state := peer.healthState.reported.Load()
	if state == healthUnknown {
		return 0, 0, false
	}
	code, reason, _ := unpackHealth(state)
	return code, reason, true
}

// healthReceived is called for every authenticated packet from the peer.
func (peer *Peer) healthReceived() {
	h := &peer.healthState
	if !h.rxSinceTick.Load() {
		h.rxSinceTick.Store(true)
	}
	if h.reported.Load() == healthyState {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	peer.reportHealthLocked(StatusEvent{Code: StatusHealthy})
}

// healthDataQueued is called when data from the TUN is queued for the peer.
func (peer *Peer) healthDataQueued() {
	if !peer.healthState.dataSinceHandshake.Load() {
		peer.healthState.dataSinceHandshake.Store(true)
	}
}

func (peer *Peer) healthHandshakeComplete() {
	if peer.healthState.dataSinceHandshake.Load() {
		peer.healthState.dataSinceHandshake.Store(false)
	}
}

// healthSeriesStarted is called when a new series of handshake attempts sends its first
// initiation. Packets from before the series say nothing about it.
func (peer *Peer) healthSeriesStarted() {
	peer.healthState.rxSinceTick.Store(false)
}

func (peer *Peer) healthSendResult(err error) {
	if err == nil {
		if peer.healthState.sendErr.Load() != nil {
			peer.healthState.sendErr.Store(nil)
		}
		return
	}
	peer.healthState.sendErr.Store(&err)
}

// healthRetryTick is called each time a handshake attempt goes unanswered, before the next
// initiation is sent.
func (peer *Peer) healthRetryTick() {
	h := &peer.healthState
	h.mu.Lock()
	defer h.mu.Unlock()

	rx := h.rxSinceTick.Swap(false)
	rejected := h.rejected.Swap(false)
	busy := h.busy.Swap(false)
	if rx {
		// Packets still arrive on the current keys, so the handshake is only slow, such as an
		// unanswered rekey while data keeps flowing.
		return
	}

	ev := StatusEvent{Code: StatusUnhealthy, Active: h.dataSinceHandshake.Load()}
	switch errp := h.sendErr.Load(); {
	case errp != nil:
		ev.Reason = classifySendError(*errp)
		ev.Err = *errp
	case rejected:
		ev.Reason = StatusReasonRejected
	case busy:
		ev.Reason = StatusReasonBusy
	default:
		ev.Reason = StatusReasonNoResponse
	}
	peer.reportHealthLocked(ev)
}

func (peer *Peer) reportHealthLocked(ev StatusEvent) {
	state := packHealth(ev.Code, ev.Reason, ev.Active)
	if peer.healthState.reported.Load() == state {
		return
	}
	peer.healthState.reported.Store(state)
	cb := peer.device.statusCB
	if cb == nil {
		return
	}
	// remoteStatic is set when the peer is created and never changes.
	ev.Peer = peer.handshake.remoteStatic
	cb(ev)
}

func classifySendError(err error) StatusReason {
	if reason, ok := classifyPlatformSendError(err); ok {
		return reason
	}
	switch {
	case errors.Is(err, syscall.ENETUNREACH),
		errors.Is(err, syscall.EHOSTUNREACH),
		errors.Is(err, syscall.EADDRNOTAVAIL),
		errors.Is(err, syscall.ENETDOWN):
		return StatusReasonSendUnreachable
	case errors.Is(err, syscall.EAFNOSUPPORT):
		return StatusReasonSendAddressFamily
	case errors.Is(err, syscall.EPERM),
		errors.Is(err, syscall.EACCES):
		return StatusReasonSendBlocked
	default:
		return StatusReasonSendFailed
	}
}
