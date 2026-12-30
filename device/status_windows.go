package device

import (
	"errors"

	"golang.org/x/sys/windows"
)

// Winsock reports its own error codes, which don't match the syscall errno values.
func classifyPlatformSendError(err error) (StatusReason, bool) {
	switch {
	case errors.Is(err, windows.WSAENETUNREACH),
		errors.Is(err, windows.WSAEHOSTUNREACH),
		errors.Is(err, windows.WSAEADDRNOTAVAIL),
		errors.Is(err, windows.WSAENETDOWN):
		return StatusReasonSendUnreachable, true
	case errors.Is(err, windows.WSAEAFNOSUPPORT):
		return StatusReasonSendAddressFamily, true
	case errors.Is(err, windows.WSAEACCES):
		return StatusReasonSendBlocked, true
	default:
		return 0, false
	}
}
