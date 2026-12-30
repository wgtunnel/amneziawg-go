//go:build !windows

package device

func classifyPlatformSendError(error) (StatusReason, bool) {
	return 0, false
}
