package relay

// PendingRecordCount reports how many in-flight audit records the handler
// still tracks for one session. It lives in an internal test file so the
// external test binary (package relay_test) can assert that a settled record
// frees its pending slot; nothing outside tests uses it.
func PendingRecordCount(h *Handler, sessionID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.pending[sessionID])
}
