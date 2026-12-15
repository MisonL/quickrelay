package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"sync/atomic"
	"time"

	"github.com/MisonL/quickrelay/internal/proto"
)

// Reporter streams command audit records to the relay over the session's
// WebSocket. A failed report is retried once, then dropped and counted; it
// never blocks the command stream.
type Reporter struct {
	conn    *Conn
	logger  *log.Logger
	dropped atomic.Int64
	now     func() time.Time
}

// NewReporter builds a reporter bound to a live host connection.
func NewReporter(conn *Conn) *Reporter {
	return &Reporter{
		conn:   conn,
		logger: log.Default(),
		now:    time.Now,
	}
}

type cmdAudit struct {
	TextSHA256 string `json:"text_sha256"`
	Text       string `json:"text"`
	Exit       int    `json:"exit"`
	TS         string `json:"ts"`
}

// ReportCommand sends one command record. Records contain the command text
// because audit lives on the relay, never on the user machine.
func (r *Reporter) ReportCommand(text string, exit int) {
	sum := sha256.Sum256([]byte(text))
	raw, err := json.Marshal(cmdAudit{
		TextSHA256: hex.EncodeToString(sum[:]),
		Text:       text,
		Exit:       exit,
		TS:         r.now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		r.dropped.Add(1)
		return
	}
	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = r.conn.pc.WriteFrame(ctx, proto.Frame{Type: proto.FrameCmd, JSON: raw})
		cancel()
		if err == nil {
			return
		}
	}
	r.dropped.Add(1)
	r.logger.Printf("host: audit report dropped")
}

// Dropped reports how many audit records could not be delivered.
func (r *Reporter) Dropped() int64 {
	return r.dropped.Load()
}
