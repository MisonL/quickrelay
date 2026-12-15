package proto

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// FrameConn is the WebSocket framing layer used by relay, host and agent.
// ReadFrame dispatches on the arriving WebSocket message type; WriteFrame
// chooses text for control frames and binary for byte-stream payloads.
type FrameConn interface {
	ReadFrame(ctx context.Context) (Frame, error)
	WriteFrame(ctx context.Context, f Frame) error
	Close(reason string) error
}

// messageConn is the message-level WebSocket API (implemented by
// *websocket.Conn and by the test double).
type messageConn interface {
	Read(ctx context.Context) (websocket.MessageType, []byte, error)
	Write(ctx context.Context, typ websocket.MessageType, p []byte) error
}

type wsFrameConn struct {
	mc messageConn
	ws *websocket.Conn
	// mu serializes control-frame and stream-frame writers that share one
	// connection (relay acks vs. bridged SSH bytes).
	mu sync.Mutex
}

// NewFrameConn wraps a live WebSocket connection. The inbound read limit is
// the protocol's fixed 1 MiB binary ceiling, enforced by the WebSocket layer
// before a message is buffered in memory.
func NewFrameConn(ws *websocket.Conn) FrameConn {
	ws.SetReadLimit(MaxBinaryFrame)
	return &wsFrameConn{mc: ws, ws: ws}
}

func newFrameConnForTest(mc messageConn) FrameConn {
	return &wsFrameConn{mc: mc}
}

// ReadFrame reads the next WebSocket message as a Frame.
func (c *wsFrameConn) ReadFrame(ctx context.Context) (Frame, error) {
	typ, data, err := c.mc.Read(ctx)
	if err != nil {
		return Frame{}, err
	}
	switch typ {
	case websocket.MessageBinary:
		if len(data) > MaxBinaryFrame {
			return Frame{}, fmt.Errorf("proto: binary frame of %d bytes exceeds limit of %d", len(data), MaxBinaryFrame)
		}
		return Frame{Type: FrameData, Binary: data}, nil
	case websocket.MessageText:
		return decodeControlFrame(data)
	default:
		return Frame{}, fmt.Errorf("proto: unexpected websocket message type %d", typ)
	}
}

func decodeControlFrame(data []byte) (Frame, error) {
	if len(data) > MaxControlFrame {
		return Frame{}, fmt.Errorf("proto: control frame of %d bytes exceeds limit of %d", len(data), MaxControlFrame)
	}
	var wf wireFrame
	if err := json.Unmarshal(data, &wf); err != nil {
		return Frame{}, fmt.Errorf("proto: malformed control frame: %w", err)
	}
	if wf.Type == "" {
		return Frame{}, fmt.Errorf("proto: control frame missing type")
	}
	if wf.Type == FrameData {
		return Frame{}, fmt.Errorf("proto: binary payload must not use the %q control type", FrameData)
	}
	return Frame{Type: wf.Type, Seq: wf.Seq, JSON: wf.Data}, nil
}

// WriteFrame sends one Frame as a WebSocket message.
func (c *wsFrameConn) WriteFrame(ctx context.Context, f Frame) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if f.Binary != nil {
		if f.Type != "" && f.Type != FrameData {
			return fmt.Errorf("proto: binary frame must not carry control type %q", f.Type)
		}
		if len(f.Binary) > MaxBinaryFrame {
			return fmt.Errorf("proto: binary frame of %d bytes exceeds limit of %d", len(f.Binary), MaxBinaryFrame)
		}
		return c.mc.Write(ctx, websocket.MessageBinary, f.Binary)
	}
	if f.Type == "" || f.Type == FrameData {
		return fmt.Errorf("proto: control frame requires a non-empty type")
	}
	data, err := json.Marshal(wireFrame{Type: f.Type, Seq: f.Seq, Data: f.JSON})
	if err != nil {
		return fmt.Errorf("proto: marshal control frame: %w", err)
	}
	if len(data) > MaxControlFrame {
		return fmt.Errorf("proto: control frame of %d bytes exceeds limit of %d", len(data), MaxControlFrame)
	}
	return c.mc.Write(ctx, websocket.MessageText, data)
}

// Close sends a close control frame with the given reason and then closes
// the underlying WebSocket. A best-effort timeout keeps a dead peer from
// blocking teardown.
func (c *wsFrameConn) Close(reason string) error {
	raw, _ := json.Marshal(closeInfo{Reason: reason})
	writeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = c.WriteFrame(writeCtx, Frame{Type: FrameClose, JSON: raw})
	cancel()
	if c.ws == nil {
		return nil
	}
	return c.ws.Close(websocket.StatusNormalClosure, reason)
}

// closeInfo is the payload of a close control frame.
type closeInfo struct {
	Reason string `json:"reason"`
}
