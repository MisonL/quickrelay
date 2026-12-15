// Package proto defines the wire framing shared by the relay server, the
// host client and the agent CLI.
//
// Frames map directly onto WebSocket messages (see github.com/coder/websocket):
// JSON control frames travel as text messages, SSH byte-stream payloads as
// binary messages. Control frames always carry a non-empty type; binary
// frames are implicitly typed as FrameData.
package proto

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/coder/websocket"
)

// Control frame types exchanged between relay, host and agent.
const (
	FrameHello       = "hello"
	FrameRegistered  = "registered"
	FrameAgentHello  = "agent-hello"
	FrameAgentPubkey = "agent-pubkey"
	FrameReady       = "ready"
	FrameCmd         = "cmd"
	FrameClose       = "close"
	FramePing        = "ping"
)

// FrameData is the implicit type reported for binary (byte stream) frames.
const FrameData = "data"

const (
	// MaxControlFrame bounds a single JSON control message.
	MaxControlFrame = 1 << 20
	// MaxBinaryFrame bounds a single binary byte-stream message.
	MaxBinaryFrame = 16 << 20
)

// Frame is one wire message. Control frames use Type/Seq/JSON; byte-stream
// frames use Binary with Type reported as FrameData when read.
type Frame struct {
	Type   string
	Seq    uint64
	JSON   json.RawMessage
	Binary []byte
}

// wireFrame is the JSON shape of a control frame.
type wireFrame struct {
	Type string          `json:"type"`
	Seq  uint64          `json:"seq,omitempty"`
	Data json.RawMessage `json:"data,omitempty"`
}

// MessageConn is the subset of a WebSocket connection used for framing.
// *websocket.Conn implements it.
type MessageConn interface {
	Read(ctx context.Context) (websocket.MessageType, []byte, error)
	Write(ctx context.Context, typ websocket.MessageType, p []byte) error
}

// Conn reads and writes Frames over a WebSocket message connection. It is
// safe for one concurrent reader and multiple writers.
type Conn struct {
	mc  MessageConn
	wmu sync.Mutex
}

// NewConn wraps a message connection.
func NewConn(mc MessageConn) *Conn {
	return &Conn{mc: mc}
}

// ReadFrame reads the next WebSocket message as a Frame.
func (c *Conn) ReadFrame(ctx context.Context) (Frame, error) {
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
	default:
		return Frame{}, fmt.Errorf("proto: unexpected websocket message type %d", typ)
	}
}

// WriteFrame writes one Frame as a WebSocket message. Binary payloads must
// not carry a control type other than empty or FrameData.
func (c *Conn) WriteFrame(ctx context.Context, f Frame) error {
	if f.Binary != nil {
		if f.Type != "" && f.Type != FrameData {
			return fmt.Errorf("proto: binary frame must not carry control type %q", f.Type)
		}
		if len(f.Binary) > MaxBinaryFrame {
			return fmt.Errorf("proto: binary frame of %d bytes exceeds limit of %d", len(f.Binary), MaxBinaryFrame)
		}
		c.wmu.Lock()
		defer c.wmu.Unlock()
		return c.mc.Write(ctx, websocket.MessageBinary, f.Binary)
	}
	if f.Type == "" || f.Type == FrameData {
		return fmt.Errorf("proto: control frame requires a non-empty type")
	}
	wf := wireFrame{Type: f.Type, Seq: f.Seq, Data: f.JSON}
	data, err := json.Marshal(wf)
	if err != nil {
		return fmt.Errorf("proto: marshal control frame: %w", err)
	}
	if len(data) > MaxControlFrame {
		return fmt.Errorf("proto: control frame of %d bytes exceeds limit of %d", len(data), MaxControlFrame)
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.mc.Write(ctx, websocket.MessageText, data)
}
