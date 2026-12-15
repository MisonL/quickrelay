package proto

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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
}

// NewFrameConn wraps a live WebSocket connection.
func NewFrameConn(ws *websocket.Conn) FrameConn {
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

// BinaryStream adapts a FrameConn to the byte stream x/crypto/ssh consumes.
// Writes are split into bounded binary frames; reads splice frames back into
// the caller's buffer. Control frames other than close are consumed here, so
// a close cancels the stream and shifts both ends to EOF symmetrically.
type BinaryStream struct {
	fc     FrameConn
	ctx    context.Context
	cancel context.CancelFunc

	chunkSize int

	mu     sync.Mutex
	buf    []byte
	closed bool
	once   sync.Once
}

// NewBinaryStream adapts a FrameConn to an io.ReadWriteCloser with no parent
// deadline. Close ends the underlying connection.
func NewBinaryStream(fc FrameConn) io.ReadWriteCloser {
	return NewBinaryStreamContext(context.Background(), fc)
}

// NewBinaryStreamContext is NewBinaryStream bound to a parent context: when
// the parent is canceled, the stream closes the underlying connection.
func NewBinaryStreamContext(ctx context.Context, fc FrameConn) io.ReadWriteCloser {
	streamCtx, cancel := context.WithCancel(context.Background())
	s := &BinaryStream{fc: fc, ctx: streamCtx, cancel: cancel, chunkSize: MaxBinaryFrame}
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = s.Close()
			case <-streamCtx.Done():
			}
		}()
	}
	return s
}

// Read returns bytes from the current binary frame, reading further frames as
// needed. Control frames are skipped; a close frame reports io.EOF.
func (s *BinaryStream) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		if len(s.buf) > 0 {
			n := copy(p, s.buf)
			s.buf = s.buf[n:]
			s.mu.Unlock()
			return n, nil
		}
		if s.closed {
			s.mu.Unlock()
			return 0, io.EOF
		}
		s.mu.Unlock()

		f, err := s.fc.ReadFrame(s.ctx)
		if err != nil {
			if s.ctx.Err() != nil {
				return 0, io.EOF
			}
			return 0, err
		}
		switch f.Type {
		case FrameData:
			s.mu.Lock()
			s.buf = f.Binary
			s.mu.Unlock()
		case FrameClose:
			s.mu.Lock()
			s.closed = true
			s.mu.Unlock()
			return 0, io.EOF
		}
	}
}

// Write splits p into binary frames no larger than MaxBinaryFrame.
func (s *BinaryStream) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > s.chunkSize {
			n = s.chunkSize
		}
		if err := s.fc.WriteFrame(s.ctx, Frame{Binary: p[:n]}); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// Close cancels pending reads and closes the underlying FrameConn once.
func (s *BinaryStream) Close() error {
	var err error
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.cancel()
		err = s.fc.Close("stream-closed")
	})
	return err
}
