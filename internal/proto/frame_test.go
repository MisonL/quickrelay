package proto

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"testing"

	"github.com/coder/websocket"
)

// fakeMessageConn models a WebSocket connection as an ordered message buffer.
type fakeMessageConn struct {
	written []queuedMessage
	index   int
}

type queuedMessage struct {
	typ  websocket.MessageType
	data []byte
}

func (f *fakeMessageConn) Read(ctx context.Context) (websocket.MessageType, []byte, error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	if f.index >= len(f.written) {
		return 0, nil, io.EOF
	}
	m := f.written[f.index]
	f.index++
	return m.typ, m.data, nil
}

func (f *fakeMessageConn) Write(ctx context.Context, typ websocket.MessageType, p []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.written = append(f.written, queuedMessage{typ: typ, data: append([]byte(nil), p...)})
	return nil
}

var controlFrameTypes = []string{
	FrameHello,
	FrameRegistered,
	FrameAgentHello,
	FrameAgentPubkey,
	FrameReady,
	FrameCmd,
	FrameAck,
	FrameClose,
	FramePing,
	FramePong,
}

func TestControlFrameRoundTrip(t *testing.T) {
	ctx := context.Background()
	for _, typ := range controlFrameTypes {
		typ := typ
		t.Run(typ, func(t *testing.T) {
			mc := &fakeMessageConn{}
			c := newFrameConnForTest(mc)
			payload := json.RawMessage(`{"code":"A4F2-9K","n":1}`)
			want := Frame{Type: typ, Seq: 7, JSON: payload}
			if err := c.WriteFrame(ctx, want); err != nil {
				t.Fatalf("WriteFrame: %v", err)
			}
			if len(mc.written) != 1 || mc.written[0].typ != websocket.MessageText {
				t.Fatalf("control frame must use text messages, got %+v", mc.written)
			}
			got, err := c.ReadFrame(ctx)
			if err != nil {
				t.Fatalf("ReadFrame: %v", err)
			}
			if got.Type != want.Type || got.Seq != want.Seq || !bytes.Equal(got.JSON, want.JSON) {
				t.Fatalf("round trip mismatch: got %+v want %+v", got, want)
			}
		})
	}
}

func TestBinaryFrameRoundTrip(t *testing.T) {
	ctx := context.Background()
	mc := &fakeMessageConn{}
	c := newFrameConnForTest(mc)
	payload := []byte{0x00, 0x01, 0xff, 0xfe, 'S', 'S', 'H'}
	if err := c.WriteFrame(ctx, Frame{Binary: payload}); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	if len(mc.written) != 1 || mc.written[0].typ != websocket.MessageBinary {
		t.Fatalf("binary frame must be sent as a websocket binary message, got %+v", mc.written)
	}
	got, err := c.ReadFrame(ctx)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(got.Binary, payload) {
		t.Fatalf("binary payload mismatch: got %v want %v", got.Binary, payload)
	}
	if got.Type != FrameData {
		t.Fatalf("binary frame type = %q, want %q", got.Type, FrameData)
	}
}

func TestMixedMessageTypesDispatch(t *testing.T) {
	ctx := context.Background()
	helloJSON := json.RawMessage(`{"hostname":"PC-1"}`)
	mc := &fakeMessageConn{}
	c := newFrameConnForTest(mc)
	if err := c.WriteFrame(ctx, Frame{Type: FrameHello, JSON: helloJSON}); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	if err := c.WriteFrame(ctx, Frame{Binary: []byte{1, 2, 3}}); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	if err := c.WriteFrame(ctx, Frame{Type: FramePing}); err != nil {
		t.Fatalf("write ping: %v", err)
	}

	f1, err := c.ReadFrame(ctx)
	if err != nil || f1.Type != FrameHello || !bytes.Equal(f1.JSON, helloJSON) {
		t.Fatalf("first frame = %+v, err %v", f1, err)
	}
	f2, err := c.ReadFrame(ctx)
	if err != nil || !bytes.Equal(f2.Binary, []byte{1, 2, 3}) {
		t.Fatalf("second frame = %+v, err %v", f2, err)
	}
	f3, err := c.ReadFrame(ctx)
	if err != nil || f3.Type != FramePing {
		t.Fatalf("third frame = %+v, err %v", f3, err)
	}
}

func TestMalformedTextFrame(t *testing.T) {
	ctx := context.Background()
	cases := map[string][]byte{
		"not json":          []byte(`not json`),
		"missing type":      []byte(`{"seq":3}`),
		"wrong shaped json": []byte(`[1,2,3]`),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			mc := &fakeMessageConn{written: []queuedMessage{{typ: websocket.MessageText, data: raw}}}
			c := newFrameConnForTest(mc)
			if _, err := c.ReadFrame(ctx); err == nil {
				t.Fatalf("ReadFrame(%s) = nil error, want error", raw)
			}
		})
	}
}

func TestEmptyControlTypeRejectedOnWrite(t *testing.T) {
	if err := newFrameConnForTest(&fakeMessageConn{}).WriteFrame(context.Background(), Frame{JSON: json.RawMessage(`{}`)}); err == nil {
		t.Fatal("WriteFrame with empty type and no binary payload = nil error, want error")
	}
}

func TestFrameSizeLimits(t *testing.T) {
	big := make([]byte, MaxBinaryFrame+1)
	if err := newFrameConnForTest(&fakeMessageConn{}).WriteFrame(context.Background(), Frame{Binary: big}); err == nil {
		t.Fatal("WriteFrame over MaxBinaryFrame = nil error, want error")
	}
	raw := append([]byte(`{"type":"hello","data":"`), bytes.Repeat([]byte("a"), MaxControlFrame+1)...)
	raw = append(raw, []byte(`"}`)...)
	mc := &fakeMessageConn{written: []queuedMessage{{typ: websocket.MessageText, data: raw}}}
	if _, err := newFrameConnForTest(mc).ReadFrame(context.Background()); err == nil {
		t.Fatal("ReadFrame over MaxControlFrame = nil error, want error")
	}
}
