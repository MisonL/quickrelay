package proto

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

// scriptedFC is an in-memory FrameConn for stream adapter tests.
type scriptedFC struct {
	mu       sync.Mutex
	frames   []Frame
	index    int
	writes   []Frame
	closes   []string
	blocked  bool
	readDone chan struct{}
}

func (f *scriptedFC) ReadFrame(ctx context.Context) (Frame, error) {
	if f.blocked {
		<-ctx.Done()
		return Frame{}, ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.index >= len(f.frames) {
		return Frame{}, io.EOF
	}
	fr := f.frames[f.index]
	f.index++
	return fr, nil
}

func (f *scriptedFC) WriteFrame(ctx context.Context, fr Frame) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, fr)
	return nil
}

func (f *scriptedFC) Close(reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closes = append(f.closes, reason)
	return nil
}

func (f *scriptedFC) written() []Frame {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Frame(nil), f.writes...)
}

func TestBinaryStreamReadsAcrossFrames(t *testing.T) {
	fc := &scriptedFC{frames: []Frame{
		{Type: FrameData, Binary: []byte("abc")},
		{Type: FramePing},
		{Type: FrameData, Binary: []byte("defg")},
		{Type: FrameClose, JSON: []byte(`{"reason":"bye"}`)},
	}}
	stream := NewBinaryStream(fc)
	got, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "abcdefg" {
		t.Fatalf("spliced stream = %q, want %q", got, "abcdefg")
	}

	// A short read must not lose the rest of the current frame.
	fc2 := &scriptedFC{frames: []Frame{{Type: FrameData, Binary: []byte("hello")}}}
	stream2 := NewBinaryStream(fc2)
	buf := make([]byte, 2)
	n, err := stream2.Read(buf)
	if err != nil || string(buf[:n]) != "he" {
		t.Fatalf("first short read = %q, %v", buf[:n], err)
	}
	n, err = stream2.Read(buf)
	if err != nil || string(buf[:n]) != "ll" {
		t.Fatalf("second short read = %q, %v", buf[:n], err)
	}
}

func TestBinaryStreamWriteSplitsFrames(t *testing.T) {
	fc := &scriptedFC{}
	stream := NewBinaryStream(fc).(*BinaryStream)
	stream.chunkSize = 4
	payload := []byte("abcdefghij")
	n, err := stream.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	frames := fc.written()
	if len(frames) != 3 {
		t.Fatalf("wrote %d frames, want 3", len(frames))
	}
	var joined []byte
	for _, f := range frames {
		if f.Type != "" && f.Type != FrameData {
			t.Fatalf("binary stream wrote control type %q", f.Type)
		}
		joined = append(joined, f.Binary...)
	}
	if string(joined) != string(payload) {
		t.Fatalf("frames joined = %q", joined)
	}
}

func TestBinaryStreamCloseAndContextCancel(t *testing.T) {
	fc := &scriptedFC{blocked: true}
	ctx, cancel := context.WithCancel(context.Background())
	stream := NewBinaryStreamContext(ctx, fc)
	errCh := make(chan error, 1)
	go func() {
		_, err := stream.Read(make([]byte, 4))
		errCh <- err
	}()
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("Read after context cancel = %v, want io.EOF", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not return after the parent context was canceled")
	}
	fc.mu.Lock()
	if len(fc.closes) != 1 || fc.closes[0] != "stream-closed" {
		t.Fatalf("closes = %v, want one stream-closed", fc.closes)
	}
	fc.mu.Unlock()

	// Close is idempotent at the FrameConn level.
	_ = stream.Close()
	fc.mu.Lock()
	if len(fc.closes) != 1 {
		t.Fatalf("Close ran %d times, want once", len(fc.closes))
	}
	fc.mu.Unlock()
}

func TestBinaryStreamCloseFrameIsEOF(t *testing.T) {
	fc := &scriptedFC{frames: []Frame{{Type: FrameClose, JSON: []byte(`{"reason":"ttl"}`)}}}
	stream := NewBinaryStream(fc)
	if _, err := stream.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("Read of a close frame = %v, want io.EOF", err)
	}
}
