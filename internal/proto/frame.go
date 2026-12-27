// Package proto defines the wire framing shared by the relay server, the
// host client and the agent CLI.
//
// Control frames travel as WebSocket text messages and always carry a
// non-empty type; byte-stream payloads travel as binary messages and are
// reported as FrameData. FrameConn performs the message-type dispatch; no
// fixed-type net.Conn adapter is used because the SSH stream and the JSON
// control channel share one WebSocket connection.
package proto

import (
	"encoding/json"
)

// Control frame types exchanged between relay, host and agent.
const (
	FrameHello       = "hello"
	FrameRegistered  = "registered"
	FrameAgentHello  = "agent-hello"
	FrameAgentPubkey = "agent-pubkey"
	FrameReady       = "ready"
	FrameCmd         = "cmd"
	FrameAck         = "ack"
	FrameCmdError    = "cmd-error"
	FrameClose       = "close"
	FramePing        = "ping"
	// FramePong answers a FramePing. Dispatch replies automatically so the
	// relay's heartbeat can tell a live connection from a half-dead one.
	FramePong = "pong"
	// FrameBye marks an orderly agent exit so the relay records the session
	// close reason as agent-quit instead of agent-lost.
	FrameBye = "bye"
)

// CapabilityPong is the hello capability declaring that a peer answers
// FramePing with FramePong. The relay only waits for pongs from peers that
// declare it; peers that predate the capability keep the older write-success
// liveness rule, so a new relay does not drop old host/agent sessions after
// one heartbeat interval.
const CapabilityPong = "pong"

// CapabilityFileAudit declares support for the file audit frame family: audit
// frames carry a "kind" field ("command"/"file") that selects the record
// family, and acknowledgements name that kind back to the sender. A relay that
// does not advertise it is refused the file family whichever of the two shapes
// it has: a build from before kind routing records every FrameCmd as a command
// (a kind:"file" start lands as a command line with empty text) and acks
// without a kind, so a host's file begin would never see its acknowledgement
// and would pause the session on the audit timeout; a build that already routes
// by kind but does not advertise would handle the frames correctly, and the
// handshake gives the host no way to tell the two apart. The declaration is
// one-directional (review X8): only the relay advertises it, in the registered
// frame, and that echo is the host's only probe - a host sends kind:"file"
// frames only to a relay that declares this capability. Hosts do not declare
// it in hello: no relay-side decision consumes such a declaration, and an
// unconsumed advertisement only gives a future relay a hook to start refusing
// hosts over.
const CapabilityFileAudit = "file-audit"

// HasCapability reports whether caps contains name.
func HasCapability(caps []string, name string) bool {
	for _, c := range caps {
		if c == name {
			return true
		}
	}
	return false
}

// FrameData is the implicit type reported for binary (byte stream) frames.
const FrameData = "data"

const (
	// MaxControlFrame bounds a single JSON control message.
	MaxControlFrame = 64 << 10
	// MaxBinaryFrame bounds a single binary byte-stream message.
	MaxBinaryFrame = 1 << 20
)

// MaxCommandBytes bounds one exec command string on the agent side. It stays
// below MaxControlFrame so the audit start frame, which carries the command
// text plus its full SHA-256, always fits a control frame. Longer commands are
// refused locally with a readable hint instead of tearing the session down.
const MaxCommandBytes = 60 << 10

// AuditTruncatedCommandMarker terminates an audit command-start whose text the
// host cut short to keep the start frame inside the control-frame budget. The
// marker lives on the protocol layer because both the host that writes it and
// the console sink that must recognize it read the same audit payload: a
// truncated text is only a shared prefix, so a sink cannot prove request
// identity from it alone when text_sha256 is absent (see RecordCommandStart).
const AuditTruncatedCommandMarker = "\n…（命令过长，已截断；完整内容见 text_sha256）"

// Frame is one wire message. Control frames use Type/JSON; byte-stream frames
// use Binary with Type reported as FrameData when read.
type Frame struct {
	Type   string
	JSON   json.RawMessage
	Binary []byte
}

// wireFrame is the JSON shape of a control frame. There is no sequence number
// on the wire: no sender ever assigned one, so the message carries none.
type wireFrame struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data,omitempty"`
}
