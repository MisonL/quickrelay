package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// MaxHashedFileSize bounds the checksum work done when a transfer closes.
// Larger transfers are audited without a checksum so audit finalisation never
// stalls on a multi-gigabyte read. It is a variable so tests can exercise the
// skip branch without creating such a file.
var MaxHashedFileSize int64 = 256 << 20

// errFileAuditResult reports that the result record was not acknowledged.
var errFileAuditResult = errors.New("审计记录写入失败，文件传输结果未确认")

// errFileAuditUnavailable refuses a transfer when the audit start record
// cannot be made durable.
var errFileAuditUnavailable = errors.New("审计通道不可用，文件传输未开始")

// SFTPSubsystem serves the sftp subsystem on one SSH channel. The agent's
// push (put) and pull (get) commands talk to this server; each file transfer
// and each destructive FileCmd (remove/rmdir/rename/truncate/symlink/link) is
// two-phase audited through the session audit gate. FileList requests and
// non-destructive commands (mkdir, chmod/chown/times) stay unaudited, a
// documented boundary: the audit cannot prove that no directory was listed.
//
// The subsystem runs on two contexts:
//
//   - The subsystem context ends with the channel. It is what the request
//     handlers wait on: a peer that drops the channel must not leave a
//     handler blocked on the audit handshake, and a write whose channel died
//     must not open (and truncate) its target. It is cancelled as soon as the
//     channel stops being readable and when the request server returns.
//   - The session context outlives the channel. It settles the audit record
//     of a transfer that was cut off (the "unknown" result): the relay still
//     has to hear about it while the session lives. Once the session is gone
//     the relay's close sweep owns that record.
func SFTPSubsystem(ctx context.Context, ch ssh.Channel, audit FileAuditor) error {
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	fs := localFileSystem{}
	base := &transferHandler{ctx: subCtx, sessionCtx: ctx, audit: audit, fs: fs}
	server := sftp.NewRequestServer(&cancelOnReadEnd{Channel: ch, cancel: cancel}, sftp.Handlers{
		FileGet:  &fileGetHandler{base},
		FilePut:  &filePutHandler{base},
		FileCmd:  &auditedFileCmder{ctx: subCtx, sessionCtx: ctx, audit: audit, fs: fs},
		FileList: fs,
	})
	defer server.Close()
	if err := server.Serve(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// cancelOnReadEnd cancels the subsystem context when the channel stops being
// readable. The request server only returns after its in-flight handlers have
// finished, so waiting for Serve to come back would leave a handler blocked
// on the audit handshake running long after the peer dropped the channel: the
// peer never gets the answer, and the handler may still open (and truncate)
// the target file. The SSH channel reports EOF only after its buffer is
// drained, so the first read error is the earliest sign that nobody is going
// to read the answer.
type cancelOnReadEnd struct {
	ssh.Channel
	cancel context.CancelFunc
	once   sync.Once
}

func (c *cancelOnReadEnd) Read(p []byte) (int, error) {
	n, err := c.Channel.Read(p)
	if err != nil {
		c.once.Do(c.cancel)
	}
	return n, err
}

// errFileCmdAuditUnavailable refuses a destructive FileCmd when its start
// record cannot be made durable.
var errFileCmdAuditUnavailable = errors.New("审计通道不可用，文件操作未执行")

// errFileCmdAuditResult reports that the operation ran but its result record
// was not confirmed. It deliberately carries no underlying error text or path.
var errFileCmdAuditResult = errors.New("操作已执行，但审计确认失败")

// errFileCmdCanceled refuses a destructive FileCmd whose session or SFTP
// channel ended between the audit start acknowledgement and the operation.
var errFileCmdCanceled = errors.New("会话或通道已结束，本次操作已取消")

// auditedFileCmder audits destructive FileCmd requests before they run. The
// operation is only executed after the start record is durable.
type auditedFileCmder struct {
	// ctx is the subsystem context: the operation must not run for a channel
	// that is already gone.
	ctx context.Context
	// sessionCtx outlives the channel and settles the result record of an
	// operation that already ran.
	sessionCtx context.Context
	audit      FileAuditor
	fs         localFileSystem
}

// settleCtx returns the context that settles the audit record of a command.
// The relay has to hear about the outcome while the session lives.
func (h *auditedFileCmder) settleCtx() context.Context {
	if h.sessionCtx != nil {
		return h.sessionCtx
	}
	return h.ctx
}

func (h *auditedFileCmder) Filecmd(r *sftp.Request) error {
	op, ok := fileCmdAuditOp(r)
	if !ok {
		// Operations outside the audited set that still change host state
		// must not run on a refused file family either, or a "refused" session
		// leaves mutations behind: Mkdir, which the push flow issues for the
		// remote parent directory (review X4), and the metadata Setstat forms
		// - chmod / utimes / chown (review Y2). fileCmdAuditOp counts Setstat
		// only with the Size bit, so a truncate never reaches this branch. A
		// Setstat with no attribute bits at all changes nothing and stays with
		// the filesystem layer, which reports it as malformed (it is not
		// folded into the negotiation refusal). The refusal rides the
		// negotiation verdict only - none of these ops joins the audited set,
		// so an allowed session keeps its frame cost.
		if h.audit != nil && !h.audit.FileFamilyAllowed() {
			switch r.Method {
			case "Mkdir":
				return errFileAuditUnsupportedRelay
			case "Setstat":
				flags := r.AttrFlags()
				if flags.Permissions || flags.Acmodtime || flags.UidGid {
					return errFileAuditUnsupportedRelay
				}
			}
		}
		return h.fs.Filecmd(r)
	}
	if h.audit == nil {
		return errFileCmdAuditUnavailable
	}
	path, target := fileCmdAuditPaths(r, op)
	id, err := h.audit.BeginFileCmd(h.ctx, op, path, target)
	if err != nil {
		if errors.Is(err, errAuditBackpressure) {
			// Wrap the concrete error so its message keeps the wait bound.
			return fmt.Errorf("%w，本次操作被拒", err)
		}
		if errors.Is(err, errAuditUnavailable) {
			return errFileCmdAuditUnavailable
		}
		return err
	}

	// The handshake can succeed at the very moment the session or the channel
	// ends: the relay's acknowledgement and the context's cancellation race in
	// the gate, and the acknowledgement wins. Then BeginFileCmd returned an id
	// - the start record is durable on the relay and the host holds one of the
	// session's transfer slots for it - while the channel is already dead. A
	// destructive operation must not run for a channel nobody is going to read
	// (the same rule begin() applies before opening a write handle), so settle
	// the start as unknown and refuse before touching the filesystem.
	if ctxErr := h.ctx.Err(); ctxErr != nil {
		h.audit.AbandonFile(h.settleCtx(), id, op, path, "会话或通道已结束")
		return fmt.Errorf("%w: %v", errFileCmdCanceled, ctxErr)
	}

	execErr := h.fs.Filecmd(r)
	status := "completed"
	reason := ""
	if execErr != nil {
		status = "failed"
		reason = auditReason(execErr, fileCmdPathPairs(path, target)...)
	}
	if !h.audit.FinishFileCmd(h.settleCtx(), id, op, path, target, status, reason) {
		// The operation already ran; the result is just not confirmed. Say so
		// without echoing the underlying error or any local path.
		return fmt.Errorf("%w（%s）", errFileCmdAuditResult, op)
	}
	return execErr
}

// fileCmdAuditOp maps a FileCmd to the audited operation label. Only
// destructive operations are audited; Setstat counts only when it truncates.
func fileCmdAuditOp(r *sftp.Request) (string, bool) {
	switch r.Method {
	case "Remove":
		return "remove", true
	case "Rmdir":
		return "rmdir", true
	case "Rename", "PosixRename":
		return "rename", true
	case "Symlink":
		return "symlink", true
	case "Link":
		return "link", true
	case "Setstat":
		if r.AttrFlags().Size {
			return "truncate", true
		}
	}
	return "", false
}

// fileCmdAuditPaths returns the remote path and, for link-like operations,
// the target. Symlink requests carry the link target in Filepath and the new
// link in Target (the same mapping localFileSystem uses).
func fileCmdAuditPaths(r *sftp.Request, op string) (path, target string) {
	switch op {
	case "rename":
		return r.Filepath, r.Target
	case "link", "symlink":
		// Both create r.Target as a link to r.Filepath; record the new link
		// first so the console reads "link → destination".
		return r.Target, r.Filepath
	default:
		return r.Filepath, ""
	}
}

// fileCmdPathPairs maps the audited SFTP paths back to their native form, so
// a failure reason can name the path the way the audit records it.
func fileCmdPathPairs(path, target string) []auditPathPair {
	pairs := []auditPathPair{{native: localPath(path), sftp: path}}
	if target != "" {
		pairs = append(pairs, auditPathPair{native: localPath(target), sftp: target})
	}
	return pairs
}

// transferHandler is the shared audit plumbing for FileGet/FilePut.
type transferHandler struct {
	// ctx is the subsystem context: it ends with the SFTP channel, so a
	// handler waiting on the audit handshake stops waiting as soon as the
	// channel is gone.
	ctx context.Context
	// sessionCtx outlives the channel and settles the audit record of a
	// transfer that was cut off. It is the session context.
	sessionCtx context.Context
	audit      FileAuditor
	fs         localFileSystem
}

// settleCtx returns the context that settles the audit record of a transfer.
// The relay has to hear about the outcome while the session lives, so the
// session context is used even when the channel is already gone.
func (h *transferHandler) settleCtx() context.Context {
	if h.sessionCtx != nil {
		return h.sessionCtx
	}
	return h.ctx
}

type fileGetHandler struct{ *transferHandler }

func (h *fileGetHandler) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	return h.begin("pull", true, r, func() (io.WriterAt, io.ReaderAt, error) {
		f, err := h.fs.Fileread(r)
		return nil, f, err
	})
}

type filePutHandler struct{ *transferHandler }

func (h *filePutHandler) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	return h.begin("push", true, r, func() (io.WriterAt, io.ReaderAt, error) {
		f, err := h.fs.Filewrite(r)
		return f, nil, err
	})
}

// OpenFile keeps the library's read-write handle support. pkg/sftp's client
// Create() uses the read-write open path, so create/overwrite handles are
// audited as "push"; other random-access handles are "rw". Push handles get the
// same size reconciliation as the write-only Filewrite path: the resulting file
// size must equal the highest offset that moved data, or the record is a short
// transfer. Pure read-write handles mix reads and writes, so their byte total
// is I/O volume and no reconciliation is possible there.
func (h *filePutHandler) OpenFile(r *sftp.Request) (sftp.WriterAtReaderAt, error) {
	dir := "rw"
	if flags := r.Pflags(); flags.Trunc || flags.Creat {
		dir = "push"
	}
	return h.begin(dir, dir == "push", r, func() (io.WriterAt, io.ReaderAt, error) {
		f, err := h.fs.OpenFile(r)
		if err != nil {
			return nil, nil, err
		}
		return f, f, nil
	})
}

// The fixed reasons of an unknown transfer record.
const (
	// reasonInterrupted marks a transfer that was cut off: the connection
	// dropped with its handle still open, so it has no outcome to report.
	reasonInterrupted = "传输被中断"
	// reasonUnverified marks a transfer whose result cannot be verified any
	// more: the SFTP channel ended while the transfer was closing, which
	// hands the path's write slot back to the gate, so the file on disk may
	// already belong to a later writer. The bytes were written, but nothing
	// that is on disk now can be attributed to this transfer, so the record
	// stays unknown instead of carrying a checksum of somebody else's file.
	reasonUnverified = "会话或通道已结束，结果无法核实"
)

// errPathGateBusy is defined with the gate itself (pathgate.go).

// errPathGateCanceled refuses a write handle whose session or SFTP channel
// ended before the file was opened. Opening a push handle truncates the
// target, so a cancelled transfer must not get that far.
var errPathGateCanceled = errors.New("会话或通道已结束，本次写入已取消")

// begin audits the start record before the transfer is opened, so no data
// moves until the record is durable. A failed open is still recorded as a
// failed transfer.
//
// Write-intent handles (push and read-write) first take the per-path gate
// (writePaths): two concurrent writers of one path would otherwise both open
// with truncate and interleave their bytes without any OS error, on Windows as
// much as on POSIX. The gate is released when the handle closes. A contended
// path refuses this handle at once with errPathGateBusy, before any audit slot
// or start record: the request handler must never block waiting for another
// handle to close (see writePaths).
//
// The audit handshake can take seconds, and the session or the channel may end
// while it runs. The subsystem context (which ends with the channel) is
// checked again before the file is opened: opening a push handle truncates
// the target, and a transfer nobody is going to read must not truncate it.
func (h *transferHandler) begin(dir string, verifySize bool, r *sftp.Request, open func() (io.WriterAt, io.ReaderAt, error)) (*fileTransfer, error) {
	if h.audit == nil {
		return nil, errFileAuditUnavailable
	}
	// Refuse the negotiation verdict before acquiring anything local (review
	// X12): BeginFile re-checks this same verdict, but it runs after the path's
	// write slot is taken, so a session that can never start a transfer would
	// otherwise report path-busy for a contended path and touch a lock it has
	// no business touching.
	if !h.audit.FileFamilyAllowed() {
		return nil, errFileAuditUnsupportedRelay
	}
	local := localPath(r.Filepath)
	release := func() {}
	if dir == "push" || dir == "rw" {
		acquired, err := writePaths.tryAcquire(h.ctx, writeLockKey(local))
		if err != nil {
			return nil, fmt.Errorf("%w（%s）", err, r.Filepath)
		}
		release = acquired
	}
	// Wait for admission and the durable audit handshake before touching the
	// file. The gate's admission and start send watch ctx, but neither is a
	// hard guarantee that a transfer ending here leaves no record: the relay
	// may already have persisted the start, so check the context immediately
	// after the handshake and settle the record before leaving.
	//
	// The handshake can also succeed at the very moment the session or the
	// channel ends: the relay's acknowledgement and the context's
	// cancellation race in the gate, and the acknowledgement wins. Then
	// BeginFile returned an id - the start record is durable on the relay and
	// the host holds one of the session's transfer slots for it. Both have to
	// be settled here, or the slot stays taken (the session runs out of its
	// 64 handles) and the relay keeps a pending record for a transfer that
	// never ran.
	id, err := h.audit.BeginFile(h.ctx, dir, r.Filepath)
	if ctxErr := h.ctx.Err(); ctxErr != nil {
		// The path's write slot goes back before the record is settled:
		// settling waits for the relay's acknowledgement, and holding the
		// slot across that wait refuses every later writer of the path for
		// as long as the relay is slow. This transfer never opened the
		// file - the open happens below - so no byte of it can reach the
		// path, and the slot has no duty towards this transfer left.
		release()
		if err == nil {
			h.audit.AbandonFile(h.settleCtx(), id, dir, r.Filepath, "会话或通道已结束")
		}
		return nil, fmt.Errorf("%w: %v", errPathGateCanceled, ctxErr)
	}
	if err != nil {
		release()
		if errors.Is(err, errAuditBackpressure) {
			// Wrap the concrete error so its message keeps the wait bound.
			return nil, fmt.Errorf("%w，本次传输被拒", err)
		}
		if errors.Is(err, errAuditUnavailable) {
			return nil, errFileAuditUnavailable
		}
		// The gate refused for a reason that is not an audit outage, such as
		// the per-session open-transfer limit; surface it as is.
		return nil, err
	}
	wr, rd, openErr := open()
	if openErr != nil {
		release()
		reason := auditReason(openErr, auditPathPair{native: local, sftp: r.Filepath})
		if !h.audit.FinishFile(h.settleCtx(), id, dir, r.Filepath, 0, "", "", "failed", reason) {
			return nil, fmt.Errorf("%w（%v）", errFileAuditResult, openErr)
		}
		return nil, openErr
	}
	tr := newFileTransfer(h.settleCtx(), h.audit, dir, verifySize, r.Filepath, local, id, wr, rd)
	tr.releasePath = release
	if dir == "push" || dir == "rw" {
		// This transfer holds the path's write slot, and the gate hands
		// the slot back when the channel ends. The self-check reads the
		// file from disk, so it has to know when that can happen.
		tr.channelCtx = h.ctx
	}
	return tr, nil
}

// fileTransfer counts transferred bytes and finalises the audit record when
// the SFTP handle closes. A connection dropped mid-transfer is reported
// through TransferError and leaves the result to the relay's unknown marker.
type fileTransfer struct {
	ctx   context.Context
	audit FileAuditor
	dir   string
	// remote is the SFTP path recorded in the audit; local is the operating
	// system path used for stat/hash (they differ on Windows).
	remote string
	local  string
	id     uint64
	// channelCtx is the SFTP channel's context: it ends with the channel.
	// The path's write slot goes back when it ends - the gate hands the
	// slot back through a context callback - so a transfer that is still
	// verifying its result cannot vouch for the file it is reading: another
	// writer may have replaced the content in the meantime. It is nil for a
	// transfer that holds no slot (a pull), and then the check is skipped.
	channelCtx context.Context
	// hashFile computes the checksum of the transferred file. It is a field
	// so a test can hold the checksum while the channel ends.
	hashFile func(path string) (string, string)
	// verifySize enables the short-transfer check; read-write handles mix
	// reads and writes, so their byte total is not a completeness signal.
	verifySize bool

	wr io.WriterAt
	rd io.ReaderAt

	bytes       atomic.Int64
	maxEnd      atomic.Int64
	interrupted atomic.Bool
	// firstIOErr keeps the first I/O error of the transfer. The audit needs
	// the error itself, not only the fact that the transfer failed: a disk
	// that ran out of space says so, a generic "传输未完成" does not.
	firstIOErr atomic.Pointer[transferIOError]

	closeOnce sync.Once
	closeErr  error
	// releasePath hands back the writePaths slot taken for write-intent
	// handles. It is a no-op for read-only transfers.
	releasePath func()
}

// transferIOError boxes an I/O error so it can be kept in an atomic.Pointer.
// atomic.Value cannot hold it: the concrete error type differs per failure.
type transferIOError struct{ err error }

func newFileTransfer(ctx context.Context, audit FileAuditor, dir string, verifySize bool, remote, local string, id uint64, wr io.WriterAt, rd io.ReaderAt) *fileTransfer {
	return &fileTransfer{ctx: ctx, audit: audit, dir: dir, verifySize: verifySize, remote: remote, local: local, id: id, wr: wr, rd: rd, releasePath: func() {}, hashFile: hashFileContent}
}

func (t *fileTransfer) ReadAt(p []byte, off int64) (int, error) {
	n, err := t.rd.ReadAt(p, off)
	if n > 0 {
		t.bytes.Add(int64(n))
		t.observeEnd(off + int64(n))
	}
	if err != nil && !errors.Is(err, io.EOF) {
		t.noteIOError(err)
	}
	return n, err
}

func (t *fileTransfer) WriteAt(p []byte, off int64) (int, error) {
	n, err := t.wr.WriteAt(p, off)
	if n > 0 {
		t.bytes.Add(int64(n))
		t.observeEnd(off + int64(n))
	}
	if err != nil {
		t.noteIOError(err)
	}
	return n, err
}

// noteIOError keeps the first I/O error of the transfer; the audit reports it
// as the failure reason, so a disk that ran out of space says so and the
// reason is not just the generic "传输未完成". Only the first error is kept:
// it is the one that stopped the transfer, and later ones are usually its
// echo. A read that ends in io.EOF reached the end of the file and is not a
// failure, so ReadAt never reports it here.
func (t *fileTransfer) noteIOError(err error) {
	t.firstIOErr.CompareAndSwap(nil, &transferIOError{err: err})
}

// observeEnd tracks the highest offset that moved data. A resumed or sparse
// transfer can write a file of size N with fewer than N cumulative bytes, so
// the completeness check compares the file size against this end, not the
// total. Only positive-length I/O is recorded: a zero-byte read or write
// (such as pkg/sftp's concurrent pre-reads probing past EOF) moved nothing
// and must not stretch the tracked range.
func (t *fileTransfer) observeEnd(end int64) {
	for cur := t.maxEnd.Load(); end > cur; cur = t.maxEnd.Load() {
		if t.maxEnd.CompareAndSwap(cur, end) {
			return
		}
	}
}

// TransferError is called by the request server when the connection ends
// with the handle still open. pkg/sftp calls it (and Close) only after its
// request workers have exited, so a transfer whose local I/O is blocked in a
// kernel syscall (a FIFO with no writer, a hung NFS/SMB mount) delays this
// call and its unknown result until the syscall returns; the relay's pending
// slot stays occupied until then, and the relay's close sweep is the fallback
// once the session itself ends.
func (t *fileTransfer) TransferError(err error) {
	if err != nil {
		t.interrupted.Store(true)
	}
}

// Close finalises the transfer. The data file is closed first so the
// checksum sees the complete content.
func (t *fileTransfer) Close() error {
	t.closeOnce.Do(func() {
		t.closeErr = t.finish()
	})
	return t.closeErr
}

func (t *fileTransfer) finish() error {
	closeErr := closeTransferFiles(t.wr, t.rd)
	if reason := t.unverifiedReason(); reason != "" {
		// A transfer that cannot be vouched for must still settle its audit
		// record: while the session lives the host reports it as unknown with
		// the reason, so the relay clears the pending record instead of holding
		// one slot per unknown transfer. When the session itself is ending, the
		// relay's close sweep owns the unknown record and only the local slot
		// is freed.
		//
		// This is the check before the self-check: a transfer whose channel
		// or session is already gone never reads the file, so it cannot
		// report a checksum of a file that a later writer may have replaced.
		t.abandon(reason)
		return nil
	}

	bytes := t.bytes.Load()
	status := "completed"
	sha, skipped := "", ""
	reason := ""
	auditPath := auditPathPair{native: t.local, sftp: t.remote}
	ioErr := t.firstIOErr.Load()
	switch {
	case closeErr != nil:
		// The handle could not be closed, so the data on disk may be
		// incomplete; the close error says what went wrong.
		status, skipped = "failed", "传输未完成"
		reason = auditReason(closeErr, auditPath)
	case ioErr != nil:
		// The transfer stopped on an I/O error (a full disk, a broken
		// link); the error itself is the reason.
		status, skipped = "failed", "传输未完成"
		reason = auditReason(ioErr.err, auditPath)
	default:
		// The file's state on disk is this transfer's only while the path's
		// write slot is still held: the slot goes back to the gate when the
		// channel or the session ends, and a later writer may then replace
		// the file. The size and the checksum are read from that file, so
		// they can only be reported while the slot is held. finish() checks
		// that before the self-check - a transfer whose channel is already
		// gone never reaches the hash - and once more after it.
		info, statErr := os.Stat(t.local)
		switch {
		case statErr != nil:
			// The file itself cannot be read, so it cannot be hashed either.
			status, skipped = "failed", "无法读取文件"
			reason = auditReason(statErr, auditPath)
		case t.verifySize && info.Size() != t.maxEnd.Load():
			// A short read/write (for example a local I/O error on the agent
			// side that still closed the handle) must not look like success.
			// No error text survives here, so the fixed wording is the reason.
			status, skipped, reason = "failed", "传输未完成", "传输未完成"
		case info.Size() > MaxHashedFileSize:
			skipped = "超过 256 MiB"
		default:
			sha, skipped = t.hashFile(t.local)
		}
		if t.slotLost() {
			// The channel or the session ended while the self-check ran: the
			// path's write slot went back with it, and a later writer may have
			// replaced the file under the checksum. The checksum may describe
			// that writer's bytes rather than the ones this transfer wrote, so
			// the result stays unknown - it is not a completed transfer with a
			// checksum.
			t.abandon(reasonUnverified)
			return nil
		}
	}
	// The transfer's own verification is done, so the path's write slot goes
	// back here: after the checksum, not before it. A writer that truncated
	// the file while the checksum was still being computed would leave the
	// audit record describing neither the transferred bytes nor the file on
	// disk - the size check would even report the transfer as short.
	//
	// The slot does not wait for the relay's acknowledgement of the result:
	// that is relay bookkeeping, not the file, and holding the slot until it
	// arrives turns an immediate retry on the same path into a bogus "the
	// path is being written".
	t.releasePathSlot()
	if !t.audit.FinishFile(t.ctx, t.id, t.dir, t.remote, bytes, sha, skipped, status, reason) {
		return errFileAuditResult
	}
	return nil
}

// unverifiedReason returns the reason to report this transfer as unknown, or
// "" when its result can still be vouched for.
//
// A transfer that was cut off (the connection dropped with its handle still
// open) has no outcome of its own to report. A transfer whose channel or
// session ended while it was closing has an outcome, but the path's write
// slot went back to the gate with the channel, so a later writer may have
// replaced the file: the size and the checksum read from that file may
// describe the later writer's bytes rather than this transfer's. Such a
// transfer is reported as unknown too, with a reason that says the result
// cannot be verified.
func (t *fileTransfer) unverifiedReason() string {
	if t.interrupted.Load() {
		return reasonInterrupted
	}
	if t.slotLost() {
		return reasonUnverified
	}
	return ""
}

// slotLost reports whether the path's write slot went back to the gate while
// this transfer was still running, which is what the gate does when the
// SFTP channel or the session ends.
//
// It is false for a transfer that holds no path write slot (a pull): nothing
// hands a slot back there, so the channel's end changes nothing about what
// the transfer read.
//
// The test is the context's Done channel, not its Err: the gate hands the
// write slot back through a context callback, and that callback runs when
// the context is done. A context that reports an error without being done
// has not released the slot, so the file is still this transfer's.
func (t *fileTransfer) slotLost() bool {
	if t.channelCtx == nil {
		return false
	}
	return ctxDone(t.channelCtx) || ctxDone(t.ctx)
}

// ctxDone reports whether ctx is finished.
func ctxDone(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	select {
	case <-ctx.Done():
		return true
	default:
		return false
	}
}

// abandon settles the transfer as unknown. The path's write slot goes back
// before the record is settled: settling waits for the relay's
// acknowledgement, and holding the slot across that wait refuses every later
// writer of the path for as long as the relay is slow.
func (t *fileTransfer) abandon(reason string) {
	t.releasePathSlot()
	t.audit.AbandonFile(t.ctx, t.id, t.dir, t.remote, reason)
}

func (t *fileTransfer) releasePathSlot() {
	if t.releasePath != nil {
		t.releasePath()
	}
}

// closeTransferFiles closes the reader and writer, once each when a
// read-write handle uses the same file for both.
func closeTransferFiles(wr io.WriterAt, rd io.ReaderAt) error {
	var closers []io.Closer
	add := func(v any) {
		c, ok := v.(io.Closer)
		if !ok {
			return
		}
		for _, existing := range closers {
			if existing == c {
				return
			}
		}
		closers = append(closers, c)
	}
	add(wr)
	add(rd)
	var err error
	for _, c := range closers {
		if cerr := c.Close(); err == nil {
			err = cerr
		}
	}
	return err
}

// hashFileContent streams the file through sha256.
func hashFileContent(path string) (string, string) {
	f, err := os.Open(path)
	if err != nil {
		return "", "无法读取文件"
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", "无法读取文件"
	}
	return hex.EncodeToString(h.Sum(nil)), ""
}

// localFileSystem implements the request-server handlers on the real
// filesystem. pkg/sftp v1.13.13 (the version go.mod pins) does not export
// one, so it lives here; the semantics follow the library's built-in server
// (including the Setstat attribute order).
type localFileSystem struct{}

func (localFileSystem) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	if !r.Pflags().Read {
		return nil, os.ErrInvalid
	}
	return os.Open(localPath(r.Filepath))
}

func (localFileSystem) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	if !r.Pflags().Write {
		return nil, os.ErrInvalid
	}
	return openLocalFile(r)
}

// OpenFile opens a handle that may be both read and written.
func (localFileSystem) OpenFile(r *sftp.Request) (*os.File, error) {
	flags := r.Pflags()
	if !flags.Read && !flags.Write {
		return nil, os.ErrInvalid
	}
	return openLocalFile(r)
}

func openLocalFile(r *sftp.Request) (*os.File, error) {
	flags := r.Pflags()
	var osFlags int
	switch {
	case flags.Read && flags.Write:
		osFlags |= os.O_RDWR
	case flags.Write:
		osFlags |= os.O_WRONLY
	default:
		osFlags |= os.O_RDONLY
	}
	// O_APPEND conflicts with WriteAt; the client sends explicit offsets.
	if flags.Creat {
		osFlags |= os.O_CREATE
	}
	if flags.Trunc {
		osFlags |= os.O_TRUNC
	}
	if flags.Excl {
		osFlags |= os.O_EXCL
	}
	return os.OpenFile(localPath(r.Filepath), osFlags, 0o644)
}

func (localFileSystem) Filecmd(r *sftp.Request) error {
	switch r.Method {
	case "Setstat":
		return setstat(r)
	case "Rename", "PosixRename":
		return os.Rename(localPath(r.Filepath), localPath(r.Target))
	case "Rmdir", "Remove":
		return os.Remove(localPath(r.Filepath))
	case "Mkdir":
		return os.Mkdir(localPath(r.Filepath), 0o755)
	case "Link":
		return os.Link(localPath(r.Filepath), localPath(r.Target))
	case "Symlink":
		// r.Filepath is the link target, r.Target is the link path.
		return os.Symlink(localPath(r.Filepath), localPath(r.Target))
	default:
		return sftp.ErrSSHFxOpUnsupported
	}
}

// setstat applies the requested attributes in the same order as the
// library's built-in server: size, permissions, times, then uid/gid. The
// first failure stops the request with its own error.
func setstat(r *sftp.Request) error {
	attrs := r.Attributes()
	if attrs == nil {
		return errors.New("sftp: malformed file attributes")
	}
	flags := r.AttrFlags()
	if !flags.Size && !flags.Permissions && !flags.Acmodtime && !flags.UidGid {
		// A Setstat with no recognised attribute would otherwise look like a
		// successful no-op; say so instead.
		return errors.New("sftp: setstat without attributes")
	}
	path := localPath(r.Filepath)
	if flags.Size {
		if err := os.Truncate(path, int64(attrs.Size)); err != nil {
			return err
		}
	}
	if flags.Permissions {
		if err := os.Chmod(path, attrs.FileMode()); err != nil {
			return err
		}
	}
	if flags.Acmodtime {
		atime := time.Unix(int64(attrs.Atime), 0)
		mtime := time.Unix(int64(attrs.Mtime), 0)
		if err := os.Chtimes(path, atime, mtime); err != nil {
			return err
		}
	}
	if flags.UidGid {
		if err := os.Chown(path, int(attrs.UID), int(attrs.GID)); err != nil {
			return err
		}
	}
	return nil
}

func (localFileSystem) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	switch r.Method {
	case "List":
		entries, err := os.ReadDir(localPath(r.Filepath))
		if err != nil {
			return nil, err
		}
		infos := make([]os.FileInfo, 0, len(entries))
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				return nil, err
			}
			infos = append(infos, info)
		}
		return fileInfoLister(infos), nil
	case "Stat":
		info, err := os.Stat(localPath(r.Filepath))
		if err != nil {
			return nil, err
		}
		return fileInfoLister{info}, nil
	default:
		return nil, sftp.ErrSSHFxOpUnsupported
	}
}

func (localFileSystem) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	info, err := os.Lstat(localPath(r.Filepath))
	if err != nil {
		return nil, err
	}
	return fileInfoLister{info}, nil
}

func (localFileSystem) Readlink(p string) (string, error) {
	return os.Readlink(localPath(p))
}

func (localFileSystem) RealPath(p string) (string, error) {
	abs, err := filepath.Abs(localPath(p))
	if err != nil {
		return "", err
	}
	return realPath(abs), nil
}

// realPath converts a local absolute path to the SFTP form. On Windows a
// drive path needs a leading slash ("/C:/srv"), because POSIX clients read
// "C:/srv" as a relative path; UNC paths keep their "//server/share" shape.
func realPath(local string) string {
	p := filepath.ToSlash(local)
	if filepath.Separator == '\\' && len(p) >= 2 && p[1] == ':' {
		return "/" + p
	}
	return p
}

// fileInfoLister adapts a directory listing to the request server's paged
// ListerAt interface.
type fileInfoLister []os.FileInfo

func (l fileInfoLister) ListAt(ls []os.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(ls, l[offset:])
	if n < len(ls) {
		return n, io.EOF
	}
	return n, nil
}

// localPath converts a POSIX-style SFTP path to a local filesystem path.
// Windows needs the leading slash of "/C:/dir" dropped.
func localPath(p string) string {
	lp := filepath.FromSlash(p)
	if filepath.Separator != '\\' {
		return lp
	}
	trimmed := strings.TrimLeft(lp, `\`)
	if filepath.IsAbs(trimmed) {
		return trimmed
	}
	if filepath.IsAbs(trimmed + `\`) {
		return trimmed + `\`
	}
	return lp
}

var (
	_ sftp.FileReader         = (*fileGetHandler)(nil)
	_ sftp.FileWriter         = (*filePutHandler)(nil)
	_ sftp.OpenFileWriter     = (*filePutHandler)(nil)
	_ sftp.FileCmder          = localFileSystem{}
	_ sftp.FileCmder          = (*auditedFileCmder)(nil)
	_ sftp.FileLister         = localFileSystem{}
	_ sftp.LstatFileLister    = localFileSystem{}
	_ sftp.ReadlinkFileLister = localFileSystem{}
	_ sftp.RealPathFileLister = localFileSystem{}
	_ io.ReaderAt             = (*fileTransfer)(nil)
	_ io.WriterAt             = (*fileTransfer)(nil)
	_ sftp.WriterAtReaderAt   = (*fileTransfer)(nil)
	_ io.Closer               = (*fileTransfer)(nil)
	_ sftp.TransferError      = (*fileTransfer)(nil)
)
