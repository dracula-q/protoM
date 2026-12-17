package platform

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// Fixed control IPC operations. Arbitrary shell execution or secret/profile-key
// operations are intentionally prohibited.
const (
	IPCOpPing      = "ping"
	IPCOpStatus    = "status"
	IPCOpStop      = "stop"
	IPCOpTunUp     = "tun.up"
	IPCOpTunDown   = "tun.down"
	IPCOpTunStatus = "tun.status"
)

const (
	ipcMaxMessageBytes = 64 << 10 // 64 KiB cap per JSON-RPC line
	ipcDefaultTimeout  = 10 * time.Second
)

// IPC sentinel errors.
var (
	ErrIPCUnknownOp     = errors.New("platform: unknown or forbidden IPC operation")
	ErrIPCUnauthorized  = errors.New("platform: IPC peer failed credential verification")
	ErrIPCMessageTooBig = errors.New("platform: IPC message exceeds maximum size")
)

// ValidateIPCOp enforces the strict fixed allowlist of control operations.
func ValidateIPCOp(op string) error {
	switch op {
	case IPCOpPing, IPCOpStatus, IPCOpStop, IPCOpTunUp, IPCOpTunDown, IPCOpTunStatus:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrIPCUnknownOp, op)
	}
}

// IPCRequest is one line-delimited JSON RPC request over local IPC.
type IPCRequest struct {
	ID     string          `json:"id,omitempty"`
	Op     string          `json:"op"`
	Params json.RawMessage `json:"params,omitempty"`
}

// IPCResponse is one line-delimited JSON RPC response over local IPC.
type IPCResponse struct {
	ID     string          `json:"id,omitempty"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// IPCPeer identifies the verified local caller of an IPC request.
type IPCPeer struct {
	PID int
	UID int
}

// IPCHandler processes one validated control IPC request and returns a JSON-
// serializable result (or error).
type IPCHandler func(ctx context.Context, peer IPCPeer, req IPCRequest) (any, error)

// IPCServer serves line-delimited JSON RPC requests over a local-only IPC
// endpoint (Unix domain socket on Linux, Named Pipe on Windows). It never opens
// a TCP or UDP network port.
type IPCServer struct {
	endpoint string
	ln       ipcListener
	handler  IPCHandler

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	closeOnce sync.Once
}

type ipcAccepted struct {
	conn net.Conn
	peer IPCPeer
}

type ipcListener interface {
	AcceptPeer() (ipcAccepted, error)
	Addr() string
	Close() error
}

// NewIPCServer binds a local-only control IPC listener at endpoint. If endpoint
// is empty, DefaultIPCEndpoint("control") is used.
func NewIPCServer(endpoint string, handler IPCHandler) (*IPCServer, error) {
	if handler == nil {
		return nil, errors.New("platform: IPC handler is required")
	}
	if strings.TrimSpace(endpoint) == "" {
		var err error
		endpoint, err = DefaultIPCEndpoint("control")
		if err != nil {
			return nil, err
		}
	}
	ln, err := listenIPC(endpoint)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &IPCServer{
		endpoint: ln.Addr(),
		ln:       ln,
		handler:  handler,
		ctx:      ctx,
		cancel:   cancel,
	}, nil
}

// Endpoint returns the bound local IPC path or named pipe path.
func (s *IPCServer) Endpoint() string { return s.endpoint }

// Serve accepts authenticated local peer connections until Close is called.
func (s *IPCServer) Serve() error {
	for {
		accepted, err := s.ln.AcceptPeer()
		if err != nil {
			select {
			case <-s.ctx.Done():
				return nil
			default:
			}
			if errors.Is(err, ErrIPCUnauthorized) {
				continue
			}
			return err
		}
		s.wg.Add(1)
		go func(a ipcAccepted) {
			defer s.wg.Done()
			defer a.conn.Close()
			s.serveConn(a)
		}(accepted)
	}
}

// Close stops accepting new IPC clients and waits for active handlers to finish.
func (s *IPCServer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.cancel()
		err = s.ln.Close()
		s.wg.Wait()
	})
	return err
}

func (s *IPCServer) serveConn(a ipcAccepted) {
	stop := context.AfterFunc(s.ctx, func() { _ = a.conn.Close() })
	defer stop()

	reader := bufio.NewReaderSize(io.LimitReader(a.conn, ipcMaxMessageBytes+1), 4096)
	_ = a.conn.SetDeadline(time.Now().Add(ipcDefaultTimeout))

	line, err := readLineBounded(reader, ipcMaxMessageBytes)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			_ = writeJSONLine(a.conn, IPCResponse{OK: false, Error: err.Error()})
		}
		return
	}

	var req IPCRequest
	if err := json.Unmarshal(line, &req); err != nil {
		_ = writeJSONLine(a.conn, IPCResponse{OK: false, Error: "invalid JSON request"})
		return
	}

	resp := IPCResponse{ID: req.ID}
	if err := ValidateIPCOp(req.Op); err != nil {
		resp.Error = err.Error()
		_ = writeJSONLine(a.conn, resp)
		return
	}

	res, err := s.handler(s.ctx, a.peer, req)
	if err != nil {
		resp.Error = err.Error()
		_ = writeJSONLine(a.conn, resp)
		return
	}
	if res != nil {
		raw, merr := json.Marshal(res)
		if merr != nil {
			resp.Error = "marshal response failed"
			_ = writeJSONLine(a.conn, resp)
			return
		}
		resp.Result = raw
	}
	resp.OK = true
	_ = writeJSONLine(a.conn, resp)
}

// CallIPC connects to the local IPC server at endpoint, sends req, and reads
// its single-line JSON response.
func CallIPC(ctx context.Context, endpoint string, req IPCRequest) (IPCResponse, error) {
	if err := ValidateIPCOp(req.Op); err != nil {
		return IPCResponse{}, err
	}
	if strings.TrimSpace(endpoint) == "" {
		var err error
		endpoint, err = DefaultIPCEndpoint("control")
		if err != nil {
			return IPCResponse{}, err
		}
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, ipcDefaultTimeout)
		defer cancel()
	}

	conn, err := dialIPC(ctx, endpoint)
	if err != nil {
		return IPCResponse{}, err
	}
	defer conn.Close()

	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if err := writeJSONLine(conn, req); err != nil {
		return IPCResponse{}, err
	}
	line, err := readLineBounded(bufio.NewReaderSize(conn, 4096), ipcMaxMessageBytes)
	if err != nil {
		return IPCResponse{}, err
	}
	var resp IPCResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return IPCResponse{}, fmt.Errorf("platform: decode IPC response: %w", err)
	}
	return resp, nil
}

func readLineBounded(r *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		if len(buf)+len(frag) > limit {
			return nil, ErrIPCMessageTooBig
		}
		buf = append(buf, frag...)
		if !isPrefix {
			return buf, nil
		}
	}
}

func writeJSONLine(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	_, err = w.Write(raw)
	return err
}

func sanitizeIPCName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "control"
	}
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}
