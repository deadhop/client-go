package deadhop

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

// Version is this client's version, sent to the service in the handshake.
const Version = "0.2.0"

// ProtocolVersion is the MCP protocol version the client speaks.
const ProtocolVersion = "2025-03-26"

const (
	// DefaultConnectTimeout is how long connecting waits for the service to
	// answer before giving up.
	DefaultConnectTimeout = 20 * time.Second
	// DefaultCallTimeout is how long a call waits for its answer.
	DefaultCallTimeout = 60 * time.Second
	// DefaultClientName is the name sent in the handshake.
	DefaultClientName = "deadhop-client-go"
	// DefaultWaitInterval is how often WaitForInvoice polls.
	DefaultWaitInterval = 5 * time.Second

	publishTimeout = 10 * time.Second
)

// Options configures a Client.
type Options struct {
	// ServerPubkey is the service's public key: hex, npub or nprofile.
	ServerPubkey string
	// Relays are 1 to 8 wss:// (or ws://) relays the service listens on.
	Relays []string
	// SecretKey signs requests, as an nsec or 64 hex characters. Empty means
	// a throwaway key: a guest, who must do proof of work to create invoices.
	// An operator's key creates invoices without proof of work.
	SecretKey string
	// ConnectTimeout bounds connecting and the handshake. Zero means
	// DefaultConnectTimeout.
	ConnectTimeout time.Duration
	// CallTimeout bounds the wait for each answer. Zero means
	// DefaultCallTimeout. A context deadline applies as well.
	CallTimeout time.Duration
	// MaxPowBits is the most proof of work the client attempts. Zero means
	// DefaultMaxPowBits; a negative value refuses any work.
	MaxPowBits int
	// ClientName is sent to the service in the handshake. Empty means
	// DefaultClientName.
	ClientName string
	// OnChallenge answers the spam checks CreateInvoice meets (see
	// Challenge). It returns the answer to send, or nil (and no error) to
	// give up: CreateInvoice then returns the capacity *Error with the
	// challenge. An error it returns is returned as is. Nil means the work
	// route: SolveWork on every CPU when the challenge offers it within
	// MaxPowBits, else the capacity *Error with the challenge.
	OnChallenge func(ctx context.Context, challenge *Challenge) (*ChallengeAnswer, error)
}

// Client is a deadhop service. It connects on first use and is safe for
// concurrent use by multiple goroutines; share one per process. Call Close
// when done.
type Client struct {
	cfg            ServiceConfig
	sk             *btcec.PrivateKey
	connectTimeout time.Duration
	callTimeout    time.Duration
	maxPowBits     int
	clientName     string
	publishTimeout time.Duration
	pingInterval   time.Duration
	onChallenge    func(context.Context, *Challenge) (*ChallengeAnswer, error)

	mu      sync.Mutex
	sess    *session
	opening *opening
}

type session struct {
	t    *transport
	info ServiceInfo
}

type opening struct {
	done   chan struct{}
	cancel context.CancelFunc
	sess   *session
	err    error
}

// New checks the options and returns a Client. It does not connect: the first
// call does. It returns ErrInvalidConfig, ErrInvalidServerKey or
// ErrInvalidSecretKey if the options are unusable.
func New(opts Options) (*Client, error) {
	cfg, err := ParseConfig(opts.ServerPubkey, opts.Relays)
	if err != nil {
		return nil, err
	}
	// A hex key must also be a point on the curve, or nothing can be
	// encrypted to it.
	if key, _ := hex.DecodeString(cfg.ServerPubkey); !validXOnly(key) {
		return nil, ErrInvalidServerKey
	}
	var sk *btcec.PrivateKey
	if opts.SecretKey == "" {
		if sk, err = btcec.NewPrivateKey(); err != nil {
			return nil, err
		}
	} else if sk, err = parseSecret(opts.SecretKey); err != nil {
		return nil, err
	}
	c := &Client{
		cfg:            cfg,
		sk:             sk,
		connectTimeout: opts.ConnectTimeout,
		callTimeout:    opts.CallTimeout,
		maxPowBits:     opts.MaxPowBits,
		clientName:     opts.ClientName,
		publishTimeout: publishTimeout,
		pingInterval:   pingInterval,
		onChallenge:    opts.OnChallenge,
	}
	if c.connectTimeout <= 0 {
		c.connectTimeout = DefaultConnectTimeout
	}
	if c.callTimeout <= 0 {
		c.callTimeout = DefaultCallTimeout
	}
	if c.maxPowBits == 0 {
		c.maxPowBits = DefaultMaxPowBits
	}
	if c.clientName == "" {
		c.clientName = DefaultClientName
	}
	return c, nil
}

// Pubkey is the hex public key requests are signed with.
func (c *Client) Pubkey() string { return xonly(c.sk) }

// Config is where the client reaches the service.
func (c *Client) Config() ServiceConfig {
	return ServiceConfig{ServerPubkey: c.cfg.ServerPubkey, Relays: slices.Clone(c.cfg.Relays)}
}

func (c *Client) open(ctx context.Context) (*session, error) {
	t, err := newTransport(c.sk, c.cfg, c.publishTimeout)
	if err != nil {
		return nil, err
	}
	t.pingInterval = c.pingInterval
	s, err := c.handshake(ctx, t)
	if err != nil {
		t.close()
		return nil, err
	}
	return s, nil
}

func (c *Client) handshake(ctx context.Context, t *transport) (*session, error) {
	// Half the budget for the relays, so an unreachable relay is reported as
	// a network error rather than the service's silence.
	if err := t.open(ctx, min(10*time.Second, c.connectTimeout/2)); err != nil {
		return nil, err
	}
	params := map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": c.clientName, "version": Version},
	}
	if _, err := t.request(ctx, "initialize", params, c.connectTimeout, 0, 0); err != nil {
		return nil, err
	}
	if err := t.notify(ctx, "notifications/initialized"); err != nil {
		return nil, err
	}
	raw, err := c.tool(ctx, t, "get_info", map[string]any{}, c.connectTimeout, 0)
	if err != nil {
		return nil, err
	}
	info, err := ParseInfo(raw)
	if err != nil {
		return nil, err
	}
	return &session{t: t, info: info}, nil
}

// current returns the open session, connecting if there is none. Callers
// arriving while a connection is being opened share it. A failed attempt is
// not remembered: the next call tries again.
func (c *Client) current(ctx context.Context) (*session, error) {
	c.mu.Lock()
	if s := c.sess; s != nil {
		c.mu.Unlock()
		return s, nil
	}
	op := c.opening
	if op == nil {
		octx, cancel := context.WithTimeout(context.Background(), c.connectTimeout)
		op = &opening{done: make(chan struct{}), cancel: cancel}
		c.opening = op
		go c.connect(octx, op)
	}
	c.mu.Unlock()
	select {
	case <-op.done:
		return op.sess, op.err
	case <-ctx.Done():
		return nil, ctxError(ctx)
	}
}

func (c *Client) connect(ctx context.Context, op *opening) {
	defer op.cancel()
	s, err := c.open(ctx)
	if errors.Is(err, context.Canceled) {
		err = errClosed()
	}
	c.mu.Lock()
	stale := c.opening != op
	if !stale {
		c.opening = nil
		c.sess = s
	}
	c.mu.Unlock()
	if stale && s != nil {
		// Closed while connecting.
		s.t.close()
		s, err = nil, errClosed()
	}
	op.sess, op.err = s, err
	close(op.done)
}

func (c *Client) tool(ctx context.Context, t *transport, name string, args map[string]any, timeout time.Duration, bits int) (json.RawMessage, error) {
	if args == nil {
		args = map[string]any{}
	}
	result, err := t.request(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, timeout, bits, c.maxPowBits)
	if err != nil {
		return nil, err
	}
	obj, ok := jsonObject(result)
	if !ok {
		return nil, newError(CodeBadResponse, "")
	}
	// Schema violations come back as a tool-level error result.
	if string(bytes.TrimSpace(obj["isError"])) == "true" {
		return nil, newError(CodeInvalidParams, "")
	}
	content, ok := obj["structuredContent"]
	if !ok {
		return json.RawMessage("null"), nil
	}
	return content, nil
}

// Info is the service's name, network and limits, and the proof of work it
// asks of this key. It is read once, when the client connects.
func (c *Client) Info(ctx context.Context) (ServiceInfo, error) {
	s, err := c.current(ctx)
	if err != nil {
		return ServiceInfo{}, err
	}
	return s.info, nil
}

// CreateInvoice is what to invoice.
type CreateInvoice struct {
	// AmountSat is the amount in satoshis.
	AmountSat int64
	// Memo is shown to whoever pays; up to 200 characters. Empty sends none.
	Memo string
	// ExpirySecs is the invoice's lifetime in seconds. Zero means the
	// service's default; the maximum is the service's MaxExpirySecs.
	ExpirySecs int64
}

// CreateInvoice creates an invoice. A guest key first mines the proof of work
// the service asks for, on every CPU; an operator's key does not.
//
// While the service sees spam it may answer with a spam check instead (a
// capacity *Error with a Challenge). CreateInvoice then answers it, with
// Options.OnChallenge or else the work route, and sends the request again
// with the answer: at most twice per call.
func (c *Client) CreateInvoice(ctx context.Context, req CreateInvoice) (Invoice, error) {
	s, err := c.current(ctx)
	if err != nil {
		return Invoice{}, err
	}
	args := map[string]any{"amount_sat": req.AmountSat}
	if req.Memo != "" {
		args["memo"] = req.Memo
	}
	if req.ExpirySecs != 0 {
		args["expiry_secs"] = req.ExpirySecs
	}
	// Operators are exempt from proof of work.
	bits := int(s.info.PowBits)
	if s.info.IsAdmin {
		bits = 0
	}
	var raw json.RawMessage
	for retries := 0; ; retries++ {
		raw, err = c.tool(ctx, s.t, "create_invoice", args, c.callTimeout, bits)
		var e *Error
		if err == nil {
			break
		}
		if !errors.As(err, &e) || e.Challenge == nil || retries == maxChallengeRetries {
			return Invoice{}, err
		}
		answer, herr := c.answerChallenge(ctx, e.Challenge)
		if herr != nil {
			return Invoice{}, herr
		}
		if answer == nil {
			return Invoice{}, err
		}
		args["challenge"] = answer
	}
	inv, err := ParseInvoice(raw)
	if err != nil {
		return Invoice{}, err
	}
	// Never report an answer about another amount as this invoice.
	if inv.AmountSat != req.AmountSat {
		return Invoice{}, newError(CodeBadResponse, "")
	}
	return inv, nil
}

// GetInvoice looks an invoice up by id. It works for any key: the id is the
// capability.
func (c *Client) GetInvoice(ctx context.Context, id string) (Invoice, error) {
	s, err := c.current(ctx)
	if err != nil {
		return Invoice{}, err
	}
	raw, err := c.tool(ctx, s.t, "get_invoice", map[string]any{"id": id}, c.callTimeout, 0)
	if err != nil {
		return Invoice{}, err
	}
	inv, err := ParseInvoice(raw)
	if err != nil {
		return Invoice{}, err
	}
	if inv.ID != id {
		return Invoice{}, newError(CodeBadResponse, "")
	}
	return inv, nil
}

// WaitOptions says when WaitForInvoice stops.
type WaitOptions struct {
	// Until is the statuses to stop at. Empty means confirmed or expired.
	// The service keeps watching an expired invoice for late payments, so
	// an expired invoice can still become detected or confirmed: leave
	// expired out to keep waiting past it.
	Until []InvoiceStatus
	// Interval is how often to poll. Zero means DefaultWaitInterval.
	Interval time.Duration
}

// WaitForInvoice polls an invoice until its status is one of opts.Until and
// returns it. Bound it with a context deadline: when the deadline is reached,
// or the next poll would come after it, it returns an *Error with code
// timeout.
func (c *Client) WaitForInvoice(ctx context.Context, id string, opts WaitOptions) (Invoice, error) {
	until := opts.Until
	if len(until) == 0 {
		until = []InvoiceStatus{StatusConfirmed, StatusExpired}
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = DefaultWaitInterval
	}
	for {
		inv, err := c.GetInvoice(ctx, id)
		if err != nil {
			return Invoice{}, err
		}
		if slices.Contains(until, inv.Status) {
			return inv, nil
		}
		if deadline, ok := ctx.Deadline(); ok && time.Now().Add(interval).After(deadline) {
			return Invoice{}, newError(CodeTimeout, "")
		}
		timer := time.NewTimer(interval)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return Invoice{}, ctxError(ctx)
		}
	}
}

// CallTool calls any tool and returns its structuredContent unvalidated, as
// raw JSON ("null" when there is none). It is meant for operator tools.
func (c *Client) CallTool(ctx context.Context, name string, args map[string]any) (json.RawMessage, error) {
	s, err := c.current(ctx)
	if err != nil {
		return nil, err
	}
	return c.tool(ctx, s.t, name, args, c.callTimeout, 0)
}

// Close closes the relay connections, and stops a connection being opened.
// Calls in flight fail with a network error. The client stays usable: the
// next call connects again.
func (c *Client) Close() error {
	c.mu.Lock()
	s, op := c.sess, c.opening
	c.sess, c.opening = nil, nil
	c.mu.Unlock()
	if op != nil {
		op.cancel()
		<-op.done
	}
	if s != nil {
		s.t.close()
	}
	return nil
}
