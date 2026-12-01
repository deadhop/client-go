package deadhop

// ContextVM (MCP over Nostr) for one caller: just enough to call tools.
//
// A request is a JSON-RPC message in a kind 25910 event signed by the caller
// and addressed to the service (a "p" tag). That event is encrypted with
// NIP-44 to the service by a throwaway key and sent in a kind 21059 gift wrap,
// which relays forward without storing. The reply comes back the same way. It
// is accepted only when the event inside decrypts, carries a valid id and
// signature by the service's key, and names the request's event id in an "e"
// tag. Anyone can publish a wrap addressed to us, so without these checks a
// stranger could answer for the service.
//
// A relay may ask who is reading (NIP-42): it sends a challenge, and the
// transport answers it once per connection with a kind 22242 event signed by
// the session key, the key replies are addressed to. A relay that keeps
// replies for the key they name holds or closes the subscription until then;
// when it closes it with "auth-required:", the subscription is sent again,
// once. A relay that never asks sees no difference.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/coder/websocket"
)

const (
	kindContextVM         = 25910
	kindGiftWrap          = 1059
	kindEphemeralGiftWrap = 21059
	kindAuth              = 22242
	maxMessage            = 1 << 20
	pingInterval          = 20 * time.Second
	pingTimeout           = 10 * time.Second
	seenLimit             = 4096
	subscriptionID        = "deadhop"
)

type ack struct {
	ok  bool
	why string
}

// conn is one websocket connection to a relay.
type conn struct {
	ws   *websocket.Conn
	done chan struct{} // closed when the reader stops
	req  []byte        // the subscription sent when the connection opened

	// Only the reader touches these, so they need no lock.
	challenge string // the relay's latest NIP-42 challenge
	answered  string // the challenge last answered
	resent    bool   // the subscription was sent again after an auth-required CLOSED
	owed      bool   // an auth-required CLOSED came before any challenge

	mu     sync.Mutex
	acks   map[string]chan ack
	closed bool
}

// relay publishes events to one relay and feeds what arrives to the transport.
type relay struct {
	url string
	t   *transport

	dial sync.Mutex // one dial at a time
	mu   sync.Mutex
	cur  *conn
}

func (r *relay) current() *conn {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur == nil {
		return nil
	}
	select {
	case <-r.cur.done:
		return nil
	default:
		return r.cur
	}
}

func (r *relay) open(ctx context.Context, req []byte) error {
	r.dial.Lock()
	defer r.dial.Unlock()
	if r.current() != nil {
		return nil
	}
	r.close()
	ws, _, err := websocket.Dial(ctx, r.url, nil)
	if err != nil {
		return err
	}
	ws.SetReadLimit(2 * maxMessage)
	if err := ws.Write(ctx, websocket.MessageText, req); err != nil {
		_ = ws.CloseNow()
		return err
	}
	c := &conn{ws: ws, done: make(chan struct{}), req: req, acks: map[string]chan ack{}}
	r.mu.Lock()
	if r.t.isClosed() {
		r.mu.Unlock()
		_ = ws.CloseNow()
		return errClosed()
	}
	r.cur = c
	r.mu.Unlock()
	go r.read(c)
	go r.keepalive(c)
	return nil
}

// keepalive pings the relay so a connection that died silently (a sleeping
// laptop, a NAT that forgot us) is noticed and redialed.
func (r *relay) keepalive(c *conn) {
	ticker := time.NewTicker(r.t.pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), pingTimeout)
			err := c.ws.Ping(ctx)
			cancel()
			if err != nil {
				_ = c.ws.CloseNow()
				return
			}
		}
	}
}

func (r *relay) read(c *conn) {
	defer func() {
		c.mu.Lock()
		c.closed = true
		for id, ch := range c.acks {
			ch <- ack{false, "connection closed"}
			delete(c.acks, id)
		}
		c.mu.Unlock()
		close(c.done)
	}()
	for {
		_, data, err := c.ws.Read(context.Background())
		if err != nil {
			return
		}
		var msg []json.RawMessage
		if json.Unmarshal(data, &msg) != nil || len(msg) == 0 {
			continue
		}
		var typ string
		if json.Unmarshal(msg[0], &typ) != nil {
			continue
		}
		switch {
		case typ == "EVENT" && len(msg) >= 3:
			r.t.receive(msg[2])
		case typ == "OK" && len(msg) >= 4 && isJSONString(msg[1]):
			var id string
			_ = json.Unmarshal(msg[1], &id)
			why := string(msg[3])
			if isJSONString(msg[3]) {
				_ = json.Unmarshal(msg[3], &why)
			}
			c.mu.Lock()
			if ch, ok := c.acks[id]; ok {
				delete(c.acks, id)
				ch <- ack{string(bytes.TrimSpace(msg[2])) == "true", why}
			}
			c.mu.Unlock()
		case typ == "AUTH" && len(msg) >= 2 && isJSONString(msg[1]):
			var challenge string
			_ = json.Unmarshal(msg[1], &challenge)
			if challenge == "" {
				continue
			}
			c.challenge = challenge
			r.authenticate(c)
			if c.owed {
				c.owed = false
				r.resubscribe(c)
			}
		case typ == "CLOSED" && len(msg) >= 3 && isJSONString(msg[1]) && isJSONString(msg[2]):
			var id, why string
			_ = json.Unmarshal(msg[1], &id)
			_ = json.Unmarshal(msg[2], &why)
			if id != subscriptionID || !strings.HasPrefix(why, "auth-required:") {
				continue
			}
			if c.challenge == "" {
				c.owed = true
				continue
			}
			r.authenticate(c)
			r.resubscribe(c)
		}
	}
}

// authenticate answers the connection's challenge with an AUTH event signed by
// the session key, unless it was answered already. The relay's OK for it is
// not waited for: a refusal shows up as replies that never come.
func (r *relay) authenticate(c *conn) {
	if c.challenge == c.answered {
		return
	}
	c.answered = c.challenge
	e := &event{
		CreatedAt: r.t.now().Unix(),
		Kind:      kindAuth,
		Tags:      [][]string{{"relay", r.url}, {"challenge", c.challenge}},
	}
	if e.sign(r.t.sk) != nil {
		return
	}
	r.write(c, append(append([]byte(`["AUTH",`), e.marshal()...), ']'))
}

// resubscribe sends the subscription again, once per connection, so a relay
// that closed it for want of AUTH can open it now.
func (r *relay) resubscribe(c *conn) {
	if c.resent {
		return
	}
	c.resent = true
	r.write(c, c.req)
}

func (r *relay) write(c *conn, msg []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), r.t.publishTimeout)
	defer cancel()
	_ = c.ws.Write(ctx, websocket.MessageText, msg)
}

// publish sends an event and waits for the relay's OK.
func (r *relay) publish(ctx context.Context, eventJSON []byte, id string, writeTimeout time.Duration) ack {
	c := r.current()
	if c == nil {
		return ack{false, "not connected"}
	}
	ch := make(chan ack, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ack{false, "not connected"}
	}
	c.acks[id] = ch
	c.mu.Unlock()
	forget := func() {
		c.mu.Lock()
		delete(c.acks, id)
		c.mu.Unlock()
	}
	msg := make([]byte, 0, len(eventJSON)+10)
	msg = append(append(append(msg, `["EVENT",`...), eventJSON...), ']')
	// A write cut short closes the connection, so it gets its own deadline
	// rather than the caller's (which ends as soon as another relay accepts).
	wctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
	err := c.ws.Write(wctx, websocket.MessageText, msg)
	cancel()
	if err != nil {
		forget()
		return ack{false, "connection closed"}
	}
	select {
	case a := <-ch:
		return a
	case <-ctx.Done():
		forget()
		return ack{false, "timeout"}
	}
}

func (r *relay) close() {
	r.mu.Lock()
	c := r.cur
	r.cur = nil
	r.mu.Unlock()
	if c != nil {
		_ = c.ws.Close(websocket.StatusNormalClosure, "")
		<-c.done
	}
}

func errClosed() *Error { return newError(CodeNetwork, "connection closed") }

// transport is an encrypted request/reply channel to one service over its
// relays.
type transport struct {
	sk             *btcec.PrivateKey
	me             string
	serverHex      string
	serverKey      []byte
	server         *btcec.PublicKey
	relays         []*relay
	publishTimeout time.Duration
	now            func() time.Time
	pingInterval   time.Duration
	nextID         atomic.Int64

	mu        sync.Mutex
	pending   map[string]chan []byte
	seen      map[string]struct{}
	seenOrder []string
	closed    bool
	done      chan struct{}
	redial    chan struct{} // closed when the background redial ends; nil if none
	stop      context.CancelFunc
	ctx       context.Context // ends when the transport closes
}

func newTransport(sk *btcec.PrivateKey, cfg ServiceConfig, publishTimeout time.Duration) (*transport, error) {
	key, _ := hex.DecodeString(cfg.ServerPubkey)
	server, err := schnorr.ParsePubKey(key)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	t := &transport{
		sk:             sk,
		me:             xonly(sk),
		serverHex:      cfg.ServerPubkey,
		serverKey:      key,
		server:         server,
		publishTimeout: publishTimeout,
		now:            time.Now,
		pingInterval:   pingInterval,
		pending:        map[string]chan []byte{},
		seen:           map[string]struct{}{},
		done:           make(chan struct{}),
	}
	t.ctx, t.stop = context.WithCancel(context.Background())
	for _, u := range cfg.Relays {
		t.relays = append(t.relays, &relay{url: u, t: t})
	}
	return t, nil
}

func (t *transport) isClosed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// open connects to every relay that answers within dialTimeout. It fails if
// none does.
func (t *transport) open(ctx context.Context, dialTimeout time.Duration) error {
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	t.connectClosed(dctx)
	cancel()
	if ctx.Err() != nil {
		return ctxError(ctx)
	}
	if t.openRelays() == nil {
		return newError(CodeNetwork, "no relay could be reached")
	}
	return nil
}

func (t *transport) openRelays() []*relay {
	var out []*relay
	for _, r := range t.relays {
		if r.current() != nil {
			out = append(out, r)
		}
	}
	return out
}

func (t *transport) connectClosed(ctx context.Context) {
	if t.isClosed() {
		return
	}
	// A little before now: a relay applies `since` to live events too.
	since := t.now().Unix() - 60
	req := []byte(`["REQ","` + subscriptionID + `",{"kinds":[` + strconv.Itoa(kindGiftWrap) + `,` +
		strconv.Itoa(kindEphemeralGiftWrap) + `],"#p":["` + t.me + `"],"since":` + strconv.FormatInt(since, 10) + `}]`)
	var wg sync.WaitGroup
	for _, r := range t.relays {
		if r.current() != nil {
			continue
		}
		wg.Add(1)
		go func(r *relay) {
			defer wg.Done()
			_ = r.open(ctx, req)
		}(r)
	}
	wg.Wait()
}

func (t *transport) close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	close(t.done)
	redial := t.redial
	t.mu.Unlock()
	t.stop()
	if redial != nil {
		<-redial
	}
	var wg sync.WaitGroup
	for _, r := range t.relays {
		wg.Add(1)
		go func(r *relay) {
			defer wg.Done()
			r.dial.Lock() // wait for a dial in progress, which then sees closed
			defer r.dial.Unlock()
			r.close()
		}(r)
	}
	wg.Wait()
}

// ensureRelays reconnects closed relays. While another relay is open it does
// so in the background, so one unreachable relay does not slow every call
// down; only when none is open does the send wait for it.
func (t *transport) ensureRelays(ctx context.Context) {
	open := len(t.openRelays())
	if open == len(t.relays) {
		return
	}
	if open > 0 {
		t.mu.Lock()
		if !t.closed && t.redial == nil {
			done := make(chan struct{})
			t.redial = done
			go func() {
				defer func() {
					t.mu.Lock()
					t.redial = nil
					t.mu.Unlock()
					close(done)
				}()
				rctx, cancel := context.WithTimeout(t.ctx, t.publishTimeout)
				defer cancel()
				t.connectClosed(rctx)
			}()
		}
		t.mu.Unlock()
		return
	}
	cctx, cancel := context.WithTimeout(ctx, t.publishTimeout)
	defer cancel()
	t.connectClosed(cctx)
}

// ── Incoming ────────────────────────────────────────────────────────────

// receive handles an event from a relay. Anything that is not a valid reply
// to a pending request is dropped.
func (t *transport) receive(raw []byte) {
	wrap, err := parseEvent(raw)
	if err != nil || (wrap.Kind != kindGiftWrap && wrap.Kind != kindEphemeralGiftWrap) {
		return
	}
	wrapID := strings.ToLower(wrap.ID)
	t.mu.Lock()
	_, dup := t.seen[wrapID]
	t.mu.Unlock()
	if dup || !wrap.verify() {
		return
	}
	author, _ := hex.DecodeString(wrap.Pubkey)
	ck, err := conversationKeyXOnly(t.sk, author)
	if err != nil {
		return
	}
	plain, err := nip44Decrypt(ck, wrap.Content)
	if err != nil {
		return
	}
	inner, err := parseEvent(plain)
	if err != nil {
		return
	}
	// The wrap is signed by a throwaway key: the inner event is what proves
	// who answered.
	if !inner.checkID() || !inner.checkSig() {
		return
	}
	if pk, err := hex.DecodeString(inner.Pubkey); err != nil || !bytes.Equal(pk, t.serverKey) {
		return
	}
	if inner.Kind != kindContextVM {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, dup := t.seen[wrapID]; dup {
		return
	}
	t.seen[wrapID] = struct{}{}
	t.seenOrder = append(t.seenOrder, wrapID)
	if len(t.seenOrder) > seenLimit {
		delete(t.seen, t.seenOrder[0])
		t.seenOrder = t.seenOrder[1:]
	}
	if e := inner.tag("e"); e != nil {
		if ch, ok := t.pending[e[1]]; ok {
			select {
			case ch <- []byte(inner.Content):
			default:
			}
		}
	}
}

// ── Outgoing ────────────────────────────────────────────────────────────

func compactJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

func (t *transport) unsigned(message any) (*event, error) {
	content, err := compactJSON(message)
	if err != nil {
		return nil, newError(CodeInvalidParams, "")
	}
	return &event{
		Pubkey:    t.me,
		CreatedAt: t.now().Unix(),
		Kind:      kindContextVM,
		Tags:      [][]string{{"p", t.serverHex}},
		Content:   string(content),
	}, nil
}

func (t *transport) send(ctx context.Context, inner *event) error {
	eph, err := btcec.NewPrivateKey()
	if err != nil {
		return newError(CodeNetwork, "")
	}
	ck, err := conversationKey(eph, t.server)
	if err != nil {
		return newError(CodeNetwork, "")
	}
	sealed, err := nip44Encrypt(ck, inner.marshal())
	if err != nil {
		return newError(CodeInvalidParams, "")
	}
	wrap := &event{CreatedAt: t.now().Unix(), Kind: kindEphemeralGiftWrap, Tags: [][]string{{"p", t.serverHex}}, Content: sealed}
	if err := wrap.sign(eph); err != nil {
		return newError(CodeNetwork, "")
	}

	t.ensureRelays(ctx)
	if ctx.Err() != nil {
		return ctxError(ctx)
	}
	if t.isClosed() {
		return errClosed()
	}
	open := t.openRelays()
	if len(open) == 0 {
		return newError(CodeNetwork, "no relay could be reached")
	}

	// Done as soon as one relay accepts it.
	pctx, cancel := context.WithTimeout(ctx, t.publishTimeout)
	defer cancel()
	wrapJSON := wrap.marshal()
	results := make(chan ack, len(open))
	for _, r := range open {
		go func(r *relay) { results <- r.publish(pctx, wrapJSON, wrap.ID, t.publishTimeout) }(r)
	}
	var refusals []string
	for range open {
		select {
		case a := <-results:
			if a.ok {
				return nil
			}
			refusals = append(refusals, a.why)
			continue
		case <-pctx.Done():
		}
		break
	}
	if ctx.Err() != nil {
		return ctxError(ctx)
	}
	if pctx.Err() != nil {
		return newError(CodeNetwork, "no relay accepted the request")
	}
	detail := truncate(strings.Join(refusals, "; "), 300)
	if detail == "" {
		detail = "no relay accepted the request"
	}
	return newError(CodeNetwork, detail)
}

// notify sends a JSON-RPC notification (no reply).
func (t *transport) notify(ctx context.Context, method string) error {
	e, err := t.unsigned(struct {
		JSONRPC string `json:"jsonrpc"`
		Method  string `json:"method"`
	}{"2.0", method})
	if err != nil {
		return err
	}
	if err := e.sign(t.sk); err != nil {
		return newError(CodeNetwork, "")
	}
	return t.send(ctx, e)
}

// request sends a JSON-RPC request and returns its result. With bits > 0 the
// request event carries that much proof of work. timeout bounds the wait for
// the reply.
func (t *transport) request(ctx context.Context, method string, params any, timeout time.Duration, bits, maxBits int) (json.RawMessage, error) {
	e, err := t.unsigned(struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int64  `json:"id"`
		Method  string `json:"method"`
		Params  any    `json:"params"`
	}{"2.0", t.nextID.Add(1), method, params})
	if err != nil {
		return nil, err
	}
	if bits > 0 {
		if err := mine(ctx, e, bits, maxBits, t.now); err != nil {
			if pe, ok := err.(powError); ok {
				return nil, newError(CodePowFailed, pe.msg)
			}
			return nil, err
		}
	}
	if err := e.sign(t.sk); err != nil {
		return nil, newError(CodeNetwork, "")
	}
	reply := make(chan []byte, 1)
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, errClosed()
	}
	t.pending[e.ID] = reply
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		delete(t.pending, e.ID)
		t.mu.Unlock()
	}()

	if err := t.send(ctx, e); err != nil {
		return nil, err
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var content []byte
	select {
	case content = <-reply:
	case <-timer.C:
		return nil, newError(CodeTimeout, "")
	case <-ctx.Done():
		return nil, ctxError(ctx)
	case <-t.done:
		return nil, errClosed()
	}
	message, ok := jsonObject(content)
	if !ok {
		return nil, newError(CodeBadResponse, "")
	}
	if rpcErr, ok := message["error"]; ok {
		return nil, fromRPCError(rpcErr)
	}
	result, ok := message["result"]
	if !ok {
		return nil, newError(CodeBadResponse, "")
	}
	return result, nil
}
