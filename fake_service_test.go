package deadhop

// A relay and a deadhop service in one process, for the transport tests.
//
// The relay is a real websocket server speaking NIP-01. The service unwraps
// each request like the real one does and answers with whatever the test asks
// for.

import (
	"context"
	"encoding/json"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/coder/websocket"
)

const testAddress = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"

type obj = map[string]any

func testInvoice(over obj) obj {
	base := obj{
		"id":                     "0123456789abcdef0123456789abcdef",
		"address":                testAddress,
		"amount_sat":             50000,
		"memo":                   "table 4",
		"status":                 "pending",
		"received_sat":           0,
		"confirmed_sat":          0,
		"created_at":             1700000000,
		"expires_at":             1700003600,
		"settled_at":             nil,
		"bip21":                  "bitcoin:" + testAddress + "?amount=0.00050000",
		"confirmations_required": 1,
	}
	maps.Copy(base, over)
	return base
}

func testInfo(over obj) obj {
	base := obj{
		"name":                "deadhop",
		"version":             "0.1.0",
		"network":             "regtest",
		"public_invoicing":    true,
		"pow_bits":            8,
		"pow_window_secs":     600,
		"min_confirmations":   1,
		"default_expiry_secs": 3600,
		"max_expiry_secs":     86400,
		"min_amount_sat":      1000,
		"max_amount_sat":      100000000,
		"is_admin":            false,
	}
	maps.Copy(base, over)
	return base
}

func toolResult(content any) obj {
	return obj{"content": []any{}, "structuredContent": content, "isError": false}
}

// rpcError makes a tool answer with a JSON-RPC error.
type rpcError obj

// toolFunc computes a tool's answer from the request.
type toolFunc func(message obj) any

type fakeRequest struct {
	message obj
	event   *event
}

type replyOpts struct {
	signer *btcec.PrivateKey
	eTag   string
	kind   int
	// after changes the signed inner event before it is wrapped.
	after func(*event)
	// wrapAfter changes the signed wrap.
	wrapAfter func(*event)
}

type fakeService struct {
	t      *testing.T
	sk     *btcec.PrivateKey
	pubkey string
	url    string
	srv    *httptest.Server

	mu         sync.Mutex
	requests   []fakeRequest
	subs       map[*websocket.Conn]fakeSub
	refuse     string
	silent     bool // a relay that never answers EVENT with OK
	conns      map[*websocket.Conn]bool
	accepted   int // connections ever accepted
	answerWith func(message obj, request *event) [][]byte
	tools      map[string]any
}

type fakeSub struct {
	id     string
	kinds  []int
	pubkey []string
}

func newFakeService(t *testing.T) *fakeService {
	sk, _ := btcec.NewPrivateKey()
	s := &fakeService{
		t:      t,
		sk:     sk,
		pubkey: xonly(sk),
		subs:   map[*websocket.Conn]fakeSub{},
		conns:  map[*websocket.Conn]bool{},
		tools: map[string]any{
			"get_info":       toolResult(testInfo(nil)),
			"create_invoice": toolResult(testInvoice(nil)),
		},
	}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handle))
	s.url = "ws" + strings.TrimPrefix(s.srv.URL, "http")
	t.Cleanup(s.srv.Close)
	return s
}

func (s *fakeService) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func (s *fakeService) setTool(name string, answer any) { s.set(func() { s.tools[name] = answer }) }

func (s *fakeService) snapshot() []fakeRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

// toolCalls is the names of the tools called, in order.
func (s *fakeService) toolCalls() []string {
	var names []string
	for _, r := range s.snapshot() {
		if r.message["method"] == "tools/call" {
			names = append(names, r.message["params"].(obj)["name"].(string))
		}
	}
	return names
}

// ── The relay ───────────────────────────────────────────────────────────

func (s *fakeService) handle(w http.ResponseWriter, r *http.Request) {
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(4 << 20)
	s.set(func() { s.conns[ws] = true; s.accepted++ })
	defer func() {
		s.set(func() { delete(s.subs, ws); delete(s.conns, ws) })
		_ = ws.CloseNow()
	}()
	ctx := context.Background()
	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			return
		}
		var msg []json.RawMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			s.t.Errorf("relay: %v", err)
			return
		}
		var typ string
		_ = json.Unmarshal(msg[0], &typ)
		switch typ {
		case "REQ":
			var id string
			var filter struct {
				Kinds []int    `json:"kinds"`
				P     []string `json:"#p"`
			}
			_ = json.Unmarshal(msg[1], &id)
			_ = json.Unmarshal(msg[2], &filter)
			s.set(func() { s.subs[ws] = fakeSub{id, filter.Kinds, filter.P} })
			_ = ws.Write(ctx, websocket.MessageText, mustJSON([]any{"EOSE", id}))
		case "EVENT":
			var ev struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(msg[1], &ev)
			s.mu.Lock()
			refuse, silent := s.refuse, s.silent
			s.mu.Unlock()
			if silent {
				continue
			}
			if refuse != "" {
				_ = ws.Write(ctx, websocket.MessageText, mustJSON([]any{"OK", ev.ID, false, refuse}))
				continue
			}
			_ = ws.Write(ctx, websocket.MessageText, mustJSON([]any{"OK", ev.ID, true, ""}))
			s.serve(msg[1])
		}
	}
}

// dropAll closes every client connection, as a relay restart would.
func (s *fakeService) dropAll() {
	s.mu.Lock()
	conns := maps.Clone(s.conns)
	s.mu.Unlock()
	for ws := range conns {
		_ = ws.CloseNow()
	}
}

// connections is how many clients are connected.
func (s *fakeService) connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// hangingRelay accepts TCP connections and never completes the websocket
// handshake.
func hangingRelay(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})
	return "ws://" + ln.Addr().String()
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// broadcast sends an event to every subscription it matches.
func (s *fakeService) broadcast(raw []byte) {
	ev, err := parseEvent(raw)
	if err != nil {
		s.t.Errorf("broadcast: %v", err)
		return
	}
	s.mu.Lock()
	subs := maps.Clone(s.subs)
	s.mu.Unlock()
	for ws, sub := range subs {
		if !slices.Contains(sub.kinds, ev.Kind) {
			continue
		}
		if p := ev.tag("p"); p == nil || !slices.Contains(sub.pubkey, p[1]) {
			continue
		}
		msg := append(append(append([]byte(`["EVENT",`), mustJSON(sub.id)...), ','), raw...)
		_ = ws.Write(context.Background(), websocket.MessageText, append(msg, ']'))
	}
}

// ── The service ─────────────────────────────────────────────────────────

func (s *fakeService) serve(wrapRaw []byte) {
	t := s.t
	wrap, err := parseEvent(wrapRaw)
	if err != nil || !wrap.verify() || wrap.Kind != kindEphemeralGiftWrap {
		t.Errorf("service: bad wrap %s", wrapRaw)
		return
	}
	conv, err := conversationKeyXOnly(s.sk, unhex(t, wrap.Pubkey))
	if err != nil {
		t.Error(err)
		return
	}
	plain, err := nip44Decrypt(conv, wrap.Content)
	if err != nil {
		t.Errorf("service: decrypt: %v", err)
		return
	}
	inner, err := parseEvent(plain)
	if err != nil || !inner.verify() || inner.Kind != kindContextVM {
		t.Errorf("service: bad request event %s", plain)
		return
	}
	if !slices.ContainsFunc(inner.Tags, func(tag []string) bool { return slices.Equal(tag, []string{"p", s.pubkey}) }) {
		t.Errorf("service: request not addressed to the service: %v", inner.Tags)
	}
	var message obj
	if err := json.Unmarshal([]byte(inner.Content), &message); err != nil {
		t.Errorf("service: %v", err)
		return
	}
	s.mu.Lock()
	s.requests = append(s.requests, fakeRequest{message, inner})
	answerWith := s.answerWith
	s.mu.Unlock()
	if _, ok := message["id"]; !ok {
		return
	}
	if answerWith != nil {
		for _, ev := range answerWith(message, inner) {
			s.broadcast(ev)
		}
		return
	}
	s.broadcast(s.replyEvent(inner, s.resultFor(message), replyOpts{}))
}

func (s *fakeService) resultFor(message obj) obj {
	var body any
	if message["method"] == "initialize" {
		body = obj{
			"protocolVersion": "2025-03-26",
			"capabilities":    obj{"tools": obj{}},
			"serverInfo":      obj{"name": "fake", "version": "0"},
		}
	} else {
		s.mu.Lock()
		body = s.tools[message["params"].(obj)["name"].(string)]
		s.mu.Unlock()
		if f, ok := body.(toolFunc); ok {
			body = f(message)
		}
	}
	if e, ok := body.(rpcError); ok {
		return obj{"jsonrpc": "2.0", "id": message["id"], "error": obj(e)}
	}
	return obj{"jsonrpc": "2.0", "id": message["id"], "result": body}
}

// replyEvent answers request with message, the way the service does unless
// opts say otherwise.
func (s *fakeService) replyEvent(request *event, message obj, opts replyOpts) []byte {
	t := s.t
	signer := opts.signer
	if signer == nil {
		signer = s.sk
	}
	eTag := opts.eTag
	if eTag == "" {
		eTag = request.ID
	}
	kind := opts.kind
	if kind == 0 {
		kind = kindEphemeralGiftWrap
	}
	inner := &event{
		CreatedAt: time.Now().Unix(),
		Kind:      kindContextVM,
		Tags:      [][]string{{"p", request.Pubkey}, {"e", eTag}},
		Content:   string(mustJSON(message)),
	}
	if err := inner.sign(signer); err != nil {
		t.Fatal(err)
	}
	if opts.after != nil {
		opts.after(inner)
	}
	eph, _ := btcec.NewPrivateKey()
	conv, err := conversationKeyXOnly(eph, unhex(t, request.Pubkey))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := nip44Encrypt(conv, inner.marshal())
	if err != nil {
		t.Fatal(err)
	}
	wrap := &event{CreatedAt: time.Now().Unix(), Kind: kind, Tags: [][]string{{"p", request.Pubkey}}, Content: sealed}
	if err := wrap.sign(eph); err != nil {
		t.Fatal(err)
	}
	if opts.wrapAfter != nil {
		opts.wrapAfter(wrap)
	}
	return wrap.marshal()
}

func workOf(e *event) int { return LeadingZeroBits(e.ID) }
