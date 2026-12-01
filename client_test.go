package deadhop

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

// The client against an in-process relay and service.

func testClient(t *testing.T, s *fakeService, opts Options) *Client {
	t.Helper()
	opts.ServerPubkey = s.pubkey
	if opts.Relays == nil {
		opts.Relays = []string{s.url}
	}
	if opts.ConnectTimeout == 0 {
		opts.ConnectTimeout = 3 * time.Second
	}
	if opts.CallTimeout == 0 {
		opts.CallTimeout = 2 * time.Second
	}
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func wantCode(t *testing.T, err error, code ErrorCode) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("got error %v, want code %s", err, code)
	}
	return e
}

func hasTag(e *event, name string) bool { return e.tag(name) != nil }

func TestHandshakeThenInfo(t *testing.T) {
	s := newFakeService(t)
	c := testClient(t, s, Options{})
	got, err := c.Info(context.Background())
	if err != nil || got.PowBits != 8 {
		t.Fatalf("%+v, %v", got, err)
	}
	reqs := s.snapshot()
	var methods []string
	for _, r := range reqs {
		methods = append(methods, r.message["method"].(string))
	}
	if !slices.Equal(methods, []string{"initialize", "notifications/initialized", "tools/call"}) {
		t.Fatal(methods)
	}
	init := reqs[0].message["params"].(obj)
	if init["protocolVersion"] != ProtocolVersion || init["clientInfo"].(obj)["name"] != DefaultClientName {
		t.Fatal(init)
	}
	if p := reqs[2].message["params"].(obj); p["name"] != "get_info" || len(p["arguments"].(obj)) != 0 {
		t.Fatal(p)
	}
	// Signed by the caller's key, never by the throwaway wrap key.
	for _, r := range reqs {
		if r.event.Pubkey != c.Pubkey() {
			t.Fatal("request not signed by the caller")
		}
	}
}

func TestGuestCreateMinesTheWorkAskedFor(t *testing.T) {
	s := newFakeService(t)
	c := testClient(t, s, Options{})
	ctx := context.Background()
	inv, err := c.CreateInvoice(ctx, CreateInvoice{AmountSat: 50_000, Memo: "table 4"})
	if err != nil || inv.ID != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("%+v, %v", inv, err)
	}
	last := s.snapshot()[len(s.snapshot())-1]
	args := last.message["params"].(obj)["arguments"].(obj)
	if last.message["params"].(obj)["name"] != "create_invoice" || args["amount_sat"] != 50000.0 || args["memo"] != "table 4" || len(args) != 2 {
		t.Fatal(last.message)
	}
	if workOf(last.event) < 8 {
		t.Fatalf("work %d", workOf(last.event))
	}
	if n := last.event.tag("nonce"); n == nil || len(n) != 3 || n[2] != "8" {
		t.Fatal(last.event.Tags)
	}
	if d := time.Now().Unix() - last.event.CreatedAt; d < -1 || d > 5 {
		t.Fatalf("created_at off by %d s", d)
	}
	// Only invoice creation costs work.
	s.setTool("get_invoice", toolResult(testInvoice(nil)))
	if _, err := c.GetInvoice(ctx, inv.ID); err != nil {
		t.Fatal(err)
	}
	if reqs := s.snapshot(); hasTag(reqs[len(reqs)-1].event, "nonce") {
		t.Fatal("get_invoice carried work")
	}
}

func TestOperatorsDoNotMine(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_info", toolResult(testInfo(obj{"is_admin": true, "pow_bits": 20})))
	c := testClient(t, s, Options{SecretKey: strings.Repeat("01", 32)})
	if _, err := c.CreateInvoice(context.Background(), CreateInvoice{AmountSat: 50_000}); err != nil {
		t.Fatal(err)
	}
	reqs := s.snapshot()
	if hasTag(reqs[len(reqs)-1].event, "nonce") {
		t.Fatal("operator mined")
	}
	if c.Pubkey() != "1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f" {
		t.Fatal(c.Pubkey())
	}
}

func TestTooMuchWorkIsRefusedBeforeSending(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_info", toolResult(testInfo(obj{"pow_bits": 30})))
	c := testClient(t, s, Options{})
	_, err := c.CreateInvoice(context.Background(), CreateInvoice{AmountSat: 50_000})
	e := wantCode(t, err, CodePowFailed)
	if e.Message != "Could not compute the proof of work. (The service asks for 30 bits of proof of work; this client stops at 28.)" {
		t.Fatal(e.Message)
	}
	if calls := s.toolCalls(); !slices.Equal(calls, []string{"get_info"}) {
		t.Fatal(calls)
	}
	// A negative MaxPowBits refuses any work.
	s2 := newFakeService(t)
	c2 := testClient(t, s2, Options{MaxPowBits: -1})
	_, err = c2.CreateInvoice(context.Background(), CreateInvoice{AmountSat: 50_000})
	wantCode(t, err, CodePowFailed)
}

func TestMiningStopsWithTheContext(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_info", toolResult(testInfo(obj{"pow_bits": 60})))
	c := testClient(t, s, Options{MaxPowBits: 64})
	if _, err := c.Info(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.CreateInvoice(ctx, CreateInvoice{AmountSat: 50_000})
	e := wantCode(t, err, CodeTimeout)
	if !errors.Is(e, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	ctx, cancel = context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	if _, err := c.CreateInvoice(ctx, CreateInvoice{AmountSat: 50_000}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestAnswersAboutSomethingElseAreRefused(t *testing.T) {
	s := newFakeService(t)
	c := testClient(t, s, Options{})
	ctx := context.Background()
	_, err := c.CreateInvoice(ctx, CreateInvoice{AmountSat: 49_999})
	wantCode(t, err, CodeBadResponse)
	s.setTool("get_invoice", toolResult(testInvoice(nil)))
	_, err = c.GetInvoice(ctx, strings.Repeat("f", 32))
	wantCode(t, err, CodeBadResponse)
}

func TestInvalidAnswersAreRefused(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_invoice", toolResult(testInvoice(obj{"evil": true})))
	c := testClient(t, s, Options{})
	_, err := c.GetInvoice(context.Background(), "0123456789abcdef0123456789abcdef")
	wantCode(t, err, CodeBadResponse)
}

func TestServiceErrorsKeepTheirCode(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_invoice", rpcError{"code": -32004, "message": "secret", "data": obj{"code": "not_found"}})
	s.setTool("create_invoice", rpcError{"code": -32602, "message": "invalid parameters: amount below minimum", "data": obj{"code": "invalid_params"}})
	c := testClient(t, s, Options{})
	ctx := context.Background()
	_, err := c.GetInvoice(ctx, "0123456789abcdef0123456789abcdef")
	if e := wantCode(t, err, CodeNotFound); e.Message != "Invoice not found." {
		t.Fatal(e.Message)
	}
	_, err = c.CreateInvoice(ctx, CreateInvoice{AmountSat: 1})
	if e := wantCode(t, err, CodeInvalidParams); e.Message != "The service rejected the request as invalid. (amount below minimum)" {
		t.Fatal(e.Message)
	}
}

func TestToolLevelErrorsAreInvalidParams(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_invoice", obj{"content": []any{obj{"type": "text", "text": "x"}}, "isError": true})
	c := testClient(t, s, Options{})
	_, err := c.GetInvoice(context.Background(), "0123456789abcdef0123456789abcdef")
	wantCode(t, err, CodeInvalidParams)
}

func TestCallToolReturnsStructuredContent(t *testing.T) {
	s := newFakeService(t)
	s.setTool("list_invoices", toolResult(obj{"invoices": []any{}}))
	s.setTool("no_content", obj{"content": []any{}})
	c := testClient(t, s, Options{})
	got, err := c.CallTool(context.Background(), "list_invoices", nil)
	if err != nil || string(got) != `{"invoices":[]}` {
		t.Fatalf("%s, %v", got, err)
	}
	if args := s.snapshot()[len(s.snapshot())-1].message["params"].(obj)["arguments"]; args == nil {
		t.Fatal("nil arguments sent as null")
	}
	got, err = c.CallTool(context.Background(), "no_content", obj{"x": 1})
	if err != nil || string(got) != "null" {
		t.Fatalf("%s, %v", got, err)
	}
}

// forged makes every reply from make the only answer the client gets, and
// returns the error GetInvoice ends with.
func forged(t *testing.T, s *fakeService, make func(message obj, request *event) [][]byte) error {
	t.Helper()
	s.setTool("get_invoice", toolResult(testInvoice(nil)))
	c := testClient(t, s, Options{CallTimeout: time.Second})
	if _, err := c.Info(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.set(func() { s.answerWith = make })
	inv, err := c.GetInvoice(context.Background(), "0123456789abcdef0123456789abcdef")
	if err == nil {
		t.Fatalf("accepted a forged reply: %+v", inv)
	}
	return err
}

func confirmedReply(message obj) obj {
	return obj{"jsonrpc": "2.0", "id": message["id"], "result": toolResult(testInvoice(obj{"status": "confirmed"}))}
}

func TestAReplySignedBySomeoneElseIsIgnored(t *testing.T) {
	s := newFakeService(t)
	stranger, _ := btcec.NewPrivateKey()
	err := forged(t, s, func(m obj, ev *event) [][]byte {
		return [][]byte{s.replyEvent(ev, confirmedReply(m), replyOpts{signer: stranger})}
	})
	wantCode(t, err, CodeTimeout)
}

func TestATamperedReplyIsIgnored(t *testing.T) {
	s := newFakeService(t)
	// The service's signed reply with its body changed afterwards.
	err := forged(t, s, func(m obj, ev *event) [][]byte {
		return [][]byte{s.replyEvent(ev, s.resultFor(m), replyOpts{after: func(e *event) {
			e.Content = strings.Replace(e.Content, "pending", "confirmed", 1)
		}})}
	})
	wantCode(t, err, CodeTimeout)
}

// The id is recomputed honestly, so only the signature can tell: the
// service's pubkey on an event the service never signed.
func TestAReplyInTheServicesNameWithABadSignatureIsIgnored(t *testing.T) {
	s := newFakeService(t)
	stranger, _ := btcec.NewPrivateKey()
	err := forged(t, s, func(m obj, ev *event) [][]byte {
		return [][]byte{
			// Signed by a stranger, then relabelled as the service.
			s.replyEvent(ev, confirmedReply(m), replyOpts{signer: stranger, after: func(e *event) {
				e.Pubkey = s.pubkey
				h := e.hash()
				e.ID = fmt.Sprintf("%x", h)
			}}),
			// The service's own signature, from another event.
			s.replyEvent(ev, confirmedReply(m), replyOpts{after: func(e *event) {
				e.Content += " "
				h := e.hash()
				e.ID = fmt.Sprintf("%x", h)
			}}),
		}
	})
	wantCode(t, err, CodeTimeout)
}

func TestAReplyToAnotherRequestIsIgnored(t *testing.T) {
	s := newFakeService(t)
	err := forged(t, s, func(m obj, ev *event) [][]byte {
		return [][]byte{s.replyEvent(ev, confirmedReply(m), replyOpts{eTag: strings.Repeat("ab", 32)})}
	})
	wantCode(t, err, CodeTimeout)
}

func TestARequestEventFromTheServiceIsIgnored(t *testing.T) {
	s := newFakeService(t)
	err := forged(t, s, func(m obj, ev *event) [][]byte {
		return [][]byte{s.replyEvent(ev, confirmedReply(m), replyOpts{after: func(e *event) {
			e.Kind = 1
			_ = e.sign(s.sk)
		}})}
	})
	wantCode(t, err, CodeTimeout)
}

func TestAWrapWithABadSignatureIsIgnored(t *testing.T) {
	s := newFakeService(t)
	err := forged(t, s, func(m obj, ev *event) [][]byte {
		return [][]byte{s.replyEvent(ev, s.resultFor(m), replyOpts{wrapAfter: func(w *event) {
			w.Sig = strings.Repeat("0", 128)
		}})}
	})
	wantCode(t, err, CodeTimeout)
}

func TestPersistentGiftWrapsAreAcceptedToo(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_invoice", toolResult(testInvoice(obj{"status": "detected"})))
	c := testClient(t, s, Options{})
	if _, err := c.Info(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.set(func() {
		s.answerWith = func(m obj, ev *event) [][]byte {
			return [][]byte{s.replyEvent(ev, s.resultFor(m), replyOpts{kind: kindGiftWrap})}
		}
	})
	inv, err := c.GetInvoice(context.Background(), "0123456789abcdef0123456789abcdef")
	if err != nil || inv.Status != StatusDetected {
		t.Fatalf("%+v, %v", inv, err)
	}
}

func TestADuplicateReplyChangesNothing(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_invoice", toolResult(testInvoice(nil)))
	c := testClient(t, s, Options{})
	if _, err := c.Info(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.set(func() {
		s.answerWith = func(m obj, ev *event) [][]byte {
			r := s.replyEvent(ev, s.resultFor(m), replyOpts{})
			return [][]byte{r, r}
		}
	})
	for i := 0; i < 2; i++ {
		inv, err := c.GetInvoice(context.Background(), "0123456789abcdef0123456789abcdef")
		if err != nil || inv.Status != StatusPending {
			t.Fatalf("%+v, %v", inv, err)
		}
	}
}

func TestARelayRefusalIsANetworkError(t *testing.T) {
	s := newFakeService(t)
	s.set(func() { s.refuse = "blocked: not on the whitelist" })
	c := testClient(t, s, Options{})
	_, err := c.Info(context.Background())
	if e := wantCode(t, err, CodeNetwork); !strings.Contains(e.Message, "not on the whitelist") {
		t.Fatal(e.Message)
	}
}

func TestNoRelayIsANetworkErrorAndIsNotRemembered(t *testing.T) {
	s := newFakeService(t)
	c := testClient(t, s, Options{Relays: []string{"ws://127.0.0.1:1"}, ConnectTimeout: 2 * time.Second})
	_, err := c.Info(context.Background())
	if e := wantCode(t, err, CodeNetwork); !strings.Contains(e.Message, "no relay could be reached") {
		t.Fatal(e.Message)
	}
	c.mu.Lock()
	remembered := c.sess != nil || c.opening != nil
	c.mu.Unlock()
	if remembered {
		t.Fatal("failed connection remembered")
	}
}

func TestOneDeadRelayOfTwoIsFine(t *testing.T) {
	s := newFakeService(t)
	c := testClient(t, s, Options{Relays: []string{"ws://127.0.0.1:1", s.url}})
	if _, err := c.Info(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestNoOKFromAnyRelayIsANetworkError(t *testing.T) {
	s := newFakeService(t)
	c := testClient(t, s, Options{})
	c.publishTimeout = 300 * time.Millisecond
	if _, err := c.Info(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.set(func() { s.silent = true })
	start := time.Now()
	_, err := c.GetInvoice(context.Background(), "0123456789abcdef0123456789abcdef")
	if e := wantCode(t, err, CodeNetwork); e.Message != "Could not reach the service. (no relay accepted the request)" {
		t.Fatal(e.Message)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatal(d)
	}
}

func TestARelayThatDroppedIsRedialed(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_invoice", toolResult(testInvoice(nil)))
	c := testClient(t, s, Options{})
	ctx := context.Background()
	if _, err := c.Info(ctx); err != nil {
		t.Fatal(err)
	}
	s.dropAll()
	c.mu.Lock()
	tr := c.sess.t
	c.mu.Unlock()
	deadline := time.Now().Add(3 * time.Second)
	for len(tr.openRelays()) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("the drop went unnoticed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := c.GetInvoice(ctx, "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if n := s.connections(); n != 1 {
		t.Fatalf("%d connections", n)
	}
}

// waitDropped waits until the client has noticed that the relay dropped it.
func waitDropped(t *testing.T, c *Client) {
	t.Helper()
	c.mu.Lock()
	tr := c.sess.t
	c.mu.Unlock()
	for deadline := time.Now().Add(3 * time.Second); len(tr.openRelays()) > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the drop went unnoticed")
		}
	}
}

// checkAuths checks that the relay saw one AUTH per connection, each signed by
// the caller's session key and answering that connection's own challenge.
func checkAuths(t *testing.T, s *fakeService, c *Client, want int) {
	t.Helper()
	var auths []*event
	s.set(func() { auths = slices.Clone(s.auths) })
	if len(auths) != want {
		t.Fatalf("%d AUTH events, want %d", len(auths), want)
	}
	seen := map[string]bool{}
	for _, a := range auths {
		// The fake relay checked the kind, the tags and the signature.
		if a.Pubkey != c.Pubkey() {
			t.Fatalf("AUTH signed by %s, not the session key %s", a.Pubkey, c.Pubkey())
		}
		ch := a.tag("challenge")[1]
		if seen[ch] {
			t.Fatal("a challenge was answered twice")
		}
		seen[ch] = true
	}
}

// A relay that holds the subscription until the connection authenticates as
// its key delivers the replies once the client answers its challenge, and
// asks again after a reconnect.
func TestARelayThatAsksForAuthGetsItFromTheSessionKey(t *testing.T) {
	s := newFakeService(t)
	s.set(func() { s.auth = "hold" })
	s.setTool("get_invoice", toolResult(testInvoice(nil)))
	c := testClient(t, s, Options{})
	ctx := context.Background()
	if _, err := c.Info(ctx); err != nil {
		t.Fatal(err)
	}
	checkAuths(t, s, c, 1)
	s.dropAll()
	waitDropped(t, c)
	if _, err := c.GetInvoice(ctx, "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	checkAuths(t, s, c, 2)
	var reqs int
	s.set(func() { reqs = s.reqs })
	if reqs != 2 {
		t.Fatalf("%d REQs, want one per connection", reqs)
	}
}

// A relay that never sends a challenge gets no AUTH, and works as before.
func TestARelayThatNeverAsksGetsNoAuth(t *testing.T) {
	s := newFakeService(t)
	c := testClient(t, s, Options{})
	if _, err := c.Info(context.Background()); err != nil {
		t.Fatal(err)
	}
	var frames, reqs int
	s.set(func() { frames, reqs = s.authFrames, s.reqs })
	if frames != 0 || reqs != 1 {
		t.Fatalf("%d AUTH, %d REQ", frames, reqs)
	}
}

// A relay that closes the subscription with auth-required gets the AUTH and
// the subscription again, once: a second CLOSED is not answered with a third
// REQ.
func TestAuthRequiredClosedIsAnsweredWithOneResubscribe(t *testing.T) {
	s := newFakeService(t)
	s.set(func() { s.auth = "close" })
	s.setTool("get_invoice", toolResult(testInvoice(nil)))
	c := testClient(t, s, Options{})
	ctx := context.Background()
	if _, err := c.Info(ctx); err != nil {
		t.Fatal(err)
	}
	checkAuths(t, s, c, 1)
	var reqs int
	s.set(func() { reqs = s.reqs })
	if reqs != 2 {
		t.Fatalf("%d REQs, want 2", reqs)
	}
	s.closeAll("auth-required: again")
	time.Sleep(200 * time.Millisecond)
	var frames int
	s.set(func() { frames, reqs = s.authFrames, s.reqs })
	if frames != 1 || reqs != 2 {
		t.Fatalf("%d AUTH, %d REQ after a second CLOSED", frames, reqs)
	}
}

// A relay that accepts TCP and never completes the handshake must not slow
// down calls while another relay is open: it is redialed in the background.
func TestAnUnreachableRelayDoesNotSlowCallsDown(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_invoice", toolResult(testInvoice(nil)))
	// Timeouts where redialing before every send (the old behaviour) still
	// gets through the handshake (2 s for the relays + 3 sends x 0.4 s < 4 s)
	// but takes over a second for the three calls.
	c := testClient(t, s, Options{Relays: []string{s.url, hangingRelay(t)}, ConnectTimeout: 4 * time.Second})
	c.publishTimeout = 400 * time.Millisecond
	ctx := context.Background()
	if _, err := c.Info(ctx); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 3; i++ {
		if _, err := c.GetInvoice(ctx, "0123456789abcdef0123456789abcdef"); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d >= time.Second {
		t.Fatalf("three calls took %v", d)
	}
}

// Connecting gives the relays half the connect budget, so a relay that never
// answers is a network error, not the service's silence.
func TestOnlyAnUnreachableRelayIsANetworkError(t *testing.T) {
	s := newFakeService(t)
	c := testClient(t, s, Options{Relays: []string{hangingRelay(t)}, ConnectTimeout: time.Second})
	start := time.Now()
	_, err := c.Info(context.Background())
	wantCode(t, err, CodeNetwork)
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Fatal(d)
	}
}

func TestKeepalivePingsKeepTheConnection(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_invoice", toolResult(testInvoice(nil)))
	c := testClient(t, s, Options{})
	c.pingInterval = 20 * time.Millisecond
	ctx := context.Background()
	if _, err := c.Info(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if _, err := c.GetInvoice(ctx, "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if n := s.connections(); n != 1 {
		t.Fatalf("%d connections: pings broke a healthy one", n)
	}
}

func TestAFailedConnectIsForgottenEvenWhenItsCallerGaveUp(t *testing.T) {
	s := newFakeService(t)
	s.set(func() { s.answerWith = func(obj, *event) [][]byte { return nil } })
	c := testClient(t, s, Options{ConnectTimeout: 300 * time.Millisecond})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := c.Info(ctx)
	wantCode(t, err, CodeTimeout)
	time.Sleep(500 * time.Millisecond) // the abandoned connect times out on its own
	s.set(func() { s.answerWith = nil })
	if info, err := c.Info(context.Background()); err != nil || info.Name != "deadhop" {
		t.Fatalf("%+v, %v", info, err)
	}
}

func TestConcurrentCallsAfterADroppedRelayReconnectOnce(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_invoice", toolResult(testInvoice(nil)))
	c := testClient(t, s, Options{})
	ctx := context.Background()
	if _, err := c.Info(ctx); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	tr := c.sess.t
	c.mu.Unlock()
	s.dropAll()
	for deadline := time.Now().Add(3 * time.Second); len(tr.openRelays()) > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the drop went unnoticed")
		}
	}
	var before int
	s.set(func() { before = s.accepted })
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.GetInvoice(ctx, "0123456789abcdef0123456789abcdef")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	var after int
	s.set(func() { after = s.accepted })
	if after != before+1 {
		t.Fatalf("%d reconnections", after-before)
	}
}

func TestSilenceIsATimeout(t *testing.T) {
	s := newFakeService(t)
	s.set(func() { s.answerWith = func(obj, *event) [][]byte { return nil } })
	c := testClient(t, s, Options{ConnectTimeout: 500 * time.Millisecond})
	start := time.Now()
	_, err := c.Info(context.Background())
	wantCode(t, err, CodeTimeout)
	if time.Since(start) > 2*time.Second {
		t.Fatal(time.Since(start))
	}
}

func TestWaitForInvoicePollsUntilSettled(t *testing.T) {
	s := newFakeService(t)
	var mu sync.Mutex
	statuses := []string{"pending", "detected", "confirmed"}
	s.setTool("get_invoice", toolFunc(func(obj) any {
		mu.Lock()
		defer mu.Unlock()
		st := statuses[0]
		statuses = statuses[1:]
		return toolResult(testInvoice(obj{"status": st}))
	}))
	c := testClient(t, s, Options{})
	inv, err := c.WaitForInvoice(context.Background(), "0123456789abcdef0123456789abcdef", WaitOptions{Interval: 10 * time.Millisecond})
	if err != nil || inv.Status != StatusConfirmed {
		t.Fatalf("%+v, %v", inv, err)
	}
	if n := len(slices.DeleteFunc(s.toolCalls(), func(n string) bool { return n != "get_invoice" })); n != 3 {
		t.Fatalf("%d polls", n)
	}
}

func TestWaitForInvoiceStopsOnlyAtTheStatusesAsked(t *testing.T) {
	s := newFakeService(t)
	ctx := context.Background()
	id := "0123456789abcdef0123456789abcdef"
	c := testClient(t, s, Options{})

	// By default, expired ends the wait.
	s.setTool("get_invoice", toolResult(testInvoice(obj{"status": "expired"})))
	if inv, err := c.WaitForInvoice(ctx, id, WaitOptions{}); err != nil || inv.Status != StatusExpired {
		t.Fatalf("%+v, %v", inv, err)
	}

	// An expired invoice can still be paid late: asked for detected, the
	// wait goes on past expired.
	var mu sync.Mutex
	statuses := []string{"expired", "expired", "detected"}
	s.setTool("get_invoice", toolFunc(func(obj) any {
		mu.Lock()
		defer mu.Unlock()
		st := statuses[0]
		statuses = statuses[1:]
		return toolResult(testInvoice(obj{"status": st}))
	}))
	inv, err := c.WaitForInvoice(ctx, id, WaitOptions{Until: []InvoiceStatus{StatusDetected}, Interval: 10 * time.Millisecond})
	if err != nil || inv.Status != StatusDetected {
		t.Fatalf("%+v, %v", inv, err)
	}

	// Still expired when the deadline comes: a timeout.
	s.setTool("get_invoice", toolResult(testInvoice(obj{"status": "expired"})))
	tctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	_, err = c.WaitForInvoice(tctx, id, WaitOptions{Until: []InvoiceStatus{StatusDetected}, Interval: 50 * time.Millisecond})
	wantCode(t, err, CodeTimeout)
}

func TestWaitForInvoiceTimesOut(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_invoice", toolResult(testInvoice(nil)))
	c := testClient(t, s, Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := c.WaitForInvoice(ctx, "0123456789abcdef0123456789abcdef", WaitOptions{Interval: 50 * time.Millisecond})
	wantCode(t, err, CodeTimeout)
}

func TestCloseAndReopen(t *testing.T) {
	s := newFakeService(t)
	c := testClient(t, s, Options{})
	ctx := context.Background()
	if _, err := c.Info(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := c.Info(ctx); err != nil || info.Name != "deadhop" {
		t.Fatalf("%+v, %v", info, err)
	}
}

func TestCloseFailsCallsInFlight(t *testing.T) {
	s := newFakeService(t)
	c := testClient(t, s, Options{CallTimeout: 10 * time.Second})
	if _, err := c.Info(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.set(func() { s.answerWith = func(obj, *event) [][]byte { return nil } })
	time.AfterFunc(200*time.Millisecond, func() { _ = c.Close() })
	start := time.Now()
	_, err := c.GetInvoice(context.Background(), "0123456789abcdef0123456789abcdef")
	wantCode(t, err, CodeNetwork)
	if time.Since(start) > 5*time.Second {
		t.Fatal(time.Since(start))
	}
}

func TestCloseWhileConnecting(t *testing.T) {
	s := newFakeService(t)
	s.set(func() { s.answerWith = func(obj, *event) [][]byte { return nil } })
	c := testClient(t, s, Options{ConnectTimeout: 10 * time.Second})
	time.AfterFunc(200*time.Millisecond, func() { _ = c.Close() })
	_, err := c.Info(context.Background())
	wantCode(t, err, CodeNetwork)
	s.set(func() { s.answerWith = nil })
	if _, err := c.Info(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// Many goroutines share one client; replies come back out of order and each
// reaches the call it answers.
func TestConcurrentCalls(t *testing.T) {
	s := newFakeService(t)
	s.setTool("get_invoice", toolFunc(func(m obj) any {
		return toolResult(testInvoice(obj{"id": m["params"].(obj)["arguments"].(obj)["id"]}))
	}))
	s.set(func() {
		s.answerWith = func(m obj, ev *event) [][]byte {
			reply := s.replyEvent(ev, s.resultFor(m), replyOpts{})
			go func() {
				time.Sleep(time.Duration(rand.IntN(100)) * time.Millisecond)
				s.broadcast(reply)
			}()
			return nil
		}
	})
	c := testClient(t, s, Options{})
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("%032x", i+1)
			inv, err := c.GetInvoice(context.Background(), id)
			if err == nil && inv.ID != id {
				err = fmt.Errorf("asked for %s, got %s", id, inv.ID)
			}
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	// One connection for all of them.
	var inits int
	for _, r := range s.snapshot() {
		if r.message["method"] == "initialize" {
			inits++
		}
	}
	if inits != 1 {
		t.Fatalf("%d handshakes", inits)
	}
}

func TestBadConfigAndSecret(t *testing.T) {
	if _, err := New(Options{ServerPubkey: "nope", Relays: []string{"wss://relay.example.com"}}); !errors.Is(err, ErrInvalidConfig) ||
		err.Error() != `Invalid deadhop service config: it needs "server_pubkey" (hex or npub) and "relays" (ws:// or wss:// URLs).` {
		t.Fatal(err)
	}
	if _, err := New(Options{ServerPubkey: strings.Repeat("01", 32), Relays: []string{"wss://relay.example.com"}, SecretKey: "npub1xyz"}); !errors.Is(err, ErrInvalidSecretKey) ||
		err.Error() != "Enter an nsec or a 64-character hex secret key" {
		t.Fatal(err)
	}
	// 64 hex characters, but x = 2^256 - 1 is no point's x coordinate.
	if _, err := New(Options{ServerPubkey: strings.Repeat("ff", 32), Relays: []string{"wss://relay.example.com"}}); !errors.Is(err, ErrInvalidServerKey) ||
		err.Error() != "Invalid deadhop service config: the server key is not a valid public key." {
		t.Fatal(err)
	}
}

func TestNsecAndHexSecretGiveTheSameKey(t *testing.T) {
	sk, _ := btcec.NewPrivateKey()
	raw := sk.Serialize()
	cfg := Options{ServerPubkey: strings.Repeat("01", 32), Relays: []string{"wss://r.example.com"}}
	cfg.SecretKey = bech32Encode("nsec", raw)
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SecretKey = strings.ToUpper(fmt.Sprintf("%x", raw))
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if a.Pubkey() != b.Pubkey() || a.Pubkey() != xonly(sk) {
		t.Fatal("keys differ")
	}
	// No key: a fresh guest each time.
	cfg.SecretKey = ""
	g1, _ := New(cfg)
	g2, _ := New(cfg)
	if g1.Pubkey() == g2.Pubkey() || len(g1.Pubkey()) != 64 {
		t.Fatal("guest keys")
	}
}
