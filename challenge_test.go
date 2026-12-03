package deadhop

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"
)

var testToken = func() string {
	b := make([]byte, ChallengeTokenBytes)
	for i := range b {
		b[i] = byte(i*37 + 11)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}()

func testBitmap(w, h int) obj {
	return obj{"w": w, "h": h, "depth": 2, "px": base64.StdEncoding.EncodeToString(make([]byte, (w*h+3)/4))}
}

// testChallenge is a work-only challenge of 16 bits unless over says otherwise.
func testChallenge(over obj) obj {
	base := obj{
		"v": 1, "token": testToken, "expires_at": 1700000300, "work_bits": 16,
		"pass_secs": 600, "pass_invoices": 3, "retry": false,
	}
	maps.Copy(base, over)
	return base
}

func challengeError(challenge any) rpcError {
	return rpcError{"code": -32007, "message": "a check is needed", "data": obj{"code": "capacity", "challenge": challenge}}
}

// challengedService answers create_invoice with a challenge until the request
// carries an answer for which ok says true, then with the invoice.
func challengedService(t *testing.T, challenge obj, ok func(answer obj) bool) *fakeService {
	s := newFakeService(t)
	s.setTool("create_invoice", toolFunc(func(m obj) any {
		args := m["params"].(obj)["arguments"].(obj)
		if answer, sent := args["challenge"].(obj); sent && ok(answer) {
			return toolResult(testInvoice(nil))
		}
		return challengeError(challenge)
	}))
	return s
}

func createCalls(s *fakeService) []fakeRequest {
	var out []fakeRequest
	for _, r := range s.snapshot() {
		if p, ok := r.message["params"].(obj); ok && p["name"] == "create_invoice" {
			out = append(out, r)
		}
	}
	return out
}

func workDone(t *testing.T, answer obj) int {
	bits, err := ChallengeWorkBits(answer["token"].(string), answer["nonce"].(string))
	if err != nil {
		t.Errorf("answer %v: %v", answer, err)
	}
	return bits
}

func TestChallengeWorkRouteIsAutomatic(t *testing.T) {
	s := challengedService(t, testChallenge(nil), func(a obj) bool { return workDone(t, a) >= 16 })
	c := testClient(t, s, Options{})
	inv, err := c.CreateInvoice(context.Background(), CreateInvoice{AmountSat: 50_000, Memo: "table 4"})
	if err != nil || inv.AmountSat != 50_000 {
		t.Fatalf("%+v, %v", inv, err)
	}
	calls := createCalls(s)
	if len(calls) != 2 {
		t.Fatalf("%d calls", len(calls))
	}
	args := calls[1].message["params"].(obj)["arguments"].(obj)
	answer := args["challenge"].(obj)
	if args["amount_sat"] != 50000.0 || args["memo"] != "table 4" || len(args) != 3 || len(answer) != 2 || answer["token"] != testToken {
		t.Fatal(args)
	}
	// A fresh request, with the work the service asks of every request.
	if calls[0].event.ID == calls[1].event.ID || calls[0].message["id"] == calls[1].message["id"] {
		t.Fatal("the retry reused the request")
	}
	if n := calls[1].event.tag("nonce"); n == nil || n[2] != "8" || workOf(calls[1].event) < 8 {
		t.Fatal(calls[1].event.Tags)
	}
}

func TestChallengeHookAnswers(t *testing.T) {
	ch := testChallenge(obj{"puzzle": obj{"kind": "characters", "work_bits": 0, "input": "text", "length": 5, "image": testBitmap(200, 72)}})
	s := challengedService(t, ch, func(a obj) bool { return a["answer"] == "K7XMP" })
	var seen []*Challenge
	c := testClient(t, s, Options{OnChallenge: func(_ context.Context, ch *Challenge) (*ChallengeAnswer, error) {
		seen = append(seen, ch)
		return &ChallengeAnswer{Token: ch.Token, Nonce: "0", Answer: NormaliseAnswer(ch.Puzzle.Kind, " k7 xmp ")}, nil
	}})
	if _, err := c.CreateInvoice(context.Background(), CreateInvoice{AmountSat: 50_000}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0].Puzzle == nil || seen[0].Puzzle.Image.W != 200 || seen[0].WorkBits != 16 {
		t.Fatalf("%+v", seen)
	}
	calls := createCalls(s)
	got := calls[len(calls)-1].message["params"].(obj)["arguments"].(obj)["challenge"].(obj)
	if len(got) != 3 || got["token"] != testToken || got["nonce"] != "0" || got["answer"] != "K7XMP" {
		t.Fatal(got)
	}
}

func TestChallengeHookDeclinesOrFails(t *testing.T) {
	s := challengedService(t, testChallenge(nil), func(obj) bool { return true })
	declines := testClient(t, s, Options{OnChallenge: func(context.Context, *Challenge) (*ChallengeAnswer, error) { return nil, nil }})
	_, err := declines.CreateInvoice(context.Background(), CreateInvoice{AmountSat: 50_000})
	if e := wantCode(t, err, CodeCapacity); e.Challenge == nil || e.Challenge.Token != testToken {
		t.Fatalf("%+v", e)
	}
	if n := len(createCalls(s)); n != 1 {
		t.Fatalf("%d calls", n)
	}
	boom := errors.New("boom")
	fails := testClient(t, s, Options{OnChallenge: func(context.Context, *Challenge) (*ChallengeAnswer, error) { return nil, boom }})
	if _, err := fails.CreateInvoice(context.Background(), CreateInvoice{AmountSat: 50_000}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
}

func TestChallengeBeyondMaxPowBitsIsReturned(t *testing.T) {
	s := challengedService(t, testChallenge(nil), func(obj) bool { return true })
	c := testClient(t, s, Options{MaxPowBits: 15})
	_, err := c.CreateInvoice(context.Background(), CreateInvoice{AmountSat: 50_000})
	if e := wantCode(t, err, CodeCapacity); e.Challenge == nil || e.Challenge.WorkBits != 16 {
		t.Fatalf("%+v", e)
	}
	if n := len(createCalls(s)); n != 1 {
		t.Fatalf("%d calls", n)
	}
	// A puzzle without a work route needs a hook.
	puzzle := testChallenge(obj{"puzzle": obj{"kind": "count", "of": "circle", "work_bits": 4, "input": "number", "image": testBitmap(32, 32)}})
	delete(puzzle, "work_bits")
	s.setTool("create_invoice", challengeError(puzzle))
	_, err = testClient(t, s, Options{}).CreateInvoice(context.Background(), CreateInvoice{AmountSat: 50_000})
	if e := wantCode(t, err, CodeCapacity); e.Challenge == nil || e.Challenge.Puzzle.Of != "circle" {
		t.Fatalf("%+v", e)
	}
}

func TestMalformedChallengeIsPlainCapacity(t *testing.T) {
	s := newFakeService(t)
	s.setTool("create_invoice", challengeError(testChallenge(obj{"v": 2})))
	c := testClient(t, s, Options{})
	_, err := c.CreateInvoice(context.Background(), CreateInvoice{AmountSat: 50_000})
	if e := wantCode(t, err, CodeCapacity); e.Challenge != nil || e.Message != "The service is busy. Try again later." {
		t.Fatalf("%+v", e)
	}
	if n := len(createCalls(s)); n != 1 {
		t.Fatalf("%d calls", n)
	}
}

func TestChallengeRetriesTwiceAtMost(t *testing.T) {
	s := challengedService(t, testChallenge(obj{"retry": true}), func(obj) bool { return false })
	var hooked int
	c := testClient(t, s, Options{OnChallenge: func(_ context.Context, ch *Challenge) (*ChallengeAnswer, error) {
		hooked++
		return &ChallengeAnswer{Token: ch.Token, Nonce: "1"}, nil
	}})
	_, err := c.CreateInvoice(context.Background(), CreateInvoice{AmountSat: 50_000})
	if e := wantCode(t, err, CodeCapacity); e.Challenge == nil || !e.Challenge.Retry {
		t.Fatalf("%+v", e)
	}
	if n := len(createCalls(s)); n != 3 || hooked != 2 {
		t.Fatalf("%d calls, %d answers", n, hooked)
	}
	// The work route counts the same way.
	auto := testClient(t, s, Options{})
	_, err = auto.CreateInvoice(context.Background(), CreateInvoice{AmountSat: 50_000})
	wantCode(t, err, CodeCapacity)
	if n := len(createCalls(s)); n != 6 {
		t.Fatalf("%d calls", n)
	}
}

func TestChallengeWorkStopsWithTheContext(t *testing.T) {
	s := challengedService(t, testChallenge(obj{"work_bits": 28}), func(obj) bool { return true })
	c := testClient(t, s, Options{})
	if _, err := c.Info(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	_, err := c.CreateInvoice(ctx, CreateInvoice{AmountSat: 50_000})
	if !errors.Is(err, context.Canceled) || time.Since(start) > 10*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	if n := len(createCalls(s)); n != 1 {
		t.Fatalf("%d calls", n)
	}
}

func TestSolveWork(t *testing.T) {
	ctx := context.Background()
	nonce, err := SolveWork(ctx, testToken, 12)
	if err != nil || nonce != strings.ToLower(nonce) || strings.HasPrefix(nonce, "0") && nonce != "0" {
		t.Fatal(nonce, err)
	}
	if bits, err := ChallengeWorkBits(testToken, nonce); err != nil || bits < 12 {
		t.Fatal(bits, err)
	}
	if nonce, err := SolveWork(ctx, testToken, 0); err != nil || nonce != "0" {
		t.Fatal(nonce, err)
	}
	for _, c := range []struct {
		token string
		bits  int
	}{{testToken, 29}, {testToken, -1}, {testToken[:len(testToken)-4], 4}, {testToken + "=", 4}, {"", 4}} {
		if _, err := SolveWork(ctx, c.token, c.bits); codeOf(err) != CodePowFailed {
			t.Errorf("%q, %d: %v", c.token, c.bits, err)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := SolveWork(cancelled, testToken, 28); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	_, err = SolveWork(short, testToken, 28)
	if wantCode(t, err, CodeTimeout); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestChallengeWorkBitsRefusesMalformedNonces(t *testing.T) {
	for _, nonce := range []string{"", "G", "AB", "-1", "12345678901234567", " 1"} {
		if _, err := ChallengeWorkBits(testToken, nonce); codeOf(err) != CodePowFailed {
			t.Errorf("%q: %v", nonce, err)
		}
	}
	if _, err := ChallengeWorkBits("AAAA", "0"); codeOf(err) != CodePowFailed {
		t.Error(err)
	}
}

// Go-specific edges of the challenge rules, beyond the shared vectors.
func TestParseChallengeEdges(t *testing.T) {
	enc := func(v obj) []byte { b, _ := json.Marshal(v); return b }
	without := func(o obj, k string) obj { c := maps.Clone(o); delete(c, k); return c }
	characters := obj{"kind": "characters", "work_bits": 20, "input": "text", "image": testBitmap(16, 16)}
	upright := obj{"kind": "upright", "work_bits": 20, "input": "turn", "image": testBitmap(16, 16)}
	tiles := make([]any, 12)
	for i := range tiles {
		tiles[i] = testBitmap(16, 16)
	}
	odd := obj{"kind": "odd", "work_bits": 20, "input": "choose", "tiles": tiles}
	with := func(p obj, k string, v any) obj { c := maps.Clone(p); c[k] = v; return c }
	for name, c := range map[string]struct {
		raw []byte
		ok  bool
	}{
		"v as 1.0":              {[]byte(strings.Replace(string(enc(testChallenge(nil))), `"v":1`, `"v":1.0`, 1)), true},
		"v as true":             {enc(testChallenge(obj{"v": true})), false},
		"null work_bits":        {enc(testChallenge(obj{"work_bits": nil, "puzzle": characters})), false},
		"null puzzle":           {enc(testChallenge(obj{"puzzle": nil})), false},
		"missing retry":         {enc(without(testChallenge(nil), "retry")), false},
		"missing expires_at":    {enc(without(testChallenge(nil), "expires_at")), false},
		"retry as 1":            {enc(testChallenge(obj{"retry": 1})), false},
		"Token in capitals":     {enc(without(testChallenge(obj{"Token": testToken}), "token")), false},
		"negative pass_secs":    {enc(testChallenge(obj{"pass_secs": -1})), false},
		"token with a newline":  {enc(testChallenge(obj{"token": testToken[:40] + "\n" + testToken[40:]})), false},
		"token with padding":    {enc(testChallenge(obj{"token": testToken + "="})), false},
		"token in base64":       {enc(testChallenge(obj{"token": "+" + testToken[1:]})), false},
		"not an object":         {[]byte(`[1]`), false},
		"not JSON":              {[]byte(`{`), false},
		"length 5":              {enc(testChallenge(obj{"puzzle": with(characters, "length", 5)})), true},
		"length 6":              {enc(testChallenge(obj{"puzzle": with(characters, "length", 6)})), false},
		"null length":           {enc(testChallenge(obj{"puzzle": with(characters, "length", nil)})), false},
		"characters with tiles": {enc(testChallenge(obj{"puzzle": with(characters, "tiles", tiles)})), false},
		"characters with of":    {enc(testChallenge(obj{"puzzle": with(characters, "of", "circle")})), false},
		"characters, no image":  {enc(testChallenge(obj{"puzzle": without(characters, "image")})), false},
		"puzzle work_bits 0":    {enc(testChallenge(obj{"puzzle": with(characters, "work_bits", 0)})), true},
		"puzzle work_bits 29":   {enc(testChallenge(obj{"puzzle": with(characters, "work_bits", 29)})), false},
		"turn of 24 steps":      {enc(testChallenge(obj{"puzzle": with(upright, "turn", obj{"steps": 24})})), true},
		"turn of 12 steps":      {enc(testChallenge(obj{"puzzle": with(upright, "turn", obj{"steps": 12})})), false},
		"turn with more":        {enc(testChallenge(obj{"puzzle": with(upright, "turn", obj{"steps": 24, "x": 1})})), false},
		"odd":                   {enc(testChallenge(obj{"puzzle": odd})), true},
		"odd choosing 2":        {enc(testChallenge(obj{"puzzle": with(odd, "choose", 2)})), true},
		"odd choosing 3":        {enc(testChallenge(obj{"puzzle": with(odd, "choose", 3)})), false},
		"odd with an image":     {enc(testChallenge(obj{"puzzle": with(odd, "image", testBitmap(16, 16))})), false},
		"odd tiles not a list":  {enc(testChallenge(obj{"puzzle": with(odd, "tiles", obj{})})), false},
		"odd with a bad tile":   {enc(testChallenge(obj{"puzzle": with(odd, "tiles", append(tiles[:11:11], testBitmap(8, 16)))})), false},
		"kind missing":          {enc(testChallenge(obj{"puzzle": without(characters, "kind")})), false},
		"kind not a string":     {enc(testChallenge(obj{"puzzle": with(characters, "kind", 1)})), false},
		"pixels with a newline": {enc(testChallenge(obj{"puzzle": with(characters, "image", obj{"w": 16, "h": 16, "depth": 2, "px": strings.Repeat("A", 40) + "\n" + strings.Repeat("A", 48)})})), false},
		"pixels without padding": {enc(testChallenge(obj{"puzzle": with(characters, "image", obj{"w": 16, "h": 17, "depth": 2,
			"px": strings.TrimRight(base64.StdEncoding.EncodeToString(make([]byte, 68)), "=")})})), false},
	} {
		if _, ok := ParseChallenge(c.raw); ok != c.ok {
			t.Errorf("%s: %v, want %v", name, ok, c.ok)
		}
	}
	// A capacity error without data, or with a challenge it cannot read, is plain.
	for _, raw := range []string{`{"code":-32007,"data":{"code":"capacity"}}`, `{"data":{"code":"capacity","challenge":null}}`} {
		if e := fromRPCError(json.RawMessage(raw)); e.Code != CodeCapacity || e.Challenge != nil {
			t.Errorf("%s: %+v", raw, e)
		}
	}
}

func TestBitmapLevels(t *testing.T) {
	px := make([]byte, 64)
	px[0] = 0b11_10_01_00
	b := Bitmap{W: 16, H: 16, Depth: 2, Px: base64.StdEncoding.EncodeToString(px)}
	levels := b.Levels()
	if len(levels) != 256 || levels[0] != 3 || levels[1] != 2 || levels[2] != 1 || levels[3] != 0 || levels[4] != 0 {
		t.Fatal(levels[:8])
	}
	b.H = 17
	if b.Levels() != nil {
		t.Fatal("levels for the wrong size")
	}
}

func TestNormaliseAnswerEdges(t *testing.T) {
	for _, c := range []struct {
		kind      PuzzleKind
		raw, want string
	}{
		{PuzzleCharacters, "\tab c d\n", "ABCD"},
		{PuzzleCharacters, strings.Repeat("x", 20), strings.Repeat("X", 16)},
		{PuzzleOdd, "10, 2,2 x 3,-1", "2,3,10"},
		{PuzzleOdd, "", ""},
		{PuzzleUpright, "-25", "23"},
		{PuzzleUpright, " 48 ", "0"},
		{PuzzleUpright, "left", "left"},
		{PuzzleCount, "-0", "0"},
		{PuzzleCount, " seven ", "seven"},
		{PuzzleCount, "123456789012345678901234567890", "1234567890123456"},
	} {
		if got := NormaliseAnswer(c.kind, c.raw); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.kind, c.raw, got, c.want)
		}
	}
}

// The hook may run while other calls go on: the client stays usable.
func TestChallengeHookRunsConcurrently(t *testing.T) {
	s := challengedService(t, testChallenge(nil), func(a obj) bool { return a["nonce"] == "1" })
	var mu sync.Mutex
	hooked := 0
	c := testClient(t, s, Options{OnChallenge: func(_ context.Context, ch *Challenge) (*ChallengeAnswer, error) {
		mu.Lock()
		hooked++
		mu.Unlock()
		return &ChallengeAnswer{Token: ch.Token, Nonce: "1"}, nil
	}})
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.CreateInvoice(context.Background(), CreateInvoice{AmountSat: 50_000}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if hooked != 3 {
		t.Fatal(hooked)
	}
}
