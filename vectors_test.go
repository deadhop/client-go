package deadhop

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strconv"
	"testing"
)

// testdata/vectors.json is shared by every deadhop client: generated from the
// JavaScript client, so every client agrees.
type sharedVectors struct {
	Config []struct {
		Name  string `json:"name"`
		Input struct {
			ServerPubkey string   `json:"serverPubkey"`
			Relays       []string `json:"relays"`
		} `json:"input"`
		OK           bool   `json:"ok"`
		ServerPubkey string `json:"serverPubkey"`
	} `json:"config"`
	Invoice []valueCase `json:"invoice"`
	Info    []valueCase `json:"info"`
	Errors  []struct {
		Error     json.RawMessage `json:"error"`
		Code      ErrorCode       `json:"code"`
		Message   string          `json:"message"`
		Challenge bool            `json:"challenge"`
	} `json:"errors"`
	Challenge     []valueCase `json:"challenge"`
	ChallengeWork []struct {
		Token     string `json:"token"`
		Nonce     string `json:"nonce"`
		Bits      int    `json:"bits"`
		FirstWith int    `json:"first_with"`
	} `json:"challenge_work"`
	AnswerNormalise []struct {
		Kind   PuzzleKind `json:"kind"`
		Raw    string     `json:"raw"`
		Answer string     `json:"answer"`
	} `json:"answer_normalise"`
	ErrorMessages   map[ErrorCode]string `json:"error_messages"`
	LeadingZeroBits []struct {
		Hex  string `json:"hex"`
		Bits int    `json:"bits"`
	} `json:"leading_zero_bits"`
}

type valueCase struct {
	Name  string          `json:"name"`
	Value json.RawMessage `json:"value"`
	OK    bool            `json:"ok"`
}

func loadVectors(t *testing.T) sharedVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v sharedVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func codeOf(err error) ErrorCode {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestVectorsConfig(t *testing.T) {
	v := loadVectors(t)
	if len(v.Config) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.Config {
		t.Run(c.Name, func(t *testing.T) {
			cfg, err := ParseConfig(c.Input.ServerPubkey, c.Input.Relays)
			if !c.OK {
				if !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("accepted: %+v", cfg)
				}
				return
			}
			if err != nil || cfg.ServerPubkey != c.ServerPubkey || !slices.Equal(cfg.Relays, c.Input.Relays) {
				t.Fatalf("got %+v, %v", cfg, err)
			}
		})
	}
}

func TestVectorsInvoice(t *testing.T) {
	v := loadVectors(t)
	if len(v.Invoice) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.Invoice {
		t.Run(c.Name, func(t *testing.T) {
			inv, err := ParseInvoice(c.Value)
			if !c.OK {
				if codeOf(err) != CodeBadResponse {
					t.Fatalf("got %+v, %v", inv, err)
				}
				return
			}
			var want struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(c.Value, &want)
			if err != nil || inv.ID != want.ID {
				t.Fatalf("got %+v, %v", inv, err)
			}
		})
	}
}

func TestVectorsInfo(t *testing.T) {
	v := loadVectors(t)
	if len(v.Info) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.Info {
		t.Run(c.Name, func(t *testing.T) {
			info, err := ParseInfo(c.Value)
			if !c.OK {
				if codeOf(err) != CodeBadResponse {
					t.Fatalf("got %+v, %v", info, err)
				}
				return
			}
			var want struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(c.Value, &want)
			if err != nil || info.Name != want.Name {
				t.Fatalf("got %+v, %v", info, err)
			}
		})
	}
}

func TestVectorsErrors(t *testing.T) {
	v := loadVectors(t)
	if len(v.Errors) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.Errors {
		e := fromRPCError(c.Error)
		if e.Code != c.Code || e.Message != c.Message || e.Error() != c.Message || (e.Challenge != nil) != c.Challenge {
			t.Errorf("%.200s: got (%s, %q, %v), want (%s, %q, %v)", c.Error, e.Code, e.Message, e.Challenge != nil, c.Code, c.Message, c.Challenge)
		}
	}
}

func TestVectorsErrorMessages(t *testing.T) {
	v := loadVectors(t)
	if len(v.ErrorMessages) != len(ErrorCodes()) {
		t.Fatalf("%d messages for %d codes", len(v.ErrorMessages), len(ErrorCodes()))
	}
	for _, code := range ErrorCodes() {
		if got := newError(code, "").Message; got != v.ErrorMessages[code] {
			t.Errorf("%s: %q, want %q", code, got, v.ErrorMessages[code])
		}
	}
}

func TestVectorsLeadingZeroBits(t *testing.T) {
	v := loadVectors(t)
	if len(v.LeadingZeroBits) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.LeadingZeroBits {
		if got := LeadingZeroBits(c.Hex); got != c.Bits {
			t.Errorf("%s: %d, want %d", c.Hex, got, c.Bits)
		}
	}
}

func TestVectorsChallenge(t *testing.T) {
	v := loadVectors(t)
	if len(v.Challenge) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.Challenge {
		t.Run(c.Name, func(t *testing.T) {
			got, ok := ParseChallenge(c.Value)
			if ok != c.OK {
				t.Fatalf("got %v, want %v", ok, c.OK)
			}
			if !ok {
				return
			}
			var want struct {
				Token string `json:"token"`
			}
			_ = json.Unmarshal(c.Value, &want)
			if got.Token != want.Token || got.V != 1 {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestVectorsChallengeWork(t *testing.T) {
	v := loadVectors(t)
	if len(v.ChallengeWork) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.ChallengeWork {
		if got, err := ChallengeWorkBits(c.Token, c.Nonce); err != nil || got != c.Bits {
			t.Errorf("%s: %d, %v, want %d", c.Nonce, got, err, c.Bits)
		}
		if c.FirstWith == 0 {
			continue
		}
		// The first nonce from 0 up, as a single miner finds it.
		var n uint64
		for {
			bits, err := ChallengeWorkBits(c.Token, strconv.FormatUint(n, 16))
			if err != nil {
				t.Fatal(err)
			}
			if bits >= c.FirstWith {
				break
			}
			n++
		}
		if got := strconv.FormatUint(n, 16); got != c.Nonce {
			t.Errorf("first with %d bits: %s, want %s", c.FirstWith, got, c.Nonce)
		}
	}
}

func TestVectorsAnswerNormalise(t *testing.T) {
	v := loadVectors(t)
	if len(v.AnswerNormalise) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.AnswerNormalise {
		if got := NormaliseAnswer(c.Kind, c.Raw); got != c.Answer {
			t.Errorf("%s %q: %q, want %q", c.Kind, c.Raw, got, c.Answer)
		}
	}
}

// Go-specific edges of the same rules.
func TestParseEdges(t *testing.T) {
	base := `"id":"0123456789abcdef0123456789abcdef","address":"bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",` +
		`"memo":"m","status":"pending","received_sat":0,"confirmed_sat":0,"created_at":1700000000,` +
		`"expires_at":1700003600,"bip21":"bitcoin:bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080?amount=0.00050000",` +
		`"confirmations_required":1`
	for name, c := range map[string]struct {
		json string
		ok   bool
	}{
		"whole float":        {`{` + base + `,"amount_sat":50000.0,"settled_at":null}`, true},
		"exponent":           {`{` + base + `,"amount_sat":5e4,"settled_at":1.7e9}`, true},
		"bool as number":     {`{` + base + `,"amount_sat":true,"settled_at":null}`, false},
		"null amount":        {`{` + base + `,"amount_sat":null,"settled_at":null}`, false},
		"duplicate key":      {`{` + base + `,"amount_sat":50000,"settled_at":null,"memo":"n"}`, true},
		"huge integer":       {`{` + base + `,"amount_sat":50000,"settled_at":100000000000000000000}`, false},
		"settled_at as bool": {`{` + base + `,"amount_sat":50000,"settled_at":false}`, false},
	} {
		inv, err := ParseInvoice([]byte(c.json))
		if (err == nil) != c.ok {
			t.Errorf("%s: %+v, %v", name, inv, err)
		}
	}
	inv, _ := ParseInvoice([]byte(`{` + base + `,"amount_sat":5e4,"settled_at":1.7e9}`))
	if inv.SettledAt == nil || *inv.SettledAt != 1_700_000_000 || inv.AmountSat != 50_000 {
		t.Errorf("got %+v", inv)
	}
	if !URIMatches("bc1q", 150_000_000, "bitcoin:bc1q?amount=1.50000000") || URIMatches("bc1q", 1, "bitcoin:bc1q?amount=0.00000001&label=x") {
		t.Error("URIMatches")
	}
	// Whitespace the way Python's str.strip() sees it.
	if k, ok := NormalizePubkey("\x1c nostr:79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798　"); !ok || k != "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" {
		t.Error("NormalizePubkey with Unicode whitespace")
	}
	if _, err := ParseConfig(strings64("79be"), []string{"wss://relay.example .com"}); err == nil {
		t.Error("accepted a relay URL with a no-break space")
	}
}

func strings64(prefix string) string {
	return prefix + "667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
}
