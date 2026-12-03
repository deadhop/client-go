package deadhop

// Spam checks. While the service sees invoice spam, CreateInvoice from a key
// without a pass fails with capacity and a challenge in error.data.challenge.
// Anything that does not match exactly is ignored (the error stays a plain
// capacity): an older or newer service must never break the client.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// PuzzleKind is what a puzzle asks.
type PuzzleKind string

// The puzzle kinds.
const (
	// PuzzleCharacters asks for the characters in the picture.
	PuzzleCharacters PuzzleKind = "characters"
	// PuzzleUpright asks how many steps to turn the picture to stand it upright.
	PuzzleUpright PuzzleKind = "upright"
	// PuzzleOdd asks which two of the twelve tiles are the odd ones out.
	PuzzleOdd PuzzleKind = "odd"
	// PuzzleCount asks how many shapes of one kind (Puzzle.Of) the picture holds.
	PuzzleCount PuzzleKind = "count"
)

const (
	// MaxChallengeBytes is the largest challenge accepted, as compact JSON.
	MaxChallengeBytes = 16 * 1024
	// ChallengeTokenBytes is how many bytes a challenge token decodes to.
	ChallengeTokenBytes = 108
	// TurnSteps is the steps in a full turn of an upright puzzle.
	TurnSteps = 24
	// maxChallengeRetries is how many times CreateInvoice answers a challenge
	// before it gives up and returns the capacity error.
	maxChallengeRetries = 2
)

// Bitmap is a greyscale picture: 2 bits a pixel (0 background, 1 noise, 2
// secondary ink, 3 ink), 4 pixels a byte, row-major with no row padding,
// first pixel in the high bits. Px is standard base64 of exactly
// ceil(W·H/4) bytes.
type Bitmap struct {
	W     int    `json:"w"`
	H     int    `json:"h"`
	Depth int    `json:"depth"`
	Px    string `json:"px"`
}

// Levels returns the grey level (0 to 3) of every pixel, row by row.
func (b Bitmap) Levels() []byte {
	raw, ok := decodeBase64(b.Px, false)
	size := b.W * b.H
	if !ok || len(raw) != (size+3)/4 {
		return nil
	}
	levels := make([]byte, size)
	for i := range levels {
		levels[i] = raw[i>>2] >> (6 - 2*(i&3)) & 3
	}
	return levels
}

// PuzzleTurn is how an upright puzzle turns: one step is 360/Steps degrees.
type PuzzleTurn struct {
	Steps int `json:"steps"`
}

// Puzzle is the puzzle of a challenge. The service sends no prose: word it
// from Kind and Of.
type Puzzle struct {
	Kind PuzzleKind `json:"kind"`
	// Of is what a count puzzle counts: circle, square or triangle. Empty
	// for the other kinds.
	Of string `json:"of,omitempty"`
	// WorkBits is the work needed together with an answer (0 to 28 bits).
	WorkBits int `json:"work_bits"`
	// Input is how it is answered: text, turn, choose or number.
	Input string `json:"input"`
	// Length is how many characters to type (characters; 0 when not sent).
	Length int `json:"length,omitempty"`
	// Turn is set for an upright puzzle when the service sent it.
	Turn *PuzzleTurn `json:"turn,omitempty"`
	// Choose is how many tiles to pick (odd; 0 when not sent).
	Choose int `json:"choose,omitempty"`
	// Image is the picture of a characters, upright or count puzzle.
	Image *Bitmap `json:"image,omitempty"`
	// Tiles are the twelve tiles of an odd puzzle.
	Tiles []Bitmap `json:"tiles,omitempty"`
}

// Challenge is a spam check, from (*Error).Challenge.
type Challenge struct {
	V int `json:"v"`
	// Token is base64url of 108 bytes; the work is on these bytes. It is
	// valid for this key only, and spent by its first answer.
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
	// WorkBits is the work of the work route (16 to 28 bits), or 0 when the
	// route is off.
	WorkBits int `json:"work_bits,omitempty"`
	// PassSecs is how long a passed check lets this key create invoices
	// unchecked, and PassInvoices for how many (whichever ends first).
	PassSecs     int64 `json:"pass_secs"`
	PassInvoices int64 `json:"pass_invoices"`
	// Retry is true right after a wrong or spent answer.
	Retry bool `json:"retry"`
	// Puzzle is nil when puzzles are off; never together with WorkBits 0.
	Puzzle *Puzzle `json:"puzzle,omitempty"`
}

// ChallengeAnswer answers a challenge: CreateInvoice sends it as its
// challenge argument.
type ChallengeAnswer struct {
	Token string `json:"token"`
	// Nonce is 1 to 16 lowercase hex characters (a big-endian u64).
	Nonce string `json:"nonce"`
	// Answer is the puzzle's answer (see NormaliseAnswer); empty on the work route.
	Answer string `json:"answer,omitempty"`
}

// strict reads a JSON object whose keys are all in required or optional, with
// every required key present.
func strict(raw []byte, required []string, optional ...string) *fields {
	m, ok := jsonObject(raw)
	if !ok {
		return &fields{err: errInvalid}
	}
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return &fields{err: errInvalid}
		}
	}
	for k := range m {
		if !slices.Contains(required, k) && !slices.Contains(optional, k) {
			return &fields{err: errInvalid}
		}
	}
	return &fields{m: m}
}

func (f *fields) has(key string) bool {
	_, ok := f.m[key]
	return f.err == nil && ok
}

func (f *fields) bitmap(raw json.RawMessage) Bitmap {
	if f.err != nil {
		return Bitmap{}
	}
	b, ok := parseBitmap(raw)
	if !ok {
		f.fail()
	}
	return b
}

func parseBitmap(raw json.RawMessage) (Bitmap, bool) {
	f := exact(raw, "w", "h", "depth", "px")
	b := Bitmap{
		W:     int(f.integer("w", 16, 320)),
		H:     int(f.integer("h", 16, 320)),
		Depth: int(f.integer("depth", 2, 2)),
		Px:    f.text("px", math.MaxInt),
	}
	if f.err != nil {
		return Bitmap{}, false
	}
	px, ok := decodeBase64(b.Px, false)
	return b, ok && len(px) == (b.W*b.H+3)/4
}

func parsePuzzle(raw json.RawMessage) (*Puzzle, bool) {
	m, ok := jsonObject(raw)
	if !ok || !isJSONString(m["kind"]) {
		return nil, false
	}
	var kind string
	_ = json.Unmarshal(m["kind"], &kind)
	var f *fields
	p := &Puzzle{Kind: PuzzleKind(kind)}
	switch p.Kind {
	case PuzzleCharacters:
		f = strict(raw, []string{"kind", "work_bits", "input", "image"}, "length")
		p.Input = f.oneOf("input", "text")
		if f.has("length") {
			p.Length = int(f.integer("length", 5, 5))
		}
	case PuzzleUpright:
		f = strict(raw, []string{"kind", "work_bits", "input", "image"}, "turn")
		p.Input = f.oneOf("input", "turn")
		if f.has("turn") {
			t := exact(f.m["turn"], "steps")
			p.Turn = &PuzzleTurn{Steps: int(t.integer("steps", TurnSteps, TurnSteps))}
			if t.err != nil {
				f.fail()
			}
		}
	case PuzzleOdd:
		f = strict(raw, []string{"kind", "work_bits", "input", "tiles"}, "choose")
		p.Input = f.oneOf("input", "choose")
		if f.has("choose") {
			p.Choose = int(f.integer("choose", 2, 2))
		}
		if f.err == nil {
			var tiles []json.RawMessage
			list := bytes.TrimSpace(f.m["tiles"])
			if len(list) == 0 || list[0] != '[' || json.Unmarshal(list, &tiles) != nil || len(tiles) != 12 {
				f.fail()
			}
			for _, t := range tiles {
				p.Tiles = append(p.Tiles, f.bitmap(t))
			}
		}
	case PuzzleCount:
		f = strict(raw, []string{"kind", "of", "work_bits", "input", "image"})
		p.Of = f.oneOf("of", "circle", "square", "triangle")
		p.Input = f.oneOf("input", "number")
	default:
		return nil, false
	}
	p.WorkBits = int(f.integer("work_bits", 0, DefaultMaxPowBits))
	if p.Kind != PuzzleOdd {
		img := f.bitmap(f.m["image"])
		p.Image = &img
	}
	if f.err != nil {
		return nil, false
	}
	return p, true
}

// ParseChallenge checks a challenge from error.data.challenge, exactly as the
// JavaScript client does: at most MaxChallengeBytes as JSON, exactly the
// known fields, each in range. It reports false for anything else.
func ParseChallenge(raw []byte) (*Challenge, bool) {
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil || compact.Len() > MaxChallengeBytes {
		return nil, false
	}
	f := strict(raw, []string{"v", "token", "expires_at", "pass_secs", "pass_invoices", "retry"}, "work_bits", "puzzle")
	c := &Challenge{
		V:            int(f.integer("v", 1, 1)),
		Token:        f.text("token", 256),
		ExpiresAt:    f.integer("expires_at", 0, math.MaxInt64),
		PassSecs:     f.integer("pass_secs", 0, math.MaxInt64),
		PassInvoices: f.integer("pass_invoices", 0, math.MaxInt64),
		Retry:        f.boolean("retry"),
	}
	if f.has("work_bits") {
		c.WorkBits = int(f.integer("work_bits", 16, DefaultMaxPowBits))
	}
	if f.has("puzzle") {
		p, ok := parsePuzzle(f.m["puzzle"])
		if !ok {
			f.fail()
		}
		c.Puzzle = p
	}
	if f.err != nil || (c.WorkBits == 0 && c.Puzzle == nil) {
		return nil, false
	}
	if token, ok := decodeBase64(c.Token, true); !ok || len(token) != ChallengeTokenBytes {
		return nil, false
	}
	return c, true
}

const (
	stdAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)

// decodeBase64 decodes standard base64 with padding, or (url) base64url
// without padding, and nothing else: no whitespace, no other alphabet. Like
// the JavaScript client, it does not check the unused bits of the last
// character.
func decodeBase64(text string, url bool) ([]byte, bool) {
	body := text
	alphabet := urlAlphabet
	if !url {
		if len(text)%4 != 0 {
			return nil, false
		}
		body = strings.TrimSuffix(body, "=")
		body = strings.TrimSuffix(body, "=")
		alphabet = stdAlphabet
	}
	if len(body)%4 == 1 {
		return nil, false
	}
	out := make([]byte, 0, len(body)*3/4)
	var buffer, held uint
	for i := 0; i < len(body); i++ {
		v := strings.IndexByte(alphabet, body[i])
		if v < 0 {
			return nil, false
		}
		buffer = (buffer<<6 | uint(v)) & 0xffffff
		held += 6
		if held >= 8 {
			held -= 8
			out = append(out, byte(buffer>>held))
		}
	}
	return out, true
}

func challengeToken(token string) ([]byte, error) {
	b, ok := decodeBase64(token, true)
	if !ok || len(b) != ChallengeTokenBytes {
		return nil, newError(CodePowFailed, "The challenge token is malformed.")
	}
	return b, nil
}

var challengeNonce = regexp.MustCompile(`^[0-9a-f]{1,16}$`)

// ChallengeWorkBits is the work a nonce does on a challenge token: the leading
// zero bits of SHA-256(token bytes ‖ nonce as 8 big-endian bytes), as the
// service counts them. The nonce is 1 to 16 lowercase hex characters.
func ChallengeWorkBits(token, nonce string) (int, error) {
	b, err := challengeToken(token)
	if err != nil {
		return 0, err
	}
	if !challengeNonce.MatchString(nonce) {
		return 0, newError(CodePowFailed, "The nonce is malformed.")
	}
	n, _ := strconv.ParseUint(nonce, 16, 64)
	var nb [8]byte
	binary.BigEndian.PutUint64(nb[:], n)
	sum := sha256.Sum256(append(b, nb[:]...))
	return leadingZeroBytes(sum[:]), nil
}

// SolveWork finds a nonce that gives a challenge token bits of work (see
// ChallengeWorkBits), on every CPU, and returns it as the lowercase hex that
// ChallengeAnswer.Nonce takes. It refuses more than DefaultMaxPowBits and a
// malformed token with an *Error of code pow_failed, and stops with the
// context (context.Canceled, or a timeout *Error for a deadline).
func SolveWork(ctx context.Context, token string, bits int) (string, error) {
	if bits < 0 || bits > DefaultMaxPowBits {
		return "", newError(CodePowFailed, fmt.Sprintf("The service asks for %d bits of work; this client stops at %d.", bits, DefaultMaxPowBits))
	}
	b, err := challengeToken(token)
	if err != nil {
		return "", err
	}
	if ctx.Err() != nil {
		return "", ctxError(ctx)
	}
	if bits == 0 {
		// Every nonce will do: answer the first, as a miner counting from 0 would.
		return "0", nil
	}
	// The token is 108 bytes: the first block is hashed once.
	h := sha256.New()
	h.Write(b)
	state, _ := h.(encoding.BinaryMarshaler).MarshalBinary()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		once  sync.Once
		found bool
		nonce uint64
		wg    sync.WaitGroup
	)
	step := uint64(runtime.NumCPU())
	for w := uint64(0); w < step; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := sha256.New()
			var nb [8]byte
			sum := make([]byte, 0, 32)
			for n, i := w, 0; ; n, i = n+step, i+1 {
				if i&(1<<14-1) == 0 && ctx.Err() != nil {
					return
				}
				_ = h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state)
				binary.BigEndian.PutUint64(nb[:], n)
				h.Write(nb[:])
				sum = h.Sum(sum[:0])
				if leadingZeroBytes(sum) >= bits {
					once.Do(func() {
						found, nonce = true, n
						cancel()
					})
					return
				}
			}
		}()
	}
	wg.Wait()
	if !found {
		return "", ctxError(ctx)
	}
	return strconv.FormatUint(nonce, 16), nil
}

// isJSSpace is the whitespace JavaScript's \s and trim() match.
func isJSSpace(r rune) bool {
	switch {
	case r >= '\t' && r <= '\r', r == ' ', r == 0xa0, r == 0x1680, r >= 0x2000 && r <= 0x200a,
		r == 0x2028, r == 0x2029, r == 0x202f, r == 0x205f, r == 0x3000, r == 0xfeff:
		return true
	}
	return false
}

var (
	digits       = regexp.MustCompile(`^[0-9]+$`)
	signedDigits = regexp.MustCompile(`^-?[0-9]+$`)
)

// NormaliseAnswer puts a puzzle answer the way the service compares it:
// characters without whitespace and in capitals; upright as steps 0 to 23;
// count as a plain number; odd as tile numbers (from 0), deduplicated and
// ascending: "2,10". At most 16 characters.
func NormaliseAnswer(kind PuzzleKind, raw string) string {
	text := strings.TrimFunc(raw, isJSSpace)
	var out string
	switch {
	case kind == PuzzleCharacters:
		out = strings.ToUpper(strings.Map(func(r rune) rune {
			if isJSSpace(r) {
				return -1
			}
			return r
		}, raw))
	case kind == PuzzleOdd:
		var tiles []*big.Int
		for _, t := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || isJSSpace(r) }) {
			if !digits.MatchString(t) {
				continue
			}
			n, _ := new(big.Int).SetString(t, 10)
			if !slices.ContainsFunc(tiles, func(x *big.Int) bool { return x.Cmp(n) == 0 }) {
				tiles = append(tiles, n)
			}
		}
		slices.SortFunc(tiles, func(a, b *big.Int) int { return a.Cmp(b) })
		parts := make([]string, len(tiles))
		for i, n := range tiles {
			parts[i] = n.String()
		}
		out = strings.Join(parts, ",")
	case signedDigits.MatchString(text):
		n, _ := new(big.Int).SetString(text, 10)
		if kind == PuzzleUpright {
			n.Mod(n, big.NewInt(TurnSteps)) // Euclidean: never negative
		}
		out = n.String()
	default:
		out = text
	}
	return truncate(out, 16)
}

// answerChallenge is the answer CreateInvoice sends to a challenge, or nil to
// give up: the hook's when there is one, else the work route when it is on
// and within the client's MaxPowBits.
func (c *Client) answerChallenge(ctx context.Context, ch *Challenge) (*ChallengeAnswer, error) {
	if c.onChallenge != nil {
		return c.onChallenge(ctx, ch)
	}
	if ch.WorkBits == 0 || ch.WorkBits > c.maxPowBits {
		return nil, nil
	}
	nonce, err := SolveWork(ctx, ch.Token, ch.WorkBits)
	if err != nil {
		return nil, err
	}
	return &ChallengeAnswer{Token: ch.Token, Nonce: nonce}, nil
}
