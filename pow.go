package deadhop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"fmt"
	"hash"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultMaxPowBits is the most proof of work the client attempts unless
// Options.MaxPowBits says otherwise. Each bit doubles the time.
const DefaultMaxPowBits = 28

// LeadingZeroBits is the number of leading zero bits of a hex string (NIP-13).
// It stops at the first character that is not a hex digit.
func LeadingZeroBits(hexID string) int {
	n := 0
	for i := 0; i < len(hexID); i++ {
		v, err := strconv.ParseUint(hexID[i:i+1], 16, 8)
		if err != nil {
			return n
		}
		if v == 0 {
			n += 4
			continue
		}
		switch {
		case v >= 8:
		case v >= 4:
			n++
		case v >= 2:
			n += 2
		default:
			n += 3
		}
		break
	}
	return n
}

func leadingZeroBytes(h []byte) int {
	n := 0
	for _, b := range h {
		if b == 0 {
			n += 8
			continue
		}
		for b&0x80 == 0 {
			n++
			b <<= 1
		}
		break
	}
	return n
}

type powError struct{ msg string }

func (e powError) Error() string { return e.msg }

// mine adds a NIP-13 nonce tag committing to bits to e (unsigned, Pubkey set)
// and searches nonces until its id has at least bits leading zero bits. The
// work is spread over every CPU; created_at follows the clock while mining, as
// the service only accepts recent events.
func mine(ctx context.Context, e *event, bits, maxBits int, now func() time.Time) error {
	if bits > maxBits {
		return powError{fmt.Sprintf("The service asks for %d bits of proof of work; this client stops at %d.", bits, maxBits)}
	}
	base := e.Tags
	commit := strconv.Itoa(bits)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		next  atomic.Uint64
		once  sync.Once
		found struct {
			ok        bool
			nonce     uint64
			createdAt int64
		}
		wg sync.WaitGroup
	)
	const chunk = 1 << 14
	workers := runtime.NumCPU()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var (
				createdAt int64 = -1
				state     []byte
				suffix    []byte
				h         = sha256.New()
				sum       = make([]byte, 0, 32)
				num       = make([]byte, 0, 20)
			)
			for ctx.Err() == nil {
				start := next.Add(chunk) - chunk
				if ts := now().Unix(); ts != createdAt {
					createdAt = ts
					state, suffix = minePrefix(e, base, commit, createdAt)
				}
				for n := start; n < start+chunk; n++ {
					_ = h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state)
					num = strconv.AppendUint(num[:0], n, 10)
					h.Write(num)
					h.Write(suffix)
					sum = h.Sum(sum[:0])
					if leadingZeroBytes(sum) >= bits {
						once.Do(func() {
							found.ok, found.nonce, found.createdAt = true, n, createdAt
							cancel()
						})
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	if !found.ok {
		return ctxError(ctx)
	}
	e.CreatedAt = found.createdAt
	e.Tags = append(append([][]string(nil), base...), []string{"nonce", strconv.FormatUint(found.nonce, 10), commit})
	// Never sign (and send) an event the service would refuse.
	h := e.hash()
	if leadingZeroBytes(h[:]) < bits || LeadingZeroBits(hex.EncodeToString(h[:])) < bits {
		return powError{"The miner returned an event without the required work."}
	}
	return nil
}

// minePrefix returns the hash state after everything before the nonce, and
// what follows it.
func minePrefix(e *event, base [][]string, commit string, createdAt int64) ([]byte, []byte) {
	const marker = "\x00nonce\x00"
	tags := append(append([][]string(nil), base...), []string{"nonce", marker, commit})
	full := serialize(e.Pubkey, createdAt, e.Kind, tags, e.Content)
	esc := []byte(`"\u0000nonce\u0000"`)
	i := bytes.Index(full, esc)
	prefix := append(append([]byte(nil), full[:i]...), '"')
	suffix := append([]byte{'"'}, full[i+len(esc):]...)
	var h hash.Hash = sha256.New()
	h.Write(prefix)
	state, _ := h.(encoding.BinaryMarshaler).MarshalBinary()
	return state, suffix
}
