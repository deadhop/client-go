package deadhop

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"unicode/utf8"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// event is a Nostr event (NIP-01).
type event struct {
	ID        string     `json:"id"`
	Pubkey    string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int        `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
	Sig       string     `json:"sig"`
}

// writeJSONString writes s as a JSON string the way NIP-01 asks for the id:
// only `"`, `\` and the control characters are escaped (\b \t \n \f \r by
// name, the rest as \u00xx); everything else, including <, >, &, U+2028 and
// U+2029, is written as raw UTF-8. encoding/json cannot do this: it always
// escapes U+2028 and U+2029.
func writeJSONString(b *bytes.Buffer, s string) {
	const hexdigits = "0123456789abcdef"
	b.WriteByte('"')
	for i := 0; i < len(s); {
		c := s[i]
		if c >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && size == 1 {
				b.WriteString("�")
			} else {
				b.WriteString(s[i : i+size])
			}
			i += size
			continue
		}
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if c < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hexdigits[c>>4])
				b.WriteByte(hexdigits[c&0xf])
			} else {
				b.WriteByte(c)
			}
		}
		i++
	}
	b.WriteByte('"')
}

// serialize is the NIP-01 id preimage: [0,pubkey,created_at,kind,tags,content].
func serialize(pubkey string, createdAt int64, kind int, tags [][]string, content string) []byte {
	var b bytes.Buffer
	b.WriteString(`[0,`)
	writeJSONString(&b, pubkey)
	b.WriteByte(',')
	b.WriteString(strconv.FormatInt(createdAt, 10))
	b.WriteByte(',')
	b.WriteString(strconv.Itoa(kind))
	b.WriteByte(',')
	writeTags(&b, tags)
	b.WriteByte(',')
	writeJSONString(&b, content)
	b.WriteByte(']')
	return b.Bytes()
}

func writeTags(b *bytes.Buffer, tags [][]string) {
	b.WriteByte('[')
	for i, tag := range tags {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('[')
		for j, v := range tag {
			if j > 0 {
				b.WriteByte(',')
			}
			writeJSONString(b, v)
		}
		b.WriteByte(']')
	}
	b.WriteByte(']')
}

func (e *event) hash() [32]byte {
	return sha256.Sum256(serialize(e.Pubkey, e.CreatedAt, e.Kind, e.Tags, e.Content))
}

// sign sets the pubkey, id and signature.
func (e *event) sign(sk *btcec.PrivateKey) error {
	e.Pubkey = xonly(sk)
	h := e.hash()
	sig, err := schnorr.Sign(sk, h[:])
	if err != nil {
		return err
	}
	e.ID = hex.EncodeToString(h[:])
	e.Sig = hex.EncodeToString(sig.Serialize())
	return nil
}

// checkID reports whether the id is the hash of the event's fields.
func (e *event) checkID() bool {
	id, err := hex.DecodeString(e.ID)
	h := e.hash()
	return err == nil && bytes.Equal(id, h[:])
}

// checkSig reports whether sig is the event's pubkey's BIP-340 signature of
// its id.
func (e *event) checkSig() bool {
	id, err1 := hex.DecodeString(e.ID)
	pk, err2 := hex.DecodeString(e.Pubkey)
	sigb, err3 := hex.DecodeString(e.Sig)
	if err1 != nil || err2 != nil || err3 != nil || len(id) != 32 {
		return false
	}
	pub, err := schnorr.ParsePubKey(pk)
	if err != nil {
		return false
	}
	sig, err := schnorr.ParseSignature(sigb)
	return err == nil && sig.Verify(id, pub)
}

// verify checks both the id and the signature.
func (e *event) verify() bool { return e.checkID() && e.checkSig() }

// tag returns the first tag named name, or nil.
func (e *event) tag(name string) []string {
	for _, t := range e.Tags {
		if len(t) >= 2 && t[0] == name {
			return t
		}
	}
	return nil
}

var errEvent = errors.New("not an event")

// parseEvent reads an event, checking only its shape.
func parseEvent(raw []byte) (*event, error) {
	var w struct {
		ID        *string     `json:"id"`
		Pubkey    *string     `json:"pubkey"`
		CreatedAt *uint64     `json:"created_at"`
		Kind      *uint16     `json:"kind"`
		Tags      *[][]string `json:"tags"`
		Content   *string     `json:"content"`
		Sig       *string     `json:"sig"`
	}
	if _, ok := jsonObject(raw); !ok || json.Unmarshal(raw, &w) != nil {
		return nil, errEvent
	}
	if w.ID == nil || w.Pubkey == nil || w.CreatedAt == nil || w.Kind == nil || w.Tags == nil ||
		w.Content == nil || w.Sig == nil || *w.CreatedAt > 1<<62 ||
		len(*w.ID) != 64 || len(*w.Pubkey) != 64 || len(*w.Sig) != 128 {
		return nil, errEvent
	}
	return &event{
		ID: *w.ID, Pubkey: *w.Pubkey, CreatedAt: int64(*w.CreatedAt), Kind: int(*w.Kind),
		Tags: *w.Tags, Content: *w.Content, Sig: *w.Sig,
	}, nil
}

// marshal writes the event as JSON for a relay or for encryption.
func (e *event) marshal() []byte {
	var b bytes.Buffer
	b.WriteString(`{"id":`)
	writeJSONString(&b, e.ID)
	b.WriteString(`,"pubkey":`)
	writeJSONString(&b, e.Pubkey)
	b.WriteString(`,"created_at":`)
	b.WriteString(strconv.FormatInt(e.CreatedAt, 10))
	b.WriteString(`,"kind":`)
	b.WriteString(strconv.Itoa(e.Kind))
	b.WriteString(`,"tags":`)
	writeTags(&b, e.Tags)
	b.WriteString(`,"content":`)
	writeJSONString(&b, e.Content)
	b.WriteString(`,"sig":`)
	writeJSONString(&b, e.Sig)
	b.WriteByte('}')
	return b.Bytes()
}
