package deadhop

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func secretFromHex(t *testing.T, s string) *btcec.PrivateKey {
	t.Helper()
	sk, err := parseSecret(s)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func key32(t *testing.T, s string) [32]byte {
	var k [32]byte
	copy(k[:], unhex(t, s))
	return k
}

// The official NIP-44 vectors, from https://github.com/paulmillr/nip44.
type nip44Vectors struct {
	V2 struct {
		Valid struct {
			GetConversationKey []struct {
				Sec1            string `json:"sec1"`
				Pub2            string `json:"pub2"`
				ConversationKey string `json:"conversation_key"`
			} `json:"get_conversation_key"`
			GetMessageKeys struct {
				ConversationKey string `json:"conversation_key"`
				Keys            []struct {
					Nonce       string `json:"nonce"`
					ChachaKey   string `json:"chacha_key"`
					ChachaNonce string `json:"chacha_nonce"`
					HmacKey     string `json:"hmac_key"`
				} `json:"keys"`
			} `json:"get_message_keys"`
			CalcPaddedLen  [][2]int `json:"calc_padded_len"`
			EncryptDecrypt []struct {
				Sec1            string `json:"sec1"`
				Sec2            string `json:"sec2"`
				Nonce           string `json:"nonce"`
				Plaintext       string `json:"plaintext"`
				Payload         string `json:"payload"`
				ConversationKey string `json:"conversation_key"`
			} `json:"encrypt_decrypt"`
			EncryptDecryptLongMsg []struct {
				ConversationKey string `json:"conversation_key"`
				Nonce           string `json:"nonce"`
				Pattern         string `json:"pattern"`
				Repeat          int    `json:"repeat"`
				PlaintextSHA256 string `json:"plaintext_sha256"`
				PayloadSHA256   string `json:"payload_sha256"`
			} `json:"encrypt_decrypt_long_msg"`
		} `json:"valid"`
		Invalid struct {
			EncryptMsgLengths  []int `json:"encrypt_msg_lengths"`
			GetConversationKey []struct {
				Sec1 string `json:"sec1"`
				Pub2 string `json:"pub2"`
				Note string `json:"note"`
			} `json:"get_conversation_key"`
			Decrypt []struct {
				ConversationKey string `json:"conversation_key"`
				Payload         string `json:"payload"`
				Note            string `json:"note"`
			} `json:"decrypt"`
		} `json:"invalid"`
	} `json:"v2"`
}

func loadNIP44(t *testing.T) nip44Vectors {
	raw, err := os.ReadFile("testdata/nip44.vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	// The checksum published in NIP-44.
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != "269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040" {
		t.Fatalf("nip44.vectors.json checksum %x", sum)
	}
	var v nip44Vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNIP44ConversationKey(t *testing.T) {
	v := loadNIP44(t)
	if len(v.V2.Valid.GetConversationKey) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.V2.Valid.GetConversationKey {
		got, err := conversationKeyXOnly(secretFromHex(t, c.Sec1), unhex(t, c.Pub2))
		if err != nil || hex.EncodeToString(got[:]) != c.ConversationKey {
			t.Errorf("%s/%s: got %x, %v", c.Sec1, c.Pub2, got, err)
		}
	}
	for _, c := range v.V2.Invalid.GetConversationKey {
		sk, err := parseSecret(c.Sec1)
		if err == nil {
			_, err = conversationKeyXOnly(sk, unhex(t, c.Pub2))
		}
		if err == nil {
			t.Errorf("%s: accepted", c.Note)
		}
	}
}

func TestNIP44MessageKeysAndPadding(t *testing.T) {
	v := loadNIP44(t)
	mk := v.V2.Valid.GetMessageKeys
	for _, k := range mk.Keys {
		ck, cn, hk, err := messageKeys(key32(t, mk.ConversationKey), unhex(t, k.Nonce))
		if err != nil || hex.EncodeToString(ck) != k.ChachaKey || hex.EncodeToString(cn) != k.ChachaNonce || hex.EncodeToString(hk) != k.HmacKey {
			t.Errorf("message keys for %s", k.Nonce)
		}
	}
	for _, c := range v.V2.Valid.CalcPaddedLen {
		if got := paddedLen(c[0]); got != c[1] {
			t.Errorf("paddedLen(%d) = %d, want %d", c[0], got, c[1])
		}
	}
	for _, n := range v.V2.Invalid.EncryptMsgLengths {
		if _, err := pad(make([]byte, n)); err == nil {
			t.Errorf("padded a message of %d bytes", n)
		}
	}
}

func TestNIP44EncryptDecrypt(t *testing.T) {
	v := loadNIP44(t)
	if len(v.V2.Valid.EncryptDecrypt) == 0 || len(v.V2.Invalid.Decrypt) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.V2.Valid.EncryptDecrypt {
		sk2 := secretFromHex(t, c.Sec2)
		conv, err := conversationKey(secretFromHex(t, c.Sec1), sk2.PubKey())
		if err != nil || hex.EncodeToString(conv[:]) != c.ConversationKey {
			t.Fatalf("conversation key %x", conv)
		}
		// Symmetric: the other side derives the same key.
		if back, _ := conversationKey(sk2, secretFromHex(t, c.Sec1).PubKey()); back != conv {
			t.Fatal("conversation key is not symmetric")
		}
		payload, err := nip44EncryptNonce(conv, []byte(c.Plaintext), unhex(t, c.Nonce))
		if err != nil || payload != c.Payload {
			t.Errorf("encrypt %q: %v", c.Plaintext, err)
		}
		plain, err := nip44Decrypt(conv, c.Payload)
		if err != nil || string(plain) != c.Plaintext {
			t.Errorf("decrypt %q: %v", c.Plaintext, err)
		}
	}
	for _, c := range v.V2.Valid.EncryptDecryptLongMsg {
		plain := []byte(strings.Repeat(c.Pattern, c.Repeat))
		if sum := sha256.Sum256(plain); hex.EncodeToString(sum[:]) != c.PlaintextSHA256 {
			t.Fatal("long plaintext")
		}
		payload, err := nip44EncryptNonce(key32(t, c.ConversationKey), plain, unhex(t, c.Nonce))
		if sum := sha256.Sum256([]byte(payload)); err != nil || hex.EncodeToString(sum[:]) != c.PayloadSHA256 {
			t.Errorf("long message of %d bytes: %v", len(plain), err)
		}
		if back, err := nip44Decrypt(key32(t, c.ConversationKey), payload); err != nil || !bytes.Equal(back, plain) {
			t.Errorf("long message round trip: %v", err)
		}
	}
	for _, c := range v.V2.Invalid.Decrypt {
		if _, err := nip44Decrypt(key32(t, c.ConversationKey), c.Payload); err == nil {
			t.Errorf("decrypted invalid payload: %s", c.Note)
		}
	}
}

// The official BIP-340 vectors, for the signatures the client checks.
func TestBIP340Vectors(t *testing.T) {
	f, err := os.Open("testdata/bip340-vectors.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, row := range rows[1:] {
		secret, pub, aux, msg, sig, want := row[1], row[2], row[3], row[4], row[5], row[6] == "TRUE"
		// Event ids are always 32 bytes; the variable-length message vectors
		// (BIP-340 vectors 15 to 18) do not apply.
		if len(msg) != 64 {
			continue
		}
		e := &event{ID: strings.ToLower(msg), Pubkey: strings.ToLower(pub), Sig: strings.ToLower(sig)}
		if got := e.checkSig(); got != want {
			t.Errorf("vector %s (%s): verify = %v, want %v", row[0], row[7], got, want)
		}
		if secret != "" {
			var a [32]byte
			copy(a[:], unhex(t, aux))
			s, err := schnorr.Sign(secretFromHex(t, secret), unhex(t, msg), schnorr.CustomNonce(a))
			if err != nil || !strings.EqualFold(hex.EncodeToString(s.Serialize()), sig) {
				t.Errorf("vector %s: sign", row[0])
			}
		}
		checked++
	}
	if checked < 15 {
		t.Fatalf("only %d vectors", checked)
	}
}

// testdata/nip01-event.json was signed by an independent implementation
// (rust-nostr, through its Python bindings). Its tags and content hold every
// character NIP-01 treats specially: `"`, `\`, control characters (named and
// \u00xx), DEL, <, >, &, U+2028, U+2029, emoji and non-ASCII letters.
func TestNIP01SerializationMatchesAnotherImplementation(t *testing.T) {
	raw, err := os.ReadFile("testdata/nip01-event.json")
	if err != nil {
		t.Fatal(err)
	}
	e, err := parseEvent(bytes.TrimSpace(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range []string{"<>&", "\U0001F600", "\n", `"`, `\`, "\x01", "\x7f", " ", " ", "\b", "\f", "</script>"} {
		if !strings.Contains(e.Content, ch) {
			t.Fatalf("vector lacks %q", ch)
		}
	}
	if !e.checkID() || !e.checkSig() {
		t.Fatal("an event signed elsewhere does not verify here")
	}
	// The same fields signed here give the same id, and a valid signature.
	sk := secretFromHex(t, strings.Repeat("03", 32))
	mine := &event{CreatedAt: e.CreatedAt, Kind: e.Kind, Tags: e.Tags, Content: e.Content}
	if err := mine.sign(sk); err != nil {
		t.Fatal(err)
	}
	if mine.Pubkey != e.Pubkey || mine.ID != e.ID || !mine.verify() {
		t.Fatalf("id %s, want %s", mine.ID, e.ID)
	}
	// What we send parses back to the same event.
	back, err := parseEvent(mine.marshal())
	if err != nil || back.ID != e.ID || back.Content != e.Content || !back.verify() {
		t.Fatal("marshal round trip")
	}
	// A change to the content or a tag breaks the id.
	for _, tamper := range []func(*event){
		func(x *event) { x.Content += " " },
		func(x *event) { x.Tags[2][1] = "tag" },
		func(x *event) { x.CreatedAt++ },
	} {
		x, _ := parseEvent(bytes.TrimSpace(raw))
		tamper(x)
		if x.checkID() {
			t.Error("tampered event kept its id")
		}
	}
}

func TestBech32(t *testing.T) {
	sk := secretFromHex(t, strings.Repeat("01", 32))
	nsec := bech32Encode("nsec", unhex(t, strings.Repeat("01", 32)))
	if nsec != "nsec1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqstywftw" {
		t.Fatal(nsec)
	}
	k, err := parseSecret(nsec)
	if err != nil || xonly(k) != xonly(sk) {
		t.Fatal("nsec round trip")
	}
	for _, bad := range []string{
		"nsec1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqstywftq", // checksum
		"nsec1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqsTYWFTW", // mixed case
		"nsec1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqsb",      // short
		"npub1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3gdyxd", // wrong prefix
		bech32Encode("nsec", make([]byte, 32)),                            // zero key
		bech32Encode("nsec", bytes.Repeat([]byte{0xff}, 32)),              // above the curve order
	} {
		if _, err := parseSecret(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	// An npub that is not a point on the curve.
	if _, ok := NormalizePubkey(bech32Encode("npub", bytes.Repeat([]byte{0xff}, 32))); ok {
		t.Error("accepted an npub off the curve")
	}
}
