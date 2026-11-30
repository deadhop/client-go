package deadhop

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// InvoiceStatus is where an invoice is in its life.
type InvoiceStatus string

// The statuses an invoice can have.
const (
	StatusPending   InvoiceStatus = "pending"
	StatusDetected  InvoiceStatus = "detected"
	StatusConfirmed InvoiceStatus = "confirmed"
	StatusExpired   InvoiceStatus = "expired"
)

// Network is the bitcoin network the service runs on.
type Network string

// The networks a service can run on.
const (
	NetworkBitcoin  Network = "bitcoin"
	NetworkTestnet  Network = "testnet"
	NetworkTestnet4 Network = "testnet4"
	NetworkSignet   Network = "signet"
	NetworkRegtest  Network = "regtest"
)

// MaxMoneySat is the most satoshis any amount can be: 21 million bitcoin.
const MaxMoneySat int64 = 21_000_000 * 100_000_000

var (
	invoiceID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// Native segwit only; the charset also rules out anything that could break a URI.
	segwitAddress = regexp.MustCompile(`^(?:bc1|tb1|bcrt1)[02-9ac-hj-np-z]{20,87}$`)
)

// Invoice is an invoice as the service reports it.
type Invoice struct {
	// ID is 32 lowercase hex characters. Anyone who has the id can look the
	// invoice up.
	ID string `json:"id"`
	// Address is the native segwit address that receives the payment (fresh
	// per invoice).
	Address   string `json:"address"`
	AmountSat int64  `json:"amount_sat"`
	// Memo is written by whoever created the invoice, possibly a stranger:
	// show it as plain text.
	Memo   string        `json:"memo"`
	Status InvoiceStatus `json:"status"`
	// ReceivedSat is what was paid to the address so far, confirmed or not.
	ReceivedSat int64 `json:"received_sat"`
	// ConfirmedSat is what was paid with at least ConfirmationsRequired
	// confirmations.
	ConfirmedSat int64 `json:"confirmed_sat"`
	// CreatedAt, ExpiresAt and SettledAt are Unix times in seconds.
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	SettledAt *int64 `json:"settled_at"`
	// BIP21 is the bitcoin: payment URI for exactly Address and AmountSat.
	BIP21                 string `json:"bip21"`
	ConfirmationsRequired int64  `json:"confirmations_required"`
}

// ServiceInfo is what the service tells every caller about itself and its
// limits.
type ServiceInfo struct {
	Name    string  `json:"name"`
	Version string  `json:"version"`
	Network Network `json:"network"`
	// PublicInvoicing is whether callers that are not operators may create
	// invoices (with proof of work).
	PublicInvoicing bool `json:"public_invoicing"`
	// PowBits is the proof of work asked of this caller for each new invoice
	// (0 for operators).
	PowBits           int64 `json:"pow_bits"`
	PowWindowSecs     int64 `json:"pow_window_secs"`
	MinConfirmations  int64 `json:"min_confirmations"`
	DefaultExpirySecs int64 `json:"default_expiry_secs"`
	MaxExpirySecs     int64 `json:"max_expiry_secs"`
	MinAmountSat      int64 `json:"min_amount_sat"`
	MaxAmountSat      int64 `json:"max_amount_sat"`
	// IsAdmin is whether the signing key is one of the service's operators.
	IsAdmin bool `json:"is_admin"`
}

var errInvalid = errors.New("invalid")

// fields reads a JSON object that has exactly the given keys.
type fields struct {
	m   map[string]json.RawMessage
	err error
}

func exact(raw []byte, keys ...string) *fields {
	m, ok := jsonObject(raw)
	if !ok || len(m) != len(keys) {
		return &fields{err: errInvalid}
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return &fields{err: errInvalid}
		}
	}
	return &fields{m: m}
}

func (f *fields) fail() { f.err = errInvalid }

// integer reads a JSON number that is a whole number (1.0 counts, as in
// JavaScript; true never does) within [lo, hi].
func (f *fields) integer(key string, lo, hi int64) int64 {
	if f.err != nil {
		return 0
	}
	v, ok := wholeNumber(f.m[key])
	if !ok || v < lo || v > hi {
		f.fail()
		return 0
	}
	return v
}

func (f *fields) sats(key string) int64 { return f.integer(key, 0, MaxMoneySat) }

func (f *fields) text(key string, maxChars int) string {
	if f.err != nil {
		return ""
	}
	var s string
	// Counted in code points, as the service counts them.
	if !isJSONString(f.m[key]) || json.Unmarshal(f.m[key], &s) != nil || utf8.RuneCountInString(s) > maxChars {
		f.fail()
	}
	return s
}

func (f *fields) match(key string, re *regexp.Regexp) string {
	s := f.text(key, math.MaxInt)
	if f.err == nil && !re.MatchString(s) {
		f.fail()
	}
	return s
}

func (f *fields) oneOf(key string, allowed ...string) string {
	s := f.text(key, math.MaxInt)
	for _, a := range allowed {
		if f.err == nil && s == a {
			return s
		}
	}
	f.fail()
	return ""
}

func (f *fields) boolean(key string) bool {
	if f.err != nil {
		return false
	}
	switch string(bytes.TrimSpace(f.m[key])) {
	case "true":
		return true
	case "false":
		return false
	}
	f.fail()
	return false
}

func wholeNumber(raw json.RawMessage) (int64, bool) {
	s := string(bytes.TrimSpace(raw))
	if s == "" || (s[0] != '-' && (s[0] < '0' || s[0] > '9')) || !json.Valid(raw) {
		return 0, false
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return v, true
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f != math.Trunc(f) || f < math.MinInt64 || f >= math.MaxInt64 {
		return 0, false
	}
	return int64(f), true
}

// URIMatches reports whether bip21 pays exactly address and amountSat:
// "bitcoin:<address>?amount=<whole>.<8 digits>".
func URIMatches(address string, amountSat int64, bip21 string) bool {
	// Floor division, so a negative amount formats as Python's divmod does.
	whole, frac := amountSat/100_000_000, amountSat%100_000_000
	if frac < 0 {
		whole, frac = whole-1, frac+100_000_000
	}
	return bip21 == fmt.Sprintf("bitcoin:%s?amount=%d.%08d", address, whole, frac)
}

// ParseInvoice checks an invoice from the service: exactly the expected
// fields, each of the right type and range, and a bip21 URI that pays exactly
// the address and amount shown. Anything else is an *Error with code
// bad_response.
func ParseInvoice(raw []byte) (Invoice, error) {
	f := exact(raw, "id", "address", "amount_sat", "memo", "status", "received_sat", "confirmed_sat",
		"created_at", "expires_at", "settled_at", "bip21", "confirmations_required")
	inv := Invoice{
		ID:                    f.match("id", invoiceID),
		Address:               f.match("address", segwitAddress),
		AmountSat:             f.sats("amount_sat"),
		Memo:                  f.text("memo", 200),
		Status:                InvoiceStatus(f.oneOf("status", "pending", "detected", "confirmed", "expired")),
		ReceivedSat:           f.sats("received_sat"),
		ConfirmedSat:          f.sats("confirmed_sat"),
		CreatedAt:             f.integer("created_at", 0, math.MaxInt64),
		ExpiresAt:             f.integer("expires_at", 0, math.MaxInt64),
		BIP21:                 f.text("bip21", 200),
		ConfirmationsRequired: f.integer("confirmations_required", 1, 144),
	}
	if f.err == nil && string(bytes.TrimSpace(f.m["settled_at"])) != "null" {
		v := f.integer("settled_at", 0, math.MaxInt64)
		inv.SettledAt = &v
	}
	if f.err != nil || !URIMatches(inv.Address, inv.AmountSat, inv.BIP21) {
		return Invoice{}, newError(CodeBadResponse, "")
	}
	return inv, nil
}

// ParseInfo checks the service's description of itself. Anything unexpected
// is an *Error with code bad_response.
func ParseInfo(raw []byte) (ServiceInfo, error) {
	f := exact(raw, "name", "version", "network", "public_invoicing", "pow_bits", "pow_window_secs",
		"min_confirmations", "default_expiry_secs", "max_expiry_secs", "min_amount_sat", "max_amount_sat", "is_admin")
	info := ServiceInfo{
		Name:              f.text("name", 100),
		Version:           f.text("version", 40),
		Network:           Network(f.oneOf("network", "bitcoin", "testnet", "testnet4", "signet", "regtest")),
		PublicInvoicing:   f.boolean("public_invoicing"),
		PowBits:           f.integer("pow_bits", 0, 64),
		PowWindowSecs:     f.integer("pow_window_secs", 1, math.MaxInt64),
		MinConfirmations:  f.integer("min_confirmations", 1, 144),
		DefaultExpirySecs: f.integer("default_expiry_secs", 60, math.MaxInt64),
		MaxExpirySecs:     f.integer("max_expiry_secs", 60, math.MaxInt64),
		MinAmountSat:      f.sats("min_amount_sat"),
		MaxAmountSat:      f.sats("max_amount_sat"),
		IsAdmin:           f.boolean("is_admin"),
	}
	if f.err != nil {
		return ServiceInfo{}, newError(CodeBadResponse, "")
	}
	return info, nil
}
