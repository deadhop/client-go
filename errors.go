package deadhop

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

// ErrorCode says why a call failed. The first eight come from the service
// itself; the rest are found by the client.
type ErrorCode string

// The stable error codes. Their values never change.
const (
	CodeInvalidParams ErrorCode = "invalid_params"
	CodeUnauthorized  ErrorCode = "unauthorized"
	CodeNotFound      ErrorCode = "not_found"
	CodePowRejected   ErrorCode = "pow_rejected"
	CodeRateLimited   ErrorCode = "rate_limited"
	CodeCapacity      ErrorCode = "capacity"
	CodePaused        ErrorCode = "paused"
	CodeInternal      ErrorCode = "internal"
	CodeBadResponse   ErrorCode = "bad_response"
	CodePowFailed     ErrorCode = "pow_failed"
	CodeTimeout       ErrorCode = "timeout"
	CodeNetwork       ErrorCode = "network"
)

var errorCodes = []ErrorCode{
	CodeInvalidParams, CodeUnauthorized, CodeNotFound, CodePowRejected,
	CodeRateLimited, CodeCapacity, CodePaused, CodeInternal,
	CodeBadResponse, CodePowFailed, CodeTimeout, CodeNetwork,
}

// ErrorCodes returns every error code, the eight the service sends first.
func ErrorCodes() []ErrorCode { return append([]ErrorCode(nil), errorCodes...) }

var messages = map[ErrorCode]string{
	CodeInvalidParams: "The service rejected the request as invalid.",
	CodeUnauthorized:  "This key is not allowed to do that.",
	CodeNotFound:      "Invoice not found.",
	CodePowRejected:   "Proof of work was rejected. Check that your clock is correct and try again.",
	CodeRateLimited:   "Too many requests. Wait a minute and try again.",
	CodeCapacity:      "The service is busy. Try again later.",
	CodePaused:        "Invoicing is stopped by the operator.",
	CodeInternal:      "The service had an internal error.",
	CodeBadResponse:   "The service sent a response this app does not understand.",
	CodePowFailed:     "Could not compute the proof of work.",
	CodeNetwork:       "Could not reach the service.",
	CodeTimeout:       "The service did not answer. It may be offline, still starting, or not listening on these relays.",
}

// Error is every failure a call reports: a stable Code and a Message fit to
// show to people. Use errors.As to get at it.
type Error struct {
	// Code is why the call failed.
	Code ErrorCode
	// Message is the fixed text for Code, sometimes followed by a detail in
	// parentheses (the relay's refusal, the service's reason for invalid params).
	Message string
	// Challenge is the spam check that lets the request through, with
	// CodeCapacity only. It is nil when the service is simply busy, or sent a
	// check this client does not understand. See Options.OnChallenge.
	Challenge *Challenge

	cause error
}

func (e *Error) Error() string { return e.Message }

// Unwrap returns the underlying cause, if any (context.DeadlineExceeded for a
// timeout caused by the caller's context).
func (e *Error) Unwrap() error { return e.cause }

func newError(code ErrorCode, detail string) *Error {
	msg := messages[code]
	if detail != "" {
		msg += " (" + detail + ")"
	}
	return &Error{Code: code, Message: msg}
}

// ctxError turns a finished context into the error a call returns: a timeout
// for a deadline, the context's own error for a cancellation.
func ctxError(ctx context.Context) error {
	err := ctx.Err()
	if errors.Is(err, context.DeadlineExceeded) {
		e := newError(CodeTimeout, "")
		e.cause = err
		return e
	}
	return err
}

// truncate keeps the first n code points of s.
func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i := 0
	for j := range s {
		if i == n {
			return s[:j]
		}
		i++
	}
	return s
}

// pySpace is the whitespace Python's str.isspace() and re's \s match.
const pySpace = `\t\n\v\f\r \x1c-\x1f\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

var (
	mcpPrefix     = regexp.MustCompile(`^MCP error -?\p{Nd}+:[` + pySpace + `]*`)
	invalidPrefix = regexp.MustCompile(`^invalid parameters:[` + pySpace + `]*`)
)

func isPySpace(r rune) bool {
	switch {
	case r >= '\t' && r <= '\r', r == ' ', r >= 0x1c && r <= 0x1f, r == 0x85, r == 0xa0, r == 0x1680,
		r >= 0x2000 && r <= 0x200a, r == 0x2028, r == 0x2029, r == 0x202f, r == 0x205f, r == 0x3000:
		return true
	}
	return false
}

func pyStrip(s string) string { return strings.TrimFunc(s, isPySpace) }

// reason is why the service refused a request, in its own words, without
// protocol prefixes.
func reason(message json.RawMessage) string {
	var s string
	if !isJSONString(message) || json.Unmarshal(message, &s) != nil {
		return ""
	}
	s = mcpPrefix.ReplaceAllString(s, "")
	s = pyStrip(invalidPrefix.ReplaceAllString(s, ""))
	return truncate(s, 300)
}

// fromRPCError maps a JSON-RPC error object from the service to an *Error.
// Only the reason given for invalid parameters is shown; every other code
// keeps its fixed text, so nothing else the service says reaches the caller.
func fromRPCError(raw json.RawMessage) *Error {
	obj, ok := jsonObject(raw)
	var code string
	if ok {
		if data, ok := jsonObject(obj["data"]); ok && isJSONString(data["code"]) {
			_ = json.Unmarshal(data["code"], &code)
		}
	}
	if code == string(CodeInvalidParams) {
		return newError(CodeInvalidParams, reason(obj["message"]))
	}
	if code == string(CodeCapacity) {
		// Anything but a well-formed check leaves a plain capacity.
		e := newError(CodeCapacity, "")
		data, _ := jsonObject(obj["data"])
		if raw, ok := data["challenge"]; ok {
			e.Challenge, _ = ParseChallenge(raw)
		}
		return e
	}
	for _, c := range errorCodes[:8] {
		if code == string(c) {
			return newError(c, "")
		}
	}
	return newError(CodeNetwork, "")
}

// jsonObject decodes raw as a JSON object, keeping its values raw.
func jsonObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	raw = trimJSON(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return nil, false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil, false
	}
	return m, true
}

func trimJSON(raw []byte) []byte {
	for len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t' || raw[0] == '\n' || raw[0] == '\r') {
		raw = raw[1:]
	}
	return raw
}

func isJSONString(raw json.RawMessage) bool {
	raw = trimJSON(raw)
	return len(raw) > 0 && raw[0] == '"'
}
