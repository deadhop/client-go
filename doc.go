// Package deadhop is a client for deadhop, an on-chain bitcoin invoice
// service reachable only over ContextVM (MCP JSON-RPC over Nostr).
//
// A Client creates invoices, looks them up and waits for them to be paid:
//
//	client, err := deadhop.New(deadhop.Options{
//		ServerPubkey: "npub1…",
//		Relays:       []string{"wss://relay.example.com"},
//	})
//	if err != nil { … }
//	defer client.Close()
//	invoice, err := client.CreateInvoice(ctx, deadhop.CreateInvoice{AmountSat: 5000, Memo: "Order 42"})
//
// The client connects lazily on the first call and is safe for concurrent use;
// share one per process.
//
// # Relays
//
// Every request goes to every open relay and succeeds when one accepts it.
// Connecting gives the relays half of Options.ConnectTimeout (at most 10 s),
// so an unreachable relay is reported as a network error. A relay that drops
// later is redialed: in the background while another relay is open, so one
// dead relay does not slow calls down, and before the send when none is. Open
// connections are pinged every 20 s so a silently dead one is noticed.
//
// # Keys and proof of work
//
// Requests are signed by Options.SecretKey. Without one the client uses a
// throwaway key: a guest, who must mine the proof of work (NIP-13) the
// service asks for before creating an invoice. Mining uses every CPU and stops
// with the context; the client refuses up front work beyond
// Options.MaxPowBits. An operator's key creates invoices without work.
//
// # Spam checks
//
// While the service sees invoice spam, CreateInvoice may meet a spam check: a
// capacity *Error whose Challenge is set. Without Options.OnChallenge the
// client takes the work route when the check offers it within MaxPowBits
// (SolveWork, on every CPU, stopped by the context) and sends the request
// again with the answer; otherwise it returns the error. With
// Options.OnChallenge set, the hook alone answers. Either way a call answers
// at most two checks. A malformed check is ignored: the error stays a plain
// capacity.
//
// # Trust
//
// Every reply is checked before any of it reaches the caller. A reply is only
// accepted when it decrypts (NIP-44), the event inside carries a valid id and
// signature by the service's key, and it names the request it answers. Its
// content must then have exactly the expected fields, in range, and an
// invoice's bip21 URI must pay exactly the address and amount shown.
// Anything else is dropped or reported as bad_response.
//
// # Errors
//
// Calls fail with an *Error carrying a stable ErrorCode and a Message fit to
// show to people. A context deadline gives CodeTimeout (errors.Is it against
// context.DeadlineExceeded too); a cancelled context gives context.Canceled.
//
// # Wire protocol
//
// A request is a JSON-RPC message in a kind 25910 event signed by the caller
// and addressed to the service with a "p" tag. It is encrypted with NIP-44 v2
// from a fresh throwaway key and sent as a kind 21059 gift wrap to every
// relay. Replies come back the same way, as kind 21059 or 1059 wraps.
//
// When a relay sends a NIP-42 challenge, the client answers it once per
// connection with a kind 22242 event signed by the key it reads replies for,
// and subscribes again (once) if the relay closed the subscription with
// "auth-required:". A relay that only delivers wraps to the key they name
// needs this; others never ask.
package deadhop
