<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://deadhop.run/docs/mark-fog.svg">
  <img alt="deadhop mark" src="https://deadhop.run/docs/mark.svg" width="72">
</picture>

# deadhop client for Go

Create bitcoin invoices on a [deadhop](https://deadhop.run) service and check that they are paid,
from your Go backend.

[![CI](https://img.shields.io/github/actions/workflow/status/deadhop/client-go/ci.yml?branch=main&style=for-the-badge&label=ci)](https://github.com/deadhop/client-go/actions/workflows/ci.yml)
[![Go Reference](https://img.shields.io/badge/go-reference-5fc6b9?style=for-the-badge&logo=go&logoColor=white)](https://pkg.go.dev/github.com/deadhop/client-go)
[![Go](https://img.shields.io/badge/go-1.24%2B-5fc6b9?style=for-the-badge)](go.mod)
[![License](https://img.shields.io/github/license/deadhop/client-go?style=for-the-badge)](LICENSE)

</div>

> [!WARNING]
> **Beta.** deadhop and this client are beta software, and there could be bugs. They have only been tested with
> small amounts: start small, with sums you can afford to lose. Known problems are in the
> [open issues](https://github.com/deadhop/client-go/issues); please report anything else you find.

A deadhop service has no web address. Your code reaches it through Nostr relays, with nothing
but the service's public key and a relay it listens on. This package handles that connection,
the proof of work a public invoice needs, and checking every answer before you see it. It is
the Go sibling of [`@deadhop/client`](https://github.com/deadhop/js/tree/main/packages/client)
and has no UI. Show the invoice with the JavaScript components, or on your own page.

```sh
go get github.com/deadhop/client-go
```

It needs Go 1.24 or later, and it is pure Go with no cgo. The Nostr cryptography (BIP-340
signatures, NIP-44 encryption) is built on [`btcec`](https://pkg.go.dev/github.com/btcsuite/btcd/btcec/v2) and
`golang.org/x/crypto`, and is tested against the official vectors.

## Create an invoice and check it is paid

```go
import deadhop "github.com/deadhop/client-go"

client, err := deadhop.New(deadhop.Options{
	ServerPubkey: os.Getenv("DEADHOP_SERVER_PUBKEY"), // hex, npub or nprofile
	Relays:       strings.Split(os.Getenv("DEADHOP_RELAYS"), ","),
	SecretKey:    os.Getenv("DEADHOP_BACKEND_NSEC"), // an operator key: no proof of work
})
if err != nil {
	log.Fatal(err)
}
defer client.Close()

invoice, err := client.CreateInvoice(ctx, deadhop.CreateInvoice{AmountSat: 21_000, Memo: "Order 42"})
if err != nil {
	log.Fatal(err)
}
fmt.Println(invoice.BIP21) // bitcoin:bcrt1q…?amount=0.00021000

// …later, before you ship:
paid, err := client.GetInvoice(ctx, invoice.ID)
if err == nil && paid.Status == deadhop.StatusConfirmed && paid.AmountSat == 21_000 {
	fmt.Println("ship it")
}
```

Create one `Client` per process and share it, since it is safe for concurrent use. It connects on
first use, keeps one connection, and tries again on the next call after a failure. Every call
takes a `context.Context`; a deadline or a cancellation stops it.

### Who signs

Leave `SecretKey` empty and the client makes a throwaway key, which makes it a guest. A guest can
create invoices only if the service allows public invoicing, and it first mines the work the
service asks for (across every CPU; tens of milliseconds at 16 bits). Set an `nsec` (or hex)
whose public key is in the service's operators (`DEADHOP_ADMINS`) to skip the work. An operator
key can also manage the service, so keep it in your server's secrets. See
[Give your backend a key](https://deadhop.run/docs/integrate-backend.html#give-your-backend-a-key).

## Check before you fulfil

`detected` means the payment has been seen. It is not final yet, and an unconfirmed payment can
still disappear, so wait for `confirmed`. An `expired` invoice can still become `confirmed`,
because the service keeps watching for late payments. When someone else created the invoice,
check the amount too.

There are no webhooks. Poll `GetInvoice`, or wait in a goroutine:

```go
ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
defer cancel()
invoice, err := client.WaitForInvoice(ctx, id, deadhop.WaitOptions{
	Until:    []deadhop.InvoiceStatus{deadhop.StatusConfirmed},
	Interval: 10 * time.Second,
})
```

## Spam checks

While a service sees invoice spam, it may answer `CreateInvoice` from a key without a recent
pass with a check instead of an invoice. The check comes as a `capacity` error that carries a
`*deadhop.Challenge` (`e.Challenge`). It offers a work route, a puzzle for people, or both. The
work route asks for a nonce that gives `WorkBits` of SHA-256 work on its token, 16 to 28 bits.
The puzzle (`Puzzle`) is a picture to read, turn or count, or two odd tiles out of twelve. Passing one lets the key create a few invoices unchecked.

`CreateInvoice` handles it for you. Without a hook it takes the work route. It mines on every
CPU (stopped by the context) and sends the request again with the answer, when the check offers
the route within `MaxPowBits`. Otherwise it returns the `capacity` error with the challenge. It
answers at most two checks per call.

To answer checks yourself (to show the puzzle to a person, say), set `Options.OnChallenge`.
It is then the only route. It returns the answer, or `nil, nil` to give up with the `capacity`
error.

```go
client, err := deadhop.New(deadhop.Options{
	ServerPubkey: os.Getenv("DEADHOP_SERVER_PUBKEY"),
	Relays:       strings.Split(os.Getenv("DEADHOP_RELAYS"), ","),
	OnChallenge: func(ctx context.Context, ch *deadhop.Challenge) (*deadhop.ChallengeAnswer, error) {
		if ch.WorkBits == 0 {
			return nil, nil // puzzle only: give up
		}
		nonce, err := deadhop.SolveWork(ctx, ch.Token, ch.WorkBits)
		if err != nil {
			return nil, err
		}
		return &deadhop.ChallengeAnswer{Token: ch.Token, Nonce: nonce}, nil
	},
})
```

A puzzle answer goes in `ChallengeAnswer.Answer`, normalised with `deadhop.NormaliseAnswer`,
together with `Puzzle.WorkBits` of work (`SolveWork` again). An operator key is never checked.

## Errors

Every failure the service or the client reports is an `*deadhop.Error` with a stable `Code`
and a `Message` fit to show to people.

```go
_, err := client.CreateInvoice(ctx, deadhop.CreateInvoice{AmountSat: 500})
var e *deadhop.Error
if errors.As(err, &e) && e.Code == deadhop.CodeInvalidParams {
	fmt.Println(e.Message) // The service rejected the request as invalid. (amount_sat must be between …)
}
```

| Code | Meaning |
| --- | --- |
| `unauthorized` | This key may not do that (is it in `DEADHOP_ADMINS`?) |
| `invalid_params` | The request was refused as invalid (amount out of range, bad id) |
| `not_found` | No such invoice |
| `rate_limited`, `capacity`, `paused` | Try again later, or the operator stopped invoicing. A `capacity` error may carry a spam check (see *Spam checks*) |
| `pow_rejected`, `pow_failed` | The proof of work was refused (check the clock), or the service asks for more than `MaxPowBits` (or a check's token is malformed) |
| `timeout`, `network` | The service did not answer on these relays |
| `bad_response` | The answer failed validation and was discarded |
| `internal` | The service had an internal error |

A context deadline gives `timeout`, which also matches `context.DeadlineExceeded` with
`errors.Is`; a cancelled context returns `context.Canceled`. `client.Info(ctx)` returns the
service's limits (`MinAmountSat`, `MaxAmountSat`, `MaxExpirySecs`, …) and how much proof of work
it asks of your key.

## API

Full reference on [pkg.go.dev](https://pkg.go.dev/github.com/deadhop/client-go).

| Name | What it is |
| --- | --- |
| `New(Options)` | One service. Returns `ErrInvalidConfig`, `ErrInvalidSecretKey` or `ErrInvalidServerKey` for unusable options |
| `Info(ctx)` | `ServiceInfo`: name, network, limits, `PowBits`, `IsAdmin` |
| `CreateInvoice(ctx, CreateInvoice{AmountSat, Memo, ExpirySecs})` | A new `Invoice` |
| `GetInvoice(ctx, id)` | The invoice now. Any key can read any invoice: the id is the capability |
| `WaitForInvoice(ctx, id, WaitOptions{Until, Interval})` | Polls until the status is in `Until` (default confirmed or expired) |
| `CallTool(ctx, name, args)` | Any other tool, such as the operator tools, as unvalidated JSON |
| `Close()` | Closes the relay connections; the next call opens them again |
| `Options.OnChallenge` | Answers spam checks yourself; unset, `CreateInvoice` takes the work route |
| `Challenge`, `Puzzle`, `Bitmap`, `ChallengeAnswer` | A spam check (`Error.Challenge`) and its answer |
| `SolveWork(ctx, token, bits)` | The work of a check, on every CPU: the nonce, as lowercase hex |
| `ChallengeWorkBits(token, nonce)`, `NormaliseAnswer(kind, raw)`, `ParseChallenge(raw)` | The rules of a check, as the service applies them |
| `ParseInvoice`, `ParseInfo`, `ParseConfig`, `NormalizePubkey`, `URIMatches` | The checks behind the client, for your own use |

## What is checked

The client refuses an answer before you see it when it is not the service's or not what you
asked for.

It checks who answered. Anyone can publish an event to your key on a relay. Replies arrive
encrypted (NIP-44) in a gift wrap signed by a throwaway key, so the wrap proves nothing. The
client reads a reply only when the event inside is signed by the service's key and names your
request, and it ignores everything else. A relay that asks (NIP-42) gets an AUTH signed by the
key the replies are addressed to, so it can keep them from anyone else reading that key.

It checks what the answer says. Invoices and service info must have exactly the expected fields,
in range. The `bip21` URI must pay exactly the invoice's address and amount, and an answer must
be about the invoice id or amount you asked for.

The JavaScript client follows the same rules, and both are tested against one set of cases
(`testdata/vectors.json`, generated from `@deadhop/client` by `testdata/gen-vectors.mjs`).

## Develop

You need Go 1.24+ and [`just`](https://github.com/casey/just).

```sh
just check      # gofmt, go vet, staticcheck, go mod tidy, tests with -race
just e2e        # against a running service: see below
```

The unit tests run against an in-process relay and service, including forged and tampered
replies. The end-to-end tests create, pay and confirm a real regtest invoice. They need the
regtest stack from [deadhop/stack](https://github.com/deadhop/stack) (`just up`, `just server`
there), then:

```sh
export DEADHOP_E2E_SERVER=<the service's hex key> DEADHOP_E2E_RELAY=ws://127.0.0.1:7777
export DEADHOP_E2E_PAY=<path to deadhop/stack>/scripts/dev-pay.sh       # optional: pays and confirms
export DEADHOP_E2E_OPERATOR_NSEC=<an operator nsec>                     # optional: the operator path
just e2e
```

```
.
├── .github/workflows/  ci.yml (every push and pull request), release.yml (tags)
├── testdata/           the shared vectors, NIP-44 and BIP-340 vectors, a rust-nostr event
├── client.go           Client, Options, the calls
├── transport.go        relays, gift wraps, matching replies to requests
├── event.go            NIP-01 events: serialize, sign, verify
├── nip44.go            NIP-44 v2 encryption
├── pow.go              NIP-13 proof of work
├── models.go           Invoice, ServiceInfo and their strict parsing
├── config.go, bech32.go, errors.go, doc.go
├── justfile
└── RELEASING.md        versions and tags
```

A release is a `vX.Y.Z` tag. [RELEASING.md](RELEASING.md) has the steps.

## Contributing

Issues and pull requests are welcome here. CI runs the same checks as `just check` on every pull
request. Doc changes go to [deadhop/site](https://github.com/deadhop/site).

## License

[MIT](LICENSE).
