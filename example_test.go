package deadhop_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	deadhop "github.com/deadhop/client-go"
)

// A guest (no secret key) creates an invoice. The client mines the proof of
// work the service asks for first.
func ExampleClient_CreateInvoice() {
	client, err := deadhop.New(deadhop.Options{
		ServerPubkey: "npub1…", // the service's key: hex, npub or nprofile
		Relays:       []string{"wss://relay.example.com"},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	invoice, err := client.CreateInvoice(ctx, deadhop.CreateInvoice{AmountSat: 5000, Memo: "Order 42"})
	var apiErr *deadhop.Error
	if errors.As(err, &apiErr) {
		// apiErr.Message is fit to show to people; apiErr.Code is stable.
		log.Fatalf("%s: %s", apiErr.Code, apiErr.Message)
	} else if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Pay", invoice.BIP21)
}

// An operator's key creates invoices without proof of work, and can call the
// operator tools.
func ExampleClient_CreateInvoice_operator() {
	client, err := deadhop.New(deadhop.Options{
		ServerPubkey: "npub1…",
		Relays:       []string{"wss://relay.example.com"},
		SecretKey:    os.Getenv("DEADHOP_OPERATOR_NSEC"), // nsec or hex
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	ctx := context.Background()
	info, err := client.Info(ctx)
	if err != nil {
		log.Fatal(err)
	}
	if !info.IsAdmin {
		log.Fatal("this key is not an operator of the service")
	}
	invoice, err := client.CreateInvoice(ctx, deadhop.CreateInvoice{AmountSat: 100_000, ExpirySecs: 600})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(invoice.ID, invoice.Address)
}

// Wait until an invoice is paid and confirmed, or it expires, or an hour has
// passed.
func ExampleClient_WaitForInvoice() {
	client, err := deadhop.New(deadhop.Options{
		ServerPubkey: "npub1…",
		Relays:       []string{"wss://relay.example.com"},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	invoice, err := client.WaitForInvoice(ctx, "0123456789abcdef0123456789abcdef", deadhop.WaitOptions{
		Until:    []deadhop.InvoiceStatus{deadhop.StatusConfirmed, deadhop.StatusExpired},
		Interval: 10 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}
	switch invoice.Status {
	case deadhop.StatusConfirmed:
		fmt.Println("paid", invoice.ConfirmedSat, "sat")
	case deadhop.StatusExpired:
		fmt.Println("expired; received", invoice.ReceivedSat, "sat")
	}
}
