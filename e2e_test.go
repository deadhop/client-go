package deadhop_test

// End to end against a running deadhop service on regtest.
//
// Skipped unless DEADHOP_E2E_SERVER (the service's key) and DEADHOP_E2E_RELAY
// are set. With DEADHOP_E2E_PAY (a command run as `<cmd> <address> <sats> 1`,
// such as deadhop/stack's scripts/dev-pay.sh; split on spaces) it also pays an
// invoice and waits for it to confirm. DEADHOP_E2E_OPERATOR_NSEC adds an
// operator, who mines no work.

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	deadhop "github.com/deadhop/client-go"
)

func e2eClient(t *testing.T, secret string) *deadhop.Client {
	t.Helper()
	server, relay := os.Getenv("DEADHOP_E2E_SERVER"), os.Getenv("DEADHOP_E2E_RELAY")
	if server == "" || relay == "" {
		t.Skip("no deadhop service configured (DEADHOP_E2E_SERVER, DEADHOP_E2E_RELAY)")
	}
	c, err := deadhop.New(deadhop.Options{ServerPubkey: server, Relays: []string{relay}, SecretKey: secret})
	if err != nil {
		// The errors New returns are fixed texts, never the options (which
		// may hold a secret key).
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestE2EGuestCreatesPaysAndSeesItConfirmed(t *testing.T) {
	c := e2eClient(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	info, err := c.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.IsAdmin {
		t.Fatal("a throwaway key is an operator")
	}
	// Characters NIP-01 serialization and the JSON encoder treat specially.
	memo := `e2e: go 🐹 <a&b> "q" \ é`
	inv, err := c.CreateInvoice(ctx, deadhop.CreateInvoice{AmountSat: 21_000, Memo: memo})
	if err != nil {
		t.Fatal(err)
	}
	if inv.Status != deadhop.StatusPending || inv.Memo != memo {
		t.Fatalf("%+v", inv)
	}
	t.Logf("created %s with %d bits of work", inv.ID, info.PowBits)
	got, err := c.GetInvoice(ctx, inv.ID)
	if err != nil || got.ID != inv.ID {
		t.Fatalf("%+v, %v", got, err)
	}
	pay := strings.Fields(os.Getenv("DEADHOP_E2E_PAY"))
	if len(pay) == 0 {
		t.Skip("DEADHOP_E2E_PAY not set: created, not paid")
	}
	cmd := exec.CommandContext(ctx, pay[0], append(pay[1:], inv.Address, "21000", "1")...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	wctx, wcancel := context.WithTimeout(ctx, 2*time.Minute)
	defer wcancel()
	done, err := c.WaitForInvoice(wctx, inv.ID, deadhop.WaitOptions{Interval: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != deadhop.StatusConfirmed || done.ConfirmedSat != 21_000 || done.SettledAt == nil {
		t.Fatalf("%+v", done)
	}
}

func TestE2EOperatorCreatesWithoutWork(t *testing.T) {
	nsec := os.Getenv("DEADHOP_E2E_OPERATOR_NSEC")
	if nsec == "" {
		t.Skip("DEADHOP_E2E_OPERATOR_NSEC not set")
	}
	c := e2eClient(t, nsec)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	info, err := c.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsAdmin {
		t.Fatal("the operator key is not an operator")
	}
	inv, err := c.CreateInvoice(ctx, deadhop.CreateInvoice{AmountSat: 5_000})
	if err != nil {
		t.Fatal(err)
	}
	if inv.AmountSat != 5_000 {
		t.Fatalf("%+v", inv)
	}
}

func TestE2EServiceErrorsCarryTheirCode(t *testing.T) {
	c := e2eClient(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, err := c.GetInvoice(ctx, strings.Repeat("0", 32))
	var e *deadhop.Error
	if !errors.As(err, &e) || e.Code != deadhop.CodeNotFound {
		t.Fatalf("got %v", err)
	}
}
