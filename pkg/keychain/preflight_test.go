package keychain

import (
	"errors"
	"testing"

	"github.com/byteness/keyring"
)

type storedTestKeyring struct {
	item    keyring.Item
	reads   int
	failure error
}

func (k *storedTestKeyring) Get(string) (keyring.Item, error) {
	k.reads++
	return k.item, k.failure
}

func (k *storedTestKeyring) Set(item keyring.Item) error {
	k.item = item
	return k.failure
}

func (k *storedTestKeyring) Remove(string) error {
	k.item = keyring.Item{}
	return k.failure
}

type checkedTestKeyring struct {
	storedTestKeyring
	checks int
	err    error
}

func (k *checkedTestKeyring) Preflight() error { k.checks++; return k.err }

func TestWrapperPreservesOptionalPreflight(t *testing.T) {
	backend := &checkedTestKeyring{err: errors.New("synthetic locked collection")}
	chain := New(Args{Keyring: backend, Label: "test"})
	checker, ok := chain.(preflightChecker)
	if !ok {
		t.Fatal("wrapper hid the backend's preflight capability")
	}
	if err := checker.Preflight(); !errors.Is(err, backend.err) {
		t.Fatal("wrapper hid the preflight failure")
	}
	if backend.checks != 1 || backend.reads != 0 {
		t.Fatal("preflight read a credential or did not reach the backend")
	}
	if err := chain.Set("account", []byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	if backend.item.Key != "account" || backend.item.Label != "test" {
		t.Fatal("wrapper changed the logical key or item label")
	}
	data, err := chain.Get("account")
	if err != nil || string(data) != "synthetic" {
		t.Fatalf("ordinary item access changed: %v", err)
	}
	if err := chain.Remove("account"); err != nil || backend.item.Key != "" {
		t.Fatalf("ordinary item removal changed: %v", err)
	}
}

func TestWrapperDoesNotInventPreflight(t *testing.T) {
	chain := New(Args{Keyring: &storedTestKeyring{}, Label: "test"})
	if _, ok := chain.(preflightChecker); ok {
		t.Fatal("ordinary backend was advertised as supporting strict preflight")
	}
}

func TestCheckedWrapperPreservesStorageErrors(t *testing.T) {
	failure := errors.New("synthetic storage failure")
	backend := &checkedTestKeyring{storedTestKeyring: storedTestKeyring{failure: failure}}
	chain := New(Args{Keyring: backend, Label: "test"})
	_, readErr := chain.Get("account")
	for _, err := range []error{readErr, chain.Set("account", nil), chain.Remove("account")} {
		if !errors.Is(err, failure) {
			t.Fatalf("wrapper hid the underlying storage failure: %v", err)
		}
	}
}
