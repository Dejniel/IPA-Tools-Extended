package keychain

type preflightChecker interface {
	Preflight() error
}

type checkedKeychain struct {
	*keychain
	checker preflightChecker
}

func (k *checkedKeychain) Preflight() error {
	return k.checker.Preflight()
}
