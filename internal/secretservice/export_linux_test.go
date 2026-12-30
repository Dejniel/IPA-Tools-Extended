package secretservice

import "time"

func SetTimeoutForTest(k *Keyring, timeout time.Duration) {
	k.timeout = timeout
}
