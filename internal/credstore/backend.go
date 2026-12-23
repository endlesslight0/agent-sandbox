package credstore

import "github.com/zalando/go-keyring"

// zalandoBackend is the host keychain through go-keyring: the macOS login
// keychain via /usr/bin/security (the secret goes to `security -i` on stdin,
// never argv), or the Secret Service login collection over D-Bus on Linux.
// Both are pure Go, so the binary stays CGO_ENABLED=0.
type zalandoBackend struct{}

func (zalandoBackend) Set(service, user, secret string) error {
	return keyring.Set(service, user, secret)
}

func (zalandoBackend) Get(service, user string) (string, error) {
	return keyring.Get(service, user)
}

func (zalandoBackend) Delete(service, user string) error {
	return keyring.Delete(service, user)
}

func (zalandoBackend) ListUsers(service string) ([]string, error) {
	return keyring.ListUsers(service)
}

// Open returns the store backed by the host keychain after checking that the
// keychain can be reached (CheckAvailable).
func Open() (*Store, error) {
	if err := CheckAvailable(); err != nil {
		return nil, err
	}
	return &Store{B: zalandoBackend{}, Timeout: DefaultTimeout, Hint: unavailableHint}, nil
}
