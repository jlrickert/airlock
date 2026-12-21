package vault

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// CredentialName is the systemd credential that holds the vault secret.
const CredentialName = "airlock-vault-key" // #nosec G101 -- a credential name, not a secret

// Environment variables read by LoadSecret.
const (
	EnvKeyFile = "AIRLOCK_VAULT_KEY_FILE"
	EnvKey     = "AIRLOCK_VAULT_KEY"
)

// maxSecretFile bounds what is read from a key file.
const maxSecretFile = 4096

// ErrNoSecret means no runtime secret source was configured.
var ErrNoSecret = errors.New("vault: no secret source configured")

// LoadSecret finds the runtime secret, in order: the systemd credential
// airlock-vault-key, the file named by AIRLOCK_VAULT_KEY_FILE, then
// AIRLOCK_VAULT_KEY (which is removed from the environment once read).
// It returns the secret and a short name of where it came from.
func LoadSecret() (Secret, string, error) {
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		p := filepath.Join(dir, CredentialName)
		b, err := readSecretFile(p)
		if err == nil {
			return ParseSecret(b), "systemd credential", nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return Secret{}, "", err
		}
	}
	if p := os.Getenv(EnvKeyFile); p != "" {
		b, err := readSecretFile(p)
		if err != nil {
			return Secret{}, "", err
		}
		return ParseSecret(b), EnvKeyFile, nil
	}
	if v, ok := os.LookupEnv(EnvKey); ok {
		_ = os.Unsetenv(EnvKey)
		if v == "" {
			return Secret{}, "", fmt.Errorf("vault: %s is empty", EnvKey)
		}
		return ParseSecret([]byte(v)), EnvKey, nil
	}
	return Secret{}, "", ErrNoSecret
}

func readSecretFile(p string) ([]byte, error) {
	f, err := os.Open(p) // #nosec G304 G703 -- path is operator configuration
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSecretFile+1))
	if err != nil {
		return nil, fmt.Errorf("vault: read secret file: %w", err)
	}
	if len(b) > maxSecretFile {
		return nil, fmt.Errorf("vault: secret file is larger than %d bytes", maxSecretFile)
	}
	return b, nil
}
