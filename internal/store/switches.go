package store

import (
	"encoding/json"
	"fmt"

	bolt "go.etcd.io/bbolt"
)

var keySwitches = []byte("switches")

// Switches are features the owner can turn off from the GUI without a
// restart. Everything is on until turned off, and a switch only narrows
// what the config file allows.
type Switches struct {
	// CLIApproval holds changes made with owner tokens and CLI sessions
	// for the owner's passkey, whenever a passkey exists.
	CLIApproval bool `json:"cli_approval"`
	// SSHEndpoint is airlock's own SSH endpoint: off refuses every login.
	// SSHKeys admits registered keys to it, SSHCerts certificates.
	SSHEndpoint bool `json:"ssh_endpoint"`
	SSHKeys     bool `json:"ssh_keys"`
	SSHCerts    bool `json:"ssh_certs"`
}

// AdmitsSSH reports whether a login to the SSH endpoint by certificate,
// or else by registered key, is allowed.
func (w Switches) AdmitsSSH(cert bool) bool {
	if cert {
		return w.SSHEndpoint && w.SSHCerts
	}
	return w.SSHEndpoint && w.SSHKeys
}

func getSwitches(tx *bolt.Tx) (Switches, error) {
	// A switch missing from the record is on.
	w := Switches{CLIApproval: true, SSHEndpoint: true, SSHKeys: true, SSHCerts: true}
	if data := tx.Bucket(bMeta).Get(keySwitches); data != nil {
		if err := json.Unmarshal(data, &w); err != nil {
			return Switches{}, fmt.Errorf("decode switches: %w", err)
		}
	}
	return w, nil
}

// Switches returns the owner's switches. If they cannot be read, the
// error comes with everything off.
func (s *Store) Switches() (Switches, error) {
	var w Switches
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		w, err = getSwitches(tx)
		return err
	})
	return w, err
}

// SetSwitches applies fn to the owner's switches and saves them.
func (s *Store) SetSwitches(fn func(*Switches)) (Switches, error) {
	var w Switches
	err := s.update(func(tx *bolt.Tx) error {
		var err error
		if w, err = getSwitches(tx); err != nil {
			return err
		}
		fn(&w)
		return putJSON(tx.Bucket(bMeta), keySwitches, w)
	})
	return w, err
}

// CLIApprovalRequired reports whether changes through the API wait for the
// owner's passkey: at least one passkey exists and approval is not off.
func (s *Store) CLIApprovalRequired() (bool, error) {
	w, err := s.Switches()
	if err != nil || !w.CLIApproval {
		return false, err
	}
	n, err := s.CountPasskeys()
	return n > 0, err
}
