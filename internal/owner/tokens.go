package owner

import (
	"time"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/store"
)

// Token records: Subject is the token, kind its kind.
const (
	TokenCreate = "token_create"
	TokenUpdate = "token_update"
	TokenRevoke = "token_revoke"
)

// CreateToken creates an agent token and returns it with its secret,
// which is shown once. Owner tokens come only from the admin socket, so a
// session cannot make itself a credential that outlives it.
func (s *Service) CreateToken(who audit.Actor, in store.Token) (store.Token, string, error) {
	if in.Kind == "" {
		in.Kind = store.TokenAgent
	}
	if in.Kind != store.TokenAgent {
		err := badRequest("only agent tokens are made here: owner tokens come from airlockd owner-token on the gateway's machine")
		s.record(TokenCreate, who, "", in.Name, err, "kind", in.Kind)
		return in, "", err
	}
	return s.createToken(who, in)
}

// CreateOwnerToken creates an owner token. It is for the admin socket, on
// the gateway's own machine; zero expires never expires.
func (s *Service) CreateOwnerToken(who audit.Actor, name string, expires time.Time) (store.Token, string, error) {
	if name == "" {
		name = "owner-" + s.now().UTC().Format("20060102-150405")
	}
	return s.createToken(who, store.Token{Name: name, Kind: store.TokenOwner, Expires: expires})
}

func (s *Service) createToken(who audit.Actor, in store.Token, attrs ...any) (store.Token, string, error) {
	t, secret, err := s.Store.CreateToken(in)
	if err != nil {
		return t, "", err
	}
	s.record(TokenCreate, who, "", t.Name, nil, append([]any{"kind", t.Kind, "expires", t.Expires}, attrs...)...)
	return t, secret, nil
}

// UpdateToken replaces an agent token's scope and limits with in's.
// Owner tokens have none to change.
func (s *Service) UpdateToken(who audit.Actor, name string, in store.Token) (store.Token, error) {
	t, err := s.Store.UpdateToken(name, func(t *store.Token) error {
		if t.Kind != store.TokenAgent {
			return badRequest("owner tokens have no scope to change; revoke them instead")
		}
		t.Connections, t.Tools = in.Connections, in.Tools
		t.CIDRs, t.RatePerMinute, t.Expires = in.CIDRs, in.RatePerMinute, in.Expires
		return nil
	})
	if err != nil {
		return t, err
	}
	s.record(TokenUpdate, who, "", name, nil, "kind", t.Kind)
	return t, nil
}

// RevokeToken revokes a token of any kind.
func (s *Service) RevokeToken(who audit.Actor, name string) error {
	if err := s.Store.RevokeToken(name); err != nil {
		return err
	}
	s.record(TokenRevoke, who, "", name, nil)
	return nil
}
