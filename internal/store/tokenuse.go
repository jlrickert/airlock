package store

import "time"

// TokenUse is when and how an agent token was last accepted. It is kept
// in memory only: nothing about clients is written to the state file,
// and it starts empty after a restart.
type TokenUse struct {
	Time time.Time
	// Addr is the client's address as the gateway saw it.
	Addr string
	// Via is the way in: "mcp", "tunnel", "shell" or "ssh".
	Via string
}

// NoteTokenUse records that the named agent token was just accepted from
// addr.
func (s *Store) NoteTokenUse(name, addr, via string) {
	s.mu.Lock()
	if s.tokenUse == nil {
		s.tokenUse = map[string]TokenUse{}
	}
	s.tokenUse[name] = TokenUse{Time: s.now(), Addr: addr, Via: via}
	s.mu.Unlock()
}

// TokenUse returns the token's last use since the gateway started.
func (s *Store) TokenUse(name string) (TokenUse, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.tokenUse[name]
	return u, ok
}

func (s *Store) forgetTokenUse(name string) {
	s.mu.Lock()
	delete(s.tokenUse, name)
	s.mu.Unlock()
}
