package controlclient

import "sync/atomic"

// keyRejection is why the control server refused the auth key of the last login.
type keyRejection struct {
	reason atomic.Pointer[error]
}

func (r *keyRejection) set(err error) { r.reason.Store(&err) }
func (r *keyRejection) clear()        { r.reason.Store(nil) }

// KeyRejection returns the reason, nil when the key was taken or not refused
// yet. The node waits for an interactive login meanwhile.
func (s *Session) KeyRejection() error {
	if reason := s.keyRejection.reason.Load(); reason != nil {
		return *reason
	}
	return nil
}

// SetAuthKey replaces the key the next non-interactive login registers with.
// lx: a login with a new key without restarting the client.
func (s *Session) SetAuthKey(authKey string) {
	s.authKey = authKey
	s.keyRejection.clear()
}
