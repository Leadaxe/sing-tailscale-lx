package controlclient

// SetAuthKey replaces the key the next non-interactive login registers with.
// lx: a login with a new key without restarting the client.
func (s *Session) SetAuthKey(authKey string) {
	s.authKey = authKey
}
