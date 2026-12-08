package app

import (
	"errors"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"steelpass/internal/users"
)

// Passkeys is the WebAuthn boundary. Production uses go-webauthn (below);
// API tests substitute a fake so they can exercise authorization rules
// without a browser. Real ceremonies are covered by the browser tests.
type Passkeys interface {
	BeginRegistration(u *users.User, origin string) (any, *webauthn.SessionData, error)
	FinishRegistration(u *users.User, data webauthn.SessionData, raw []byte) (*webauthn.Credential, error)
	// BeginLogin with u == nil starts a discoverable (usernameless) sign-in.
	BeginLogin(u *users.User, origin string) (any, *webauthn.SessionData, error)
	// FinishLogin with u == nil resolves the user from the credential.
	FinishLogin(u *users.User, data webauthn.SessionData, raw []byte, lookup func(handle []byte) (*users.User, error)) (*users.User, *webauthn.Credential, error)
}

type realPasskeys struct{ wa *webauthn.WebAuthn }

// NewPasskeys configures go-webauthn. One RP ID covers both hostnames.
func NewPasskeys(rpID, rpName string, origins []string) (Passkeys, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: rpName,
		RPOrigins:     origins,
	})
	if err != nil {
		return nil, err
	}
	return &realPasskeys{wa: wa}, nil
}

func (p *realPasskeys) BeginRegistration(u *users.User, origin string) (any, *webauthn.SessionData, error) {
	var exclude []protocol.CredentialDescriptor
	for _, c := range u.WebAuthnCredentials() {
		exclude = append(exclude, c.Descriptor())
	}
	return p.wa.BeginRegistration(u,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(exclude),
		webauthn.WithRegistrationOrigin(origin),
	)
}

func (p *realPasskeys) FinishRegistration(u *users.User, data webauthn.SessionData, raw []byte) (*webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return nil, err
	}
	return p.wa.CreateCredential(u, data, parsed)
}

func (p *realPasskeys) BeginLogin(u *users.User, origin string) (any, *webauthn.SessionData, error) {
	opts := []webauthn.LoginOption{webauthn.WithUserVerification(protocol.VerificationRequired), webauthn.WithLoginOrigin(origin)}
	if u == nil {
		return p.wa.BeginDiscoverableLogin(opts...)
	}
	return p.wa.BeginLogin(u, opts...)
}

func (p *realPasskeys) FinishLogin(u *users.User, data webauthn.SessionData, raw []byte,
	lookup func([]byte) (*users.User, error)) (*users.User, *webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return nil, nil, err
	}
	if u != nil {
		c, err := p.wa.ValidateLogin(u, data, parsed)
		return u, c, err
	}
	var found *users.User
	wu, c, err := p.wa.ValidatePasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
		u, err := lookup(handle)
		found = u
		return u, err
	}, data, parsed)
	if err != nil {
		return found, nil, err // found (maybe nil) lets the caller count a failure against the account
	}
	if wu != webauthn.User(found) {
		return nil, nil, errors.New("user mismatch")
	}
	return found, c, nil
}
