package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/miguelacaceresrios/passgate/internal/store"
)

// ceremony es lo que se guarda entre begin y finish. Los campos que no son del
// protocolo atan la ceremonia a quien la empezó.
type ceremony struct {
	WebAuthn webauthn.SessionData
	UserID   []byte `json:",omitempty"`
	UserName string `json:",omitempty"`
	Session  []byte `json:",omitempty"` // hash de la sesión que la pidió
	Code     []byte `json:",omitempty"` // hash del código de recuperación
}

// auth es una petición con sesión válida.
type auth struct {
	session *store.Session
	user    *store.User
}

func (s *Server) authenticate(r *http.Request) (*auth, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, errAuth
	}
	se, err := s.store.Session(r.Context(), c.Value)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errAuth
	}
	if err != nil {
		return nil, err
	}
	u, err := s.store.User(r.Context(), se.UserID)
	if err != nil {
		return nil, err
	}
	return &auth{se, u}, nil
}

// start guarda la ceremonia y entrega al navegador las opciones.
func (s *Server) start(w http.ResponseWriter, r *http.Request, kind string, c ceremony, options any) error {
	token := newToken()
	if err := s.store.PutChallenge(r.Context(), token, kind, c, challengeTTL); err != nil {
		return err
	}
	setCookie(w, ceremonyCookie, token, challengeTTL)
	return ok(w, options)
}

// take recupera la ceremonia. Queda gastada aunque la verificación falle después.
func (s *Server) take(w http.ResponseWriter, r *http.Request, kind string) (c ceremony, err error) {
	ck, err := r.Cookie(ceremonyCookie)
	if err != nil {
		return c, errCeremony
	}
	setCookie(w, ceremonyCookie, "", 0)
	err = s.store.TakeChallenge(r.Context(), ck.Value, kind, &c)
	if errors.Is(err, store.ErrNotFound) {
		return c, errCeremony
	}
	return c, err
}

func (s *Server) newSession(w http.ResponseWriter, r *http.Request) store.NewSession {
	return store.NewSession{Token: newToken(), Device: device(r), TTL: sessionTTL}
}

// finishCreation lee {name, credential} y verifica la passkey nueva.
func (s *Server) finishCreation(r *http.Request, c ceremony, u *store.User) (*webauthn.Credential, string, error) {
	var in struct {
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, "", err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(in.Credential)
	if err != nil {
		return nil, "", errCeremony
	}
	cred, err := s.wa.CreateCredential(u, c.WebAuthn, parsed)
	if err != nil {
		s.cfg.Log.InfoContext(r.Context(), "registro rechazado", "error", err)
		return nil, "", errCeremony
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = device(r)
	}
	if rs := []rune(name); len(rs) > 40 {
		name = string(rs[:40])
	}
	return cred, name, nil
}

func (s *Server) beginCreation(u *store.User) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	return s.wa.BeginRegistration(u, webauthn.WithExclusions(webauthn.Credentials(u.WebAuthnCredentials()).CredentialDescriptors()))
}

// ---------- cuenta nueva ----------

func (s *Server) registerBegin(w http.ResponseWriter, r *http.Request) error {
	if !s.begin.allow(s.clientIP(r)) {
		return errRateLimit
	}
	var in struct {
		Username string `json:"username"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	name, valid := normalizeName(in.Username)
	if !valid {
		return &apiError{http.StatusBadRequest, "bad_username", "Usa de 3 a 32 letras sin tilde, números, punto, guion o guion bajo."}
	}
	// No se dice aquí si el nombre está ocupado: se sabe al terminar, después de crear una passkey.
	u := &store.User{ID: make([]byte, 64), Name: name}
	rand.Read(u.ID)
	options, sd, err := s.beginCreation(u)
	if err != nil {
		return err
	}
	return s.start(w, r, "register", ceremony{WebAuthn: *sd, UserID: u.ID, UserName: name}, options)
}

func (s *Server) registerFinish(w http.ResponseWriter, r *http.Request) error {
	c, err := s.take(w, r, "register")
	if err != nil {
		return err
	}
	u := &store.User{ID: c.UserID, Name: c.UserName}
	cred, name, err := s.finishCreation(r, c, u)
	if err != nil {
		return err
	}
	shown, plain := newCodes()
	sess := s.newSession(w, r)
	err = s.store.CreateUser(r.Context(), u, *cred, name, plain, sess)
	if errors.Is(err, store.ErrNameTaken) {
		return &apiError{http.StatusConflict, "username_taken", "Ese nombre de usuario no está disponible."}
	}
	if err != nil {
		return err
	}
	setCookie(w, sessionCookie, sess.Token, sessionTTL)
	return ok(w, map[string]any{"recoveryCodes": shown})
}

// ---------- entrar ----------

func (s *Server) loginBegin(w http.ResponseWriter, r *http.Request) error {
	if !s.begin.allow(s.clientIP(r)) {
		return errRateLimit
	}
	// Sin usuario ni lista de credenciales: la respuesta es igual para todo el mundo.
	options, sd, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return err
	}
	return s.start(w, r, "login", ceremony{WebAuthn: *sd}, options)
}

func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request) error {
	c, err := s.take(w, r, "login")
	if err != nil {
		return err
	}
	parsed, err := readAssertion(r)
	if err != nil {
		return err
	}
	var user *store.User
	cred, err := s.wa.ValidateDiscoverableLogin(func(_, handle []byte) (webauthn.User, error) {
		user, err = s.store.User(r.Context(), handle)
		return user, err
	}, c.WebAuthn, parsed)
	if err != nil {
		s.cfg.Log.InfoContext(r.Context(), "login rechazado", "error", err)
		return errCeremony
	}
	if err := s.checkClone(r.Context(), user, cred, device(r)); err != nil {
		return err
	}
	sess := s.newSession(w, r)
	if err := s.store.Login(r.Context(), user.ID, *cred, sess); err != nil {
		return err
	}
	setCookie(w, sessionCookie, sess.Token, sessionTTL)
	return ok(w, map[string]string{"username": user.Name})
}

func readAssertion(r *http.Request) (*protocol.ParsedCredentialAssertionData, error) {
	var in struct {
		Credential json.RawMessage `json:"credential"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(in.Credential)
	if err != nil {
		return nil, errCeremony
	}
	return parsed, nil
}

// checkClone rechaza una firma cuyo contador no avanzó: puede haber dos copias de la llave.
// Las passkeys sincronizadas siempre envían 0 y no pasan por aquí.
func (s *Server) checkClone(ctx context.Context, u *store.User, c *webauthn.Credential, dev string) error {
	if !c.Authenticator.CloneWarning {
		return nil
	}
	s.cfg.Log.WarnContext(ctx, "posible passkey clonada", "usuario", u.Name)
	if err := s.store.AddEvent(ctx, u.ID, "clone_suspected", dev); err != nil {
		return err
	}
	return errCeremony
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if err := s.store.DeleteSession(r.Context(), store.Hash(c.Value)); err != nil {
			return err
		}
	}
	setCookie(w, sessionCookie, "", 0)
	return ok(w, struct{}{})
}

// ---------- step-up ----------

func (s *Server) stepUpBegin(w http.ResponseWriter, r *http.Request, a *auth) error {
	if !s.begin.allow(s.clientIP(r)) {
		return errRateLimit
	}
	options, sd, err := s.wa.BeginLogin(a.user, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return err
	}
	return s.start(w, r, "stepup", ceremony{WebAuthn: *sd, Session: a.session.Hash}, options)
}

func (s *Server) stepUpFinish(w http.ResponseWriter, r *http.Request, a *auth) error {
	c, err := s.take(w, r, "stepup")
	if err != nil {
		return err
	}
	if !bytes.Equal(c.Session, a.session.Hash) {
		return errCeremony
	}
	parsed, err := readAssertion(r)
	if err != nil {
		return err
	}
	cred, err := s.wa.ValidateLogin(a.user, c.WebAuthn, parsed)
	if err != nil {
		s.cfg.Log.InfoContext(r.Context(), "step-up rechazado", "error", err)
		return errCeremony
	}
	if err := s.checkClone(r.Context(), a.user, cred, device(r)); err != nil {
		return err
	}
	if err := s.store.GrantStepUp(r.Context(), a.session.Hash, a.user.ID, *cred, stepUpTTL); err != nil {
		return err
	}
	return ok(w, struct{}{})
}

// ---------- passkeys ----------

func (s *Server) passkeyBegin(w http.ResponseWriter, r *http.Request, a *auth) error {
	// Se gasta al empezar: la ceremonia que sale de aquí ya está atada a esta sesión.
	if err := s.store.SpendStepUp(r.Context(), a.session.Hash); err != nil {
		return err
	}
	options, sd, err := s.beginCreation(a.user)
	if err != nil {
		return err
	}
	return s.start(w, r, "add", ceremony{WebAuthn: *sd, Session: a.session.Hash}, options)
}

func (s *Server) passkeyFinish(w http.ResponseWriter, r *http.Request, a *auth) error {
	c, err := s.take(w, r, "add")
	if err != nil {
		return err
	}
	if !bytes.Equal(c.Session, a.session.Hash) {
		return errCeremony
	}
	cred, name, err := s.finishCreation(r, c, a.user)
	if err != nil {
		return err
	}
	if err := s.store.AddCredential(r.Context(), a.user.ID, *cred, name, device(r)); err != nil {
		return err
	}
	return ok(w, struct{}{})
}

func (s *Server) passkeyDelete(w http.ResponseWriter, r *http.Request, a *auth) error {
	id, err := base64.RawURLEncoding.DecodeString(r.PathValue("id"))
	if err != nil {
		return errBody
	}
	if err := s.store.DeleteCredential(r.Context(), a.session.Hash, a.user.ID, id, device(r)); err != nil {
		return err
	}
	return ok(w, struct{}{})
}

// ---------- recuperación ----------

func (s *Server) recoveryBegin(w http.ResponseWriter, r *http.Request) error {
	if !s.recover.allow(s.clientIP(r)) {
		return errRateLimit
	}
	var in struct {
		Username string `json:"username"`
		Code     string `json:"code"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	name, valid := normalizeName(in.Username)
	if !valid {
		return errRecovery
	}
	code := normalizeCode(in.Code)
	u, err := s.store.UserByCode(r.Context(), name, code)
	if errors.Is(err, store.ErrNotFound) {
		return errRecovery
	}
	if err != nil {
		return err
	}
	options, sd, err := s.beginCreation(u)
	if err != nil {
		return err
	}
	// El código se gasta al terminar: cancelar el diálogo del navegador no lo quema.
	return s.start(w, r, "recover", ceremony{WebAuthn: *sd, UserID: u.ID, Code: store.Hash(code)}, options)
}

func (s *Server) recoveryFinish(w http.ResponseWriter, r *http.Request) error {
	c, err := s.take(w, r, "recover")
	if err != nil {
		return err
	}
	u, err := s.store.User(r.Context(), c.UserID)
	if err != nil {
		return err
	}
	cred, name, err := s.finishCreation(r, c, u)
	if err != nil {
		return err
	}
	sess := s.newSession(w, r)
	err = s.store.Recover(r.Context(), u.ID, c.Code, *cred, name, sess)
	if errors.Is(err, store.ErrNotFound) {
		return errRecovery
	}
	if err != nil {
		return err
	}
	setCookie(w, sessionCookie, sess.Token, sessionTTL)
	return ok(w, struct{}{})
}

func (s *Server) codesReplace(w http.ResponseWriter, r *http.Request, a *auth) error {
	shown, plain := newCodes()
	if err := s.store.ReplaceCodes(r.Context(), a.session.Hash, a.user.ID, plain, device(r)); err != nil {
		return err
	}
	return ok(w, map[string]any{"recoveryCodes": shown})
}

// ---------- cuenta ----------

type passkeyView struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Synced   bool       `json:"synced"`
	Created  time.Time  `json:"created"`
	LastUsed *time.Time `json:"lastUsed"`
}

type sessionView struct {
	Device  string    `json:"device"`
	Created time.Time `json:"created"`
	Current bool      `json:"current"`
}

type eventView struct {
	Kind   string    `json:"kind"`
	Device string    `json:"device"`
	At     time.Time `json:"at"`
}

func (s *Server) account(w http.ResponseWriter, r *http.Request, a *auth) error {
	out := struct {
		Username  string        `json:"username"`
		CodesLeft int           `json:"codesLeft"`
		Passkeys  []passkeyView `json:"passkeys"`
		Sessions  []sessionView `json:"sessions"`
		Events    []eventView   `json:"events"`
	}{Username: a.user.Name}

	for _, c := range a.user.Credentials {
		v := passkeyView{ID: base64.RawURLEncoding.EncodeToString(c.ID), Name: c.Name, Synced: c.Flags.BackupState, Created: c.CreatedAt}
		if !c.LastUsedAt.IsZero() {
			v.LastUsed = &c.LastUsedAt
		}
		out.Passkeys = append(out.Passkeys, v)
	}
	sessions, err := s.store.Sessions(r.Context(), a.user.ID)
	if err != nil {
		return err
	}
	for _, se := range sessions {
		out.Sessions = append(out.Sessions, sessionView{se.Device, se.CreatedAt, bytes.Equal(se.Hash, a.session.Hash)})
	}
	events, err := s.store.Events(r.Context(), a.user.ID, 12)
	if err != nil {
		return err
	}
	for _, e := range events {
		out.Events = append(out.Events, eventView(e))
	}
	if out.CodesLeft, err = s.store.CodesLeft(r.Context(), a.user.ID); err != nil {
		return err
	}
	return ok(w, out)
}

func (s *Server) sessionsRevoke(w http.ResponseWriter, r *http.Request, a *auth) error {
	if err := s.store.DeleteOtherSessions(r.Context(), a.user.ID, a.session.Hash, device(r)); err != nil {
		return err
	}
	return ok(w, struct{}{})
}
