package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	vwa "github.com/descope/virtualwebauthn"
	"github.com/miguelacaceresrios/passgate/internal/store"
)

const origin = "https://auth.example.com"

var rp = vwa.RelyingParty{ID: "auth.example.com", Name: "Passgate", Origin: origin}

type env struct {
	t     *testing.T
	srv   *Server
	store *store.Store
	mu    sync.Mutex
	clock time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, clock: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	now := func() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.clock }
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"), now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e.store = st
	e.srv, err = New(Config{Origin: origin, Now: now, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, st)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) advance(d time.Duration) { e.mu.Lock(); e.clock = e.clock.Add(d); e.mu.Unlock() }

// browser es un navegador con sus cookies y su autenticador.
type browser struct {
	*env
	cookies map[string]string
	key     vwa.Authenticator
	cred    vwa.Credential
	ip      string
}

func (e *env) browser(ip string) *browser {
	return &browser{env: e, cookies: map[string]string{}, key: vwa.NewAuthenticator(), cred: vwa.NewCredential(vwa.KeyTypeEC2), ip: ip}
}

type response struct {
	Status int
	Body   string
	Header http.Header
}

func (r response) code() string {
	var v struct{ Error string }
	json.Unmarshal([]byte(r.Body), &v)
	return v.Error
}

func (b *browser) do(method, path string, body any, edit ...func(*http.Request)) response {
	b.t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(method, path, bytes.NewReader(raw))
	r.RemoteAddr = b.ip + ":1234"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	for k, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	for _, f := range edit {
		f(r)
	}
	w := httptest.NewRecorder()
	b.srv.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	return response{w.Code, w.Body.String(), w.Result().Header}
}

func (b *browser) want(r response, status int, code string) response {
	b.t.Helper()
	if r.Status != status || r.code() != code {
		b.t.Fatalf("respuesta = %d %s, se esperaba %d %q", r.Status, r.Body, status, code)
	}
	return r
}

func (b *browser) attest(options string, cred vwa.Credential) map[string]any {
	b.t.Helper()
	o, err := vwa.ParseAttestationOptions(options)
	if err != nil {
		b.t.Fatalf("%v: %s", err, options)
	}
	b.key.Options.UserHandle = []byte(o.UserID)
	return map[string]any{"name": "llave", "credential": json.RawMessage(vwa.CreateAttestationResponse(rp, b.key, cred, *o))}
}

func (b *browser) assert(options string) map[string]any {
	b.t.Helper()
	o, err := vwa.ParseAssertionOptions(options)
	if err != nil {
		b.t.Fatalf("%v: %s", err, options)
	}
	b.cred.Counter++
	return map[string]any{"credential": json.RawMessage(vwa.CreateAssertionResponse(rp, b.key, b.cred, *o))}
}

func (b *browser) register(name string) []string {
	b.t.Helper()
	o := b.want(b.do("POST", "/api/register/begin", map[string]string{"username": name}), 200, "")
	r := b.want(b.do("POST", "/api/register/finish", b.attest(o.Body, b.cred)), 200, "")
	var out struct{ RecoveryCodes []string }
	json.Unmarshal([]byte(r.Body), &out)
	if len(out.RecoveryCodes) != codeCount {
		b.t.Fatalf("códigos = %v", out.RecoveryCodes)
	}
	return out.RecoveryCodes
}

func (b *browser) login() response {
	b.t.Helper()
	o := b.want(b.do("POST", "/api/login/begin", nil), 200, "")
	return b.do("POST", "/api/login/finish", b.assert(o.Body))
}

func (b *browser) stepUp() {
	b.t.Helper()
	o := b.want(b.do("POST", "/api/stepup/begin", nil), 200, "")
	b.want(b.do("POST", "/api/stepup/finish", b.assert(o.Body)), 200, "")
}

type accountView struct {
	Username  string
	CodesLeft int
	Passkeys  []passkeyView
	Sessions  []sessionView
	Events    []eventView
}

func (b *browser) account() (a accountView) {
	b.t.Helper()
	json.Unmarshal([]byte(b.want(b.do("GET", "/api/account", nil), 200, "").Body), &a)
	return
}

func TestCrearSalirYEntrar(t *testing.T) {
	b := newEnv(t).browser("10.0.0.1")
	b.register("Ana")
	if a := b.account(); a.Username != "ana" || len(a.Passkeys) != 1 || a.CodesLeft != codeCount {
		t.Fatalf("cuenta = %+v", a)
	}
	old := b.cookies[sessionCookie]
	b.want(b.do("POST", "/api/logout", nil), 200, "")
	b.cookies[sessionCookie] = old
	b.want(b.do("GET", "/api/account", nil), 401, "unauthenticated")
	b.want(b.login(), 200, "")
	if a := b.account(); a.Passkeys[0].LastUsed == nil || a.Events[0].Kind != "login" {
		t.Fatalf("cuenta = %+v", a)
	}
}

func TestSesionVence(t *testing.T) {
	e := newEnv(t)
	b := e.browser("10.0.0.1")
	b.register("ana")
	e.advance(sessionTTL)
	b.want(b.do("GET", "/api/account", nil), 401, "unauthenticated")
}

func TestElChallengeSirveUnaVezYVence(t *testing.T) {
	e := newEnv(t)
	b := e.browser("10.0.0.1")
	b.register("ana")

	o := b.do("POST", "/api/login/begin", nil)
	ceremony := b.cookies[ceremonyCookie]
	answer := b.assert(o.Body)
	b.want(b.do("POST", "/api/login/finish", answer), 200, "")
	b.cookies[ceremonyCookie] = ceremony
	b.want(b.do("POST", "/api/login/finish", answer), 400, "ceremony_failed")

	o = b.do("POST", "/api/login/begin", nil)
	answer = b.assert(o.Body)
	e.advance(challengeTTL)
	b.want(b.do("POST", "/api/login/finish", answer), 400, "ceremony_failed")
}

func TestUnFalloTambienGastaElChallenge(t *testing.T) {
	b := newEnv(t).browser("10.0.0.1")
	b.register("ana")
	o := b.do("POST", "/api/login/begin", nil)
	ceremony := b.cookies[ceremonyCookie]
	good := b.assert(o.Body)
	b.want(b.do("POST", "/api/login/finish", map[string]any{"credential": map[string]any{}}), 400, "ceremony_failed")
	b.cookies[ceremonyCookie] = ceremony
	b.want(b.do("POST", "/api/login/finish", good), 400, "ceremony_failed")
}

func TestUnaCeremoniaNoSirveParaOtra(t *testing.T) {
	b := newEnv(t).browser("10.0.0.1")
	b.register("ana")
	o := b.do("POST", "/api/login/begin", nil)
	b.want(b.do("POST", "/api/stepup/finish", b.assert(o.Body)), 400, "ceremony_failed")
}

func TestExigeVerificacionDelUsuario(t *testing.T) {
	b := newEnv(t).browser("10.0.0.1")
	b.key.Options.UserNotVerified = true
	o := b.do("POST", "/api/register/begin", map[string]string{"username": "ana"})
	b.want(b.do("POST", "/api/register/finish", b.attest(o.Body, b.cred)), 400, "ceremony_failed")

	b.key.Options.UserNotVerified = false
	b.register("ana")
	b.key.Options.UserNotVerified = true
	b.want(b.login(), 400, "ceremony_failed")
}

func TestOtroOrigenNoSirve(t *testing.T) {
	b := newEnv(t).browser("10.0.0.1")
	b.register("ana")
	// Una página de phishing consigue la firma, pero el navegador anota su propio origen.
	o := b.do("POST", "/api/login/begin", nil)
	ao, _ := vwa.ParseAssertionOptions(o.Body)
	evil := rp
	evil.Origin = "https://auth.examp1e.com"
	b.cred.Counter++
	b.want(b.do("POST", "/api/login/finish", map[string]any{
		"credential": json.RawMessage(vwa.CreateAssertionResponse(evil, b.key, b.cred, *ao))}), 400, "ceremony_failed")
}

func TestCSRF(t *testing.T) {
	b := newEnv(t).browser("10.0.0.1")
	b.register("ana")
	for _, o := range []string{"https://malo.example", "null", ""} {
		b.want(b.do("POST", "/api/logout", nil, func(r *http.Request) { r.Header.Set("Origin", o) }), 403, "bad_origin")
	}
	b.account()
}

func TestContadorQueNoAvanza(t *testing.T) {
	b := newEnv(t).browser("10.0.0.1")
	b.register("ana")
	b.cred.Counter = 10
	b.want(b.login(), 200, "")
	b.cred.Counter = 5
	b.want(b.login(), 400, "ceremony_failed")
	if k := b.account().Events[0].Kind; k != "clone_suspected" {
		t.Fatalf("evento = %s", k)
	}
}

func TestAgregarYQuitarPasskeyPideStepUp(t *testing.T) {
	e := newEnv(t)
	b := e.browser("10.0.0.1")
	b.register("ana")
	first := b.account().Passkeys[0].ID

	b.want(b.do("POST", "/api/passkeys/begin", nil), 403, "stepup_required")
	b.want(b.do("DELETE", "/api/passkeys/"+first, nil), 409, "last_passkey")

	b.stepUp()
	o := b.want(b.do("POST", "/api/passkeys/begin", nil), 200, "")
	b.want(b.do("POST", "/api/passkeys/finish", b.attest(o.Body, vwa.NewCredential(vwa.KeyTypeEC2))), 200, "")
	second := b.account().Passkeys[1].ID

	// El step-up se gastó, y uno viejo no vale.
	b.want(b.do("DELETE", "/api/passkeys/"+second, nil), 403, "stepup_required")
	b.stepUp()
	e.advance(stepUpTTL)
	b.want(b.do("DELETE", "/api/passkeys/"+second, nil), 403, "stepup_required")
	b.stepUp()
	b.want(b.do("DELETE", "/api/passkeys/"+second, nil), 200, "")
}

func TestNoSeTocanPasskeysAjenas(t *testing.T) {
	e := newEnv(t)
	ana, leo := e.browser("10.0.0.1"), e.browser("10.0.0.2")
	ana.register("ana")
	leo.register("leo")
	target := ana.account().Passkeys[0].ID
	leo.stepUp()
	o := leo.do("POST", "/api/passkeys/begin", nil)
	leo.want(leo.do("POST", "/api/passkeys/finish", leo.attest(o.Body, vwa.NewCredential(vwa.KeyTypeEC2))), 200, "")
	leo.stepUp()
	leo.want(leo.do("DELETE", "/api/passkeys/"+target, nil), 404, "not_found")
	if n := len(ana.account().Passkeys); n != 1 {
		t.Fatalf("passkeys de ana = %d", n)
	}
}

func TestRecuperacion(t *testing.T) {
	e := newEnv(t)
	b := e.browser("10.0.0.1")
	codes := b.register("ana")

	n := e.browser("10.0.0.2")
	body := map[string]string{"username": "Ana", "code": strings.ToLower(codes[0])}
	// Empezar y cancelar no gasta el código.
	n.want(n.do("POST", "/api/recovery/begin", body), 200, "")
	o := n.want(n.do("POST", "/api/recovery/begin", body), 200, "")
	n.want(n.do("GET", "/api/account", nil), 401, "unauthenticated")
	n.want(n.do("POST", "/api/recovery/finish", n.attest(o.Body, n.cred)), 200, "")

	if a := n.account(); a.CodesLeft != codeCount-1 || len(a.Passkeys) != 2 || len(a.Sessions) != 1 {
		t.Fatalf("cuenta = %+v", a)
	}
	b.want(b.do("GET", "/api/account", nil), 401, "unauthenticated")

	x := e.browser("10.0.0.3")
	x.want(x.do("POST", "/api/recovery/begin", body), 401, "recovery_failed")
}

func TestUnCodigoNoSirveDosVecesALaVez(t *testing.T) {
	e := newEnv(t)
	codes := e.browser("10.0.0.1").register("ana")
	body := map[string]string{"username": "ana", "code": codes[0]}
	const n = 4
	browsers, answers, got := make([]*browser, n), make([]map[string]any, n), make([]int, n)
	for i := range n {
		b := e.browser("10.0.1." + string(rune('1'+i)))
		o := b.want(b.do("POST", "/api/recovery/begin", body), 200, "")
		browsers[i], answers[i] = b, b.attest(o.Body, b.cred)
	}
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { got[i] = browsers[i].do("POST", "/api/recovery/finish", answers[i]).Status })
	}
	wg.Wait()
	wins := 0
	for _, s := range got {
		if s == 200 {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("respuestas = %v, se esperaba un solo 200", got)
	}
}

func TestLaRecuperacionNoRevelaUsuarios(t *testing.T) {
	e := newEnv(t)
	e.browser("10.0.0.1").register("ana")
	b := e.browser("10.0.0.2")
	real := b.do("POST", "/api/recovery/begin", map[string]string{"username": "ana", "code": "AAAA"})
	fake := b.do("POST", "/api/recovery/begin", map[string]string{"username": "nadie", "code": "AAAA"})
	if real.Status != 401 || real.Body != fake.Body {
		t.Fatalf("se distinguen: %v / %v", real, fake)
	}
}

func TestLimiteDeIntentos(t *testing.T) {
	e := newEnv(t)
	b := e.browser("10.0.0.1")
	body := map[string]string{"username": "ana", "code": "x"}
	for range 5 {
		b.want(b.do("POST", "/api/recovery/begin", body), 401, "recovery_failed")
	}
	// Sin proxy de confianza, la cabecera no permite cambiar de IP.
	b.want(b.do("POST", "/api/recovery/begin", body, func(r *http.Request) { r.Header.Set("X-Forwarded-For", "1.2.3.4") }), 429, "rate_limited")
	e.browser("10.0.0.2").want(e.browser("10.0.0.2").do("POST", "/api/recovery/begin", body), 401, "recovery_failed")
	e.advance(time.Minute)
	b.want(b.do("POST", "/api/recovery/begin", body), 401, "recovery_failed")
}

func TestNombreOcupadoYNombresNoValidos(t *testing.T) {
	e := newEnv(t)
	e.browser("10.0.0.1").register("ana")
	b := e.browser("10.0.0.2")
	o := b.want(b.do("POST", "/api/register/begin", map[string]string{"username": "ANA"}), 200, "")
	b.want(b.do("POST", "/api/register/finish", b.attest(o.Body, b.cred)), 409, "username_taken")
	for _, n := range []string{"", "ab", "con espacio", "аna", strings.Repeat("a", 33)} {
		b.want(b.do("POST", "/api/register/begin", map[string]string{"username": n}), 400, "bad_username")
	}
}

func TestCerrarLasOtrasSesiones(t *testing.T) {
	e := newEnv(t)
	b := e.browser("10.0.0.1")
	b.register("ana")
	other := *b
	other.cookies = map[string]string{}
	other.want(other.login(), 200, "")
	b.want(b.do("DELETE", "/api/sessions/others", nil), 200, "")
	other.want(other.do("GET", "/api/account", nil), 401, "unauthenticated")
	if n := len(b.account().Sessions); n != 1 {
		t.Fatalf("sesiones = %d", n)
	}
}

func TestCodigosNuevosAnulanLosViejos(t *testing.T) {
	e := newEnv(t)
	b := e.browser("10.0.0.1")
	old := b.register("ana")
	b.want(b.do("POST", "/api/recovery-codes", nil), 403, "stepup_required")
	b.stepUp()
	b.want(b.do("POST", "/api/recovery-codes", nil), 200, "")
	x := e.browser("10.0.0.2")
	x.want(x.do("POST", "/api/recovery/begin", map[string]string{"username": "ana", "code": old[1]}), 401, "recovery_failed")
}

func TestCabecerasYCookies(t *testing.T) {
	b := newEnv(t).browser("10.0.0.1")
	r := b.do("POST", "/api/login/begin", nil)
	c := r.Header.Get("Set-Cookie")
	for _, want := range []string{"__Host-", "HttpOnly", "Secure", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(c, want) {
			t.Errorf("falta %s en %q", want, c)
		}
	}
	if !strings.Contains(r.Header.Get("Content-Security-Policy"), "default-src 'none'") || r.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("cabeceras = %v", r.Header)
	}
}

func TestPurge(t *testing.T) {
	e := newEnv(t)
	b := e.browser("10.0.0.1")
	b.register("ana")
	e.advance(sessionTTL)
	if err := e.srv.Purge(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(e.srv.begin.buckets); n != 0 {
		t.Errorf("quedaron %d contadores", n)
	}
}

func TestOrigenDeLaConfiguracion(t *testing.T) {
	for o, valid := range map[string]bool{
		"https://a.example": true, "http://localhost:8080": true,
		"http://a.example": false, "https://a.example/": false, "a.example": false,
	} {
		_, err := New(Config{Origin: o, Now: time.Now, Log: slog.Default()}, nil)
		if (err == nil) != valid {
			t.Errorf("%s: err = %v", o, err)
		}
	}
}
