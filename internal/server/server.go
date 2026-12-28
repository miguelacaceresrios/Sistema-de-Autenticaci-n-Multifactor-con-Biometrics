// Package server expone la API de Passgate y su interfaz.
package server

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/miguelacaceresrios/passgate/internal/store"
)

//go:embed web
var webFiles embed.FS

const (
	sessionCookie  = "__Host-passgate"
	ceremonyCookie = "__Host-passgate-ceremony"

	challengeTTL = 2 * time.Minute
	stepUpTTL    = 2 * time.Minute
	sessionTTL   = 12 * time.Hour
	codeCount    = 8
	maxBody      = 64 << 10
)

type Config struct {
	Origin     string // p. ej. https://auth.example.com
	TrustProxy bool   // toma la IP del último valor de X-Forwarded-For
	Now        func() time.Time
	Log        *slog.Logger
}

type Server struct {
	cfg     Config
	store   *store.Store
	wa      *webauthn.WebAuthn
	begin   *limiter // ceremonias, por IP
	recover *limiter // códigos de recuperación, por IP
	handler http.Handler
}

func New(cfg Config, st *store.Store) (*Server, error) {
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" {
		return nil, fmt.Errorf("origen no válido: %q (ejemplo: https://auth.example.com)", cfg.Origin)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "localhost") {
		return nil, fmt.Errorf("el origen %q debe usar https; http solo sirve en localhost", cfg.Origin)
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          u.Hostname(),
		RPDisplayName: "Passgate",
		RPOrigins:     []string{cfg.Origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
	})
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg: cfg, store: st, wa: wa,
		begin:   newLimiter(20, 3*time.Second, cfg.Now),
		recover: newLimiter(5, time.Minute, cfg.Now),
	}
	s.routes()
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

// Purge borra sesiones, challenges y contadores vencidos.
func (s *Server) Purge(ctx context.Context) error {
	for _, l := range []*limiter{s.begin, s.recover} {
		l.purge()
	}
	return s.store.Purge(ctx)
}

func (s *Server) routes() {
	mux := http.NewServeMux()
	public := func(pattern string, h func(http.ResponseWriter, *http.Request) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) { s.reply(w, r, h(w, r)) })
	}
	private := func(pattern string, h func(http.ResponseWriter, *http.Request, *auth) error) {
		public(pattern, func(w http.ResponseWriter, r *http.Request) error {
			a, err := s.authenticate(r)
			if err != nil {
				return err
			}
			return h(w, r, a)
		})
	}

	public("POST /api/register/begin", s.registerBegin)
	public("POST /api/register/finish", s.registerFinish)
	public("POST /api/login/begin", s.loginBegin)
	public("POST /api/login/finish", s.loginFinish)
	public("POST /api/recovery/begin", s.recoveryBegin)
	public("POST /api/recovery/finish", s.recoveryFinish)
	public("POST /api/logout", s.logout)

	private("GET /api/account", s.account)
	private("POST /api/stepup/begin", s.stepUpBegin)
	private("POST /api/stepup/finish", s.stepUpFinish)
	private("POST /api/passkeys/begin", s.passkeyBegin)
	private("POST /api/passkeys/finish", s.passkeyFinish)
	private("DELETE /api/passkeys/{id}", s.passkeyDelete)
	private("POST /api/recovery-codes", s.codesReplace)
	private("DELETE /api/sessions/others", s.sessionsRevoke)

	public("GET /healthz", func(w http.ResponseWriter, r *http.Request) error {
		if err := s.store.Ping(r.Context()); err != nil {
			return err
		}
		return ok(w, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		s.reply(w, r, &apiError{http.StatusNotFound, "not_found", "No existe esa ruta."})
	})
	web, _ := fs.Sub(webFiles, "web")
	mux.Handle("/", http.FileServerFS(web))
	s.handler = s.guard(mux)
}

// guard pone las cabeceras de seguridad y descarta peticiones de otros orígenes.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "publickey-credentials-get=(self), publickey-credentials-create=(self)")
		if strings.HasPrefix(s.cfg.Origin, "https://") {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			// Segunda barrera contra CSRF, además de SameSite=Strict.
			if r.Header.Get("Origin") != s.cfg.Origin {
				s.reply(w, r, &apiError{http.StatusForbidden, "bad_origin", "Petición desde otro origen."})
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		}
		next.ServeHTTP(w, r)
	})
}

// ---------- errores y respuestas ----------

type apiError struct {
	status  int
	code    string
	message string
}

func (e *apiError) Error() string { return e.code }

var (
	errAuth      = &apiError{http.StatusUnauthorized, "unauthenticated", "Inicia sesión."}
	errCeremony  = &apiError{http.StatusBadRequest, "ceremony_failed", "No se pudo verificar la passkey. Inténtalo otra vez."}
	errStepUp    = &apiError{http.StatusForbidden, "stepup_required", "Verifica una de tus passkeys para continuar."}
	errRecovery  = &apiError{http.StatusUnauthorized, "recovery_failed", "El usuario o el código no son correctos."}
	errRateLimit = &apiError{http.StatusTooManyRequests, "rate_limited", "Demasiados intentos. Espera un momento."}
	errBody      = &apiError{http.StatusBadRequest, "bad_request", "La petición no es válida."}
)

func ok(w http.ResponseWriter, v any) error {
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(v)
}

func (s *Server) reply(w http.ResponseWriter, r *http.Request, err error) {
	if err == nil {
		return
	}
	var e *apiError
	switch {
	case errors.As(err, &e):
	case errors.Is(err, store.ErrStepUp):
		e = errStepUp
	case errors.Is(err, store.ErrLastKey):
		e = &apiError{http.StatusConflict, "last_passkey", "Es tu única passkey. Agrega otra antes de quitarla."}
	case errors.Is(err, store.ErrNotFound):
		e = &apiError{http.StatusNotFound, "not_found", "No existe."}
	default:
		s.cfg.Log.ErrorContext(r.Context(), "error interno", "ruta", r.URL.Path, "error", err)
		e = &apiError{http.StatusInternalServerError, "internal", "Algo falló en el servidor."}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	json.NewEncoder(w).Encode(map[string]string{"error": e.code, "message": e.message})
}

func readJSON(r *http.Request, v any) error {
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
		return &apiError{http.StatusUnsupportedMediaType, "bad_request", "Se espera application/json."}
	}
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return errBody
	}
	return nil
}

// ---------- utilidades ----------

func newToken() string {
	b := make([]byte, 32)
	rand.Read(b) // nunca falla desde Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}

// newCodes devuelve códigos de 80 bits en la forma ABCD-EFGH-IJKL-MNOP.
func newCodes() (shown, plain []string) {
	for range codeCount {
		b := make([]byte, 10)
		rand.Read(b)
		c := base32.StdEncoding.EncodeToString(b)
		plain = append(plain, c)
		shown = append(shown, c[:4]+"-"+c[4:8]+"-"+c[8:12]+"-"+c[12:])
	}
	return
}

func normalizeCode(c string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(c))
}

func normalizeName(n string) (string, bool) {
	n = strings.ToLower(strings.TrimSpace(n))
	if len(n) < 3 || len(n) > 32 {
		return "", false
	}
	for _, c := range n {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
			return "", false
		}
	}
	return n, true
}

func setCookie(w http.ResponseWriter, name, value string, ttl time.Duration) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(ttl.Seconds())}
	if value == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		// El último valor lo escribe nuestro proxy; los anteriores los puede inventar el cliente.
		parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
			return ipKey(ip)
		}
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ip := net.ParseIP(host); ip != nil {
		return ipKey(ip)
	}
	return host
}

// ipKey agrupa IPv6 por /64: un cliente suele tener el bloque entero.
func ipKey(ip net.IP) string {
	if ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return ip.String()
}

// device resume el User-Agent para que la persona reconozca sus sesiones.
func device(r *http.Request) string {
	ua := r.UserAgent()
	pick := func(opts ...[2]string) string {
		for _, o := range opts {
			if strings.Contains(ua, o[0]) {
				return o[1]
			}
		}
		return ""
	}
	browser := pick([2]string{"Edg/", "Edge"}, [2]string{"OPR/", "Opera"}, [2]string{"Firefox/", "Firefox"},
		[2]string{"Chrome/", "Chrome"}, [2]string{"Safari/", "Safari"})
	system := pick([2]string{"Windows", "Windows"}, [2]string{"Android", "Android"}, [2]string{"iPhone", "iPhone"},
		[2]string{"iPad", "iPad"}, [2]string{"Mac OS", "macOS"}, [2]string{"CrOS", "ChromeOS"}, [2]string{"Linux", "Linux"})
	switch {
	case browser != "" && system != "":
		return browser + " en " + system
	case browser+system != "":
		return browser + system
	}
	return "Dispositivo desconocido"
}
