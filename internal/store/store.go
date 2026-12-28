// Package store guarda usuarios, passkeys, sesiones y challenges en SQLite.
//
// Los secretos que viajan al cliente (tokens de sesión, códigos de recuperación)
// se guardan solo como SHA-256: tienen 80 bits de azar o más, así que un hash
// lento no aporta nada, y una copia de la base no sirve para entrar.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	_ "modernc.org/sqlite"
)

var (
	ErrNotFound  = errors.New("no encontrado")
	ErrNameTaken = errors.New("el nombre ya está en uso")
	ErrLastKey   = errors.New("no se puede quitar la única passkey")
)

const schema = `
CREATE TABLE IF NOT EXISTS users (
	id         BLOB PRIMARY KEY,
	name       TEXT NOT NULL UNIQUE,
	created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS credentials (
	id           BLOB PRIMARY KEY,
	user_id      BLOB NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name         TEXT NOT NULL,
	data         TEXT NOT NULL,
	created_at   INTEGER NOT NULL,
	last_used_at INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS credentials_user ON credentials(user_id);
CREATE TABLE IF NOT EXISTS recovery_codes (
	hash    BLOB PRIMARY KEY,
	user_id BLOB NOT NULL REFERENCES users(id) ON DELETE CASCADE
) STRICT;
CREATE INDEX IF NOT EXISTS recovery_user ON recovery_codes(user_id);
CREATE TABLE IF NOT EXISTS sessions (
	hash         BLOB PRIMARY KEY,
	user_id      BLOB NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	device       TEXT NOT NULL,
	created_at   INTEGER NOT NULL,
	expires_at   INTEGER NOT NULL,
	stepup_until INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS challenges (
	hash       BLOB PRIMARY KEY,
	kind       TEXT NOT NULL,
	data       TEXT NOT NULL,
	expires_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS events (
	id      INTEGER PRIMARY KEY,
	user_id BLOB NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	kind    TEXT NOT NULL,
	device  TEXT NOT NULL,
	at      INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS events_user ON events(user_id, id);
`

type Store struct {
	db  *sql.DB
	now func() time.Time
}

// User implementa webauthn.User.
type User struct {
	ID          []byte
	Name        string
	Credentials []Credential
}

type Credential struct {
	webauthn.Credential
	Name       string
	CreatedAt  time.Time
	LastUsedAt time.Time // cero si no se ha usado
}

func (u *User) WebAuthnID() []byte          { return u.ID }
func (u *User) WebAuthnName() string        { return u.Name }
func (u *User) WebAuthnDisplayName() string { return u.Name }
func (u *User) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, len(u.Credentials))
	for i, c := range u.Credentials {
		out[i] = c.Credential
	}
	return out
}

type Session struct {
	Hash      []byte
	UserID    []byte
	Device    string
	CreatedAt time.Time
	ExpiresAt time.Time
}

type Event struct {
	Kind   string
	Device string
	At     time.Time
}

// Hash es la forma en que se guardan tokens y códigos.
func Hash(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// Open abre la base y crea las tablas que falten. now permite adelantar el reloj en las pruebas.
func Open(path string, now func() time.Time) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+
		"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	// SQLite admite un solo escritor. Con una conexión, las transacciones se ponen en fila
	// en vez de fallar con SQLITE_BUSY.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, now: now}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ---------- challenges ----------

// PutChallenge guarda el estado de una ceremonia bajo el token que recibe el navegador.
func (s *Store) PutChallenge(ctx context.Context, token, kind string, data any, ttl time.Duration) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO challenges (hash, kind, data, expires_at) VALUES (?, ?, ?, ?)`,
		Hash(token), kind, string(b), s.now().Add(ttl).Unix())
	return err
}

// TakeChallenge lee y borra en una sola sentencia: dos peticiones con el mismo token
// no pueden obtenerlo ambas.
func (s *Store) TakeChallenge(ctx context.Context, token, kind string, data any) error {
	var raw string
	var expires int64
	err := s.db.QueryRowContext(ctx, `DELETE FROM challenges WHERE hash = ? AND kind = ? RETURNING data, expires_at`,
		Hash(token), kind).Scan(&raw, &expires)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && s.now().Unix() >= expires) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(raw), data)
}

// ---------- usuarios ----------

// CreateUser da de alta la cuenta, su primera passkey, los códigos y la sesión, o nada.
func (s *Store) CreateUser(ctx context.Context, u *User, cred webauthn.Credential, credName string, codes []string, sess NewSession) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO users (id, name, created_at) VALUES (?, ?, ?)`,
			u.ID, u.Name, s.now().Unix()); err != nil {
			if strings.Contains(err.Error(), "users.name") {
				return ErrNameTaken
			}
			return err
		}
		if err := s.insertCredential(ctx, tx, u.ID, cred, credName); err != nil {
			return err
		}
		if err := replaceCodes(ctx, tx, u.ID, codes); err != nil {
			return err
		}
		if err := s.insertSession(ctx, tx, u.ID, sess); err != nil {
			return err
		}
		return s.event(ctx, tx, u.ID, "account_created", sess.Device)
	})
}

func (s *Store) User(ctx context.Context, id []byte) (*User, error) {
	u := &User{ID: id}
	err := s.db.QueryRowContext(ctx, `SELECT name FROM users WHERE id = ?`, id).Scan(&u.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT name, data, created_at, last_used_at FROM credentials WHERE user_id = ? ORDER BY created_at, rowid`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c Credential
		var raw string
		var created int64
		var used sql.NullInt64
		if err := rows.Scan(&c.Name, &raw, &created, &used); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &c.Credential); err != nil {
			return nil, err
		}
		c.CreatedAt = time.Unix(created, 0)
		if used.Valid {
			c.LastUsedAt = time.Unix(used.Int64, 0)
		}
		u.Credentials = append(u.Credentials, c)
	}
	return u, rows.Err()
}

// ---------- passkeys ----------

func (s *Store) insertCredential(ctx context.Context, tx *sql.Tx, userID []byte, c webauthn.Credential, name string) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO credentials (id, user_id, name, data, created_at) VALUES (?, ?, ?, ?, ?)`,
		c.ID, userID, name, string(b), s.now().Unix())
	return err
}

func (s *Store) AddCredential(ctx context.Context, userID []byte, c webauthn.Credential, name, device string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.insertCredential(ctx, tx, userID, c, name); err != nil {
			return err
		}
		return s.event(ctx, tx, userID, "passkey_added", device)
	})
}

// DeleteCredential gasta el step-up y quita la passkey, salvo que sea la última.
func (s *Store) DeleteCredential(ctx context.Context, session, userID, credID []byte, device string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM credentials WHERE user_id = ?`, userID).Scan(&n); err != nil {
			return err
		}
		if n <= 1 {
			return ErrLastKey
		}
		if err := s.spendStepUp(ctx, tx, session); err != nil {
			return err
		}
		if err := mustAffect(tx.ExecContext(ctx, `DELETE FROM credentials WHERE id = ? AND user_id = ?`, credID, userID)); err != nil {
			return err
		}
		return s.event(ctx, tx, userID, "passkey_removed", device)
	})
}

// touchCredential guarda el contador y las banderas que devolvió el autenticador.
func (s *Store) touchCredential(ctx context.Context, tx *sql.Tx, userID []byte, c webauthn.Credential) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return mustAffect(tx.ExecContext(ctx, `UPDATE credentials SET data = ?, last_used_at = ? WHERE id = ? AND user_id = ?`,
		string(b), s.now().Unix(), c.ID, userID))
}

// ---------- sesiones ----------

type NewSession struct {
	Token  string
	Device string
	TTL    time.Duration
}

func (s *Store) insertSession(ctx context.Context, tx *sql.Tx, userID []byte, n NewSession) error {
	now := s.now()
	_, err := tx.ExecContext(ctx, `INSERT INTO sessions (hash, user_id, device, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		Hash(n.Token), userID, n.Device, now.Unix(), now.Add(n.TTL).Unix())
	return err
}

// Login registra el uso de la passkey y abre la sesión.
func (s *Store) Login(ctx context.Context, userID []byte, c webauthn.Credential, n NewSession) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.touchCredential(ctx, tx, userID, c); err != nil {
			return err
		}
		if err := s.insertSession(ctx, tx, userID, n); err != nil {
			return err
		}
		return s.event(ctx, tx, userID, "login", n.Device)
	})
}

func (s *Store) Session(ctx context.Context, token string) (*Session, error) {
	se := &Session{Hash: Hash(token)}
	var created, expires int64
	err := s.db.QueryRowContext(ctx, `SELECT user_id, device, created_at, expires_at FROM sessions WHERE hash = ?`, se.Hash).
		Scan(&se.UserID, &se.Device, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && s.now().Unix() >= expires) {
		return nil, ErrNotFound
	}
	se.CreatedAt, se.ExpiresAt = time.Unix(created, 0), time.Unix(expires, 0)
	return se, err
}

func (s *Store) Sessions(ctx context.Context, userID []byte) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT hash, device, created_at, expires_at FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC, rowid DESC`,
		userID, s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		se := Session{UserID: userID}
		var created, expires int64
		if err := rows.Scan(&se.Hash, &se.Device, &created, &expires); err != nil {
			return nil, err
		}
		se.CreatedAt, se.ExpiresAt = time.Unix(created, 0), time.Unix(expires, 0)
		out = append(out, se)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSession(ctx context.Context, hash []byte) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE hash = ?`, hash)
	return err
}

func (s *Store) DeleteOtherSessions(ctx context.Context, userID, keep []byte, device string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND hash <> ?`, userID, keep); err != nil {
			return err
		}
		return s.event(ctx, tx, userID, "sessions_revoked", device)
	})
}

// ---------- step-up ----------

// GrantStepUp marca la sesión como recién verificada con una passkey.
func (s *Store) GrantStepUp(ctx context.Context, session, userID []byte, c webauthn.Credential, ttl time.Duration) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.touchCredential(ctx, tx, userID, c); err != nil {
			return err
		}
		return mustAffect(tx.ExecContext(ctx, `UPDATE sessions SET stepup_until = ? WHERE hash = ?`,
			s.now().Add(ttl).Unix(), session))
	})
}

// SpendStepUp consume la verificación: cada acción sensible pide la suya.
func (s *Store) SpendStepUp(ctx context.Context, session []byte) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return s.spendStepUp(ctx, tx, session) })
}

func (s *Store) spendStepUp(ctx context.Context, tx *sql.Tx, session []byte) error {
	err := mustAffect(tx.ExecContext(ctx, `UPDATE sessions SET stepup_until = 0 WHERE hash = ? AND stepup_until > ?`,
		session, s.now().Unix()))
	if errors.Is(err, ErrNotFound) {
		return ErrStepUp
	}
	return err
}

var ErrStepUp = errors.New("hace falta verificar una passkey")

// ---------- recuperación ----------

func replaceCodes(ctx context.Context, tx *sql.Tx, userID []byte, codes []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, c := range codes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes (hash, user_id) VALUES (?, ?)`, Hash(c), userID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ReplaceCodes(ctx context.Context, session, userID []byte, codes []string, device string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.spendStepUp(ctx, tx, session); err != nil {
			return err
		}
		if err := replaceCodes(ctx, tx, userID, codes); err != nil {
			return err
		}
		return s.event(ctx, tx, userID, "codes_replaced", device)
	})
}

func (s *Store) CodesLeft(ctx context.Context, userID []byte) (n int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?`, userID).Scan(&n)
	return
}

// UserByCode no distingue entre usuario inexistente y código incorrecto.
func (s *Store) UserByCode(ctx context.Context, name, code string) (*User, error) {
	var id []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT u.id FROM recovery_codes r JOIN users u ON u.id = r.user_id WHERE r.hash = ? AND u.name = ?`,
		Hash(code), name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.User(ctx, id)
}

// Recover gasta el código, agrega la passkey nueva, cierra todas las sesiones y abre una.
// Si el código ya se gastó en otra petición, no cambia nada.
func (s *Store) Recover(ctx context.Context, userID, codeHash []byte, c webauthn.Credential, name string, n NewSession) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := mustAffect(tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE hash = ? AND user_id = ?`, codeHash, userID)); err != nil {
			return err
		}
		if err := s.insertCredential(ctx, tx, userID, c, name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
			return err
		}
		if err := s.insertSession(ctx, tx, userID, n); err != nil {
			return err
		}
		return s.event(ctx, tx, userID, "recovery_used", n.Device)
	})
}

// ---------- actividad ----------

func (s *Store) event(ctx context.Context, tx *sql.Tx, userID []byte, kind, device string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO events (user_id, kind, device, at) VALUES (?, ?, ?, ?)`,
		userID, kind, device, s.now().Unix())
	return err
}

func (s *Store) AddEvent(ctx context.Context, userID []byte, kind, device string) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return s.event(ctx, tx, userID, kind, device) })
}

func (s *Store) Events(ctx context.Context, userID []byte, limit int) ([]Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, device, at FROM events WHERE user_id = ? ORDER BY id DESC LIMIT ?`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var at int64
		if err := rows.Scan(&e.Kind, &e.Device, &at); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Purge borra lo vencido.
func (s *Store) Purge(ctx context.Context) error {
	now := s.now().Unix()
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM challenges WHERE expires_at <= ?`, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now)
		return err
	})
}

func mustAffect(r sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}
