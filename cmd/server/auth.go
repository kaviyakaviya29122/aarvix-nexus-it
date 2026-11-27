package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	bcryptCost  = 12
	maxFailures = 5
	lockFor     = 15 * time.Minute
	tokenTTL    = 30 * time.Minute
)

// Each login page (portal) only accepts its own roles.
var portalRoles = map[string][]string{
	"super":  {"super_admin"},
	"admin":  {"manager_admin", "security_admin", "task_admin"},
	"worker": {"worker"},
}

func roleAllowed(portal, role string) bool {
	for _, r := range portalRoles[portal] {
		if r == role {
			return true
		}
	}
	return false
}

func mustHash(pw string) []byte {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		log.Fatalf("bcrypt failed: %v", err)
	}
	return h
}

// ---------- seed ----------

func (a *App) seedSuperAdmin(ctx context.Context, email, password string) error {
	var exists bool
	if err := a.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE role='super_admin')`).Scan(&exists); err != nil {
		return err
	}
	if exists {
		log.Println("super admin already exists, skipping seed")
		return nil
	}
	if len(password) < 10 {
		return errors.New("SUPER_ADMIN_PASSWORD must be at least 10 characters")
	}
	_, err := a.db.Exec(ctx, `
		INSERT INTO users (login_id, display_name, role, password_hash, must_change_password)
		VALUES ($1, 'Super Admin', 'super_admin', $2, FALSE)`,
		strings.ToLower(strings.TrimSpace(email)), string(mustHash(password)))
	if err == nil {
		log.Printf("super admin created: %s", email)
	}
	return err
}

// ---------- audit ----------

func (a *App) audit(ctx context.Context, actorID *string, action, target string) {
	_, err := a.db.Exec(ctx,
		`INSERT INTO audit_log (actor_id, action, target) VALUES ($1::uuid, $2, $3)`,
		actorID, action, target)
	if err != nil {
		log.Printf("audit write failed: %v", err)
	}
}

// ---------- login ----------

type loginReq struct {
	Portal   string `json:"portal"`
	LoginID  string `json:"login_id"`
	Password string `json:"password"`
}

type Claims struct {
	Role string `json:"role"`
	Ver  int    `json:"ver"`
	jwt.RegisteredClaims
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req loginReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if _, ok := portalRoles[req.Portal]; !ok || req.LoginID == "" || req.Password == "" {
		writeErr(w, http.StatusBadRequest, "portal, login_id and password are required")
		return
	}
	loginID := strings.TrimSpace(req.LoginID)
	if req.Portal == "worker" {
		loginID = strings.ToUpper(loginID) // WRK-001
	} else {
		loginID = strings.ToLower(loginID)
	}

	const generic = "invalid credentials"
	ctx := r.Context()

	var (
		id, name, role, hash string
		mustChange, active   bool
		ver                  int
		lockedUntil          *time.Time
	)
	err := a.db.QueryRow(ctx, `
		SELECT id::text, display_name, role, password_hash, must_change_password,
		       is_active, token_version, locked_until
		FROM users WHERE login_id = $1`, loginID).
		Scan(&id, &name, &role, &hash, &mustChange, &active, &ver, &lockedUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		_ = bcrypt.CompareHashAndPassword(a.dummyHash, []byte(req.Password)) // same timing
		a.audit(ctx, nil, "login_failed_unknown", loginID)
		writeErr(w, http.StatusUnauthorized, generic)
		return
	}
	if err != nil {
		log.Printf("login query: %v", err)
		writeErr(w, http.StatusInternalServerError, "server error")
		return
	}

	if lockedUntil != nil && lockedUntil.After(time.Now()) {
		a.audit(ctx, &id, "login_blocked_locked", loginID)
		writeErr(w, http.StatusTooManyRequests, "account temporarily locked, try again later")
		return
	}

	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) != nil {
		_, _ = a.db.Exec(ctx, `
			UPDATE users SET failed_attempts = failed_attempts + 1,
			  locked_until = CASE WHEN failed_attempts + 1 >= $2
			                 THEN now() + make_interval(secs => $3) ELSE locked_until END
			WHERE id = $1::uuid`, id, maxFailures, lockFor.Seconds())
		a.audit(ctx, &id, "login_failed_password", loginID)
		writeErr(w, http.StatusUnauthorized, generic)
		return
	}

	// right password, but wrong login page or disabled account: same generic message
	if !active || !roleAllowed(req.Portal, role) {
		a.audit(ctx, &id, "login_rejected_portal_or_inactive", req.Portal)
		writeErr(w, http.StatusUnauthorized, generic)
		return
	}

	_, _ = a.db.Exec(ctx, `UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=$1::uuid`, id)

	now := time.Now()
	claims := Claims{
		Role: role, Ver: ver,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   id,
			Issuer:    "aarvix-nexus",
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(tokenTTL)),
		},
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(a.jwtSecret)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "server error")
		return
	}
	a.audit(ctx, &id, "login_ok", req.Portal)
	writeJSON(w, http.StatusOK, map[string]any{
		"token":                token,
		"role":                 role,
		"login_id":             loginID,
		"display_name":         name,
		"must_change_password": mustChange,
		"expires_in":           int(tokenTTL.Seconds()),
	})
}

// ---------- auth middleware ----------

type ctxKey string

const userKey ctxKey = "user"

type AuthUser struct {
	ID, LoginID, Name, Role string
	MustChange              bool
}

func (a *App) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Bearer ") {
			writeErr(w, http.StatusUnauthorized, "missing token")
			return
		}
		var claims Claims
		tok, err := jwt.ParseWithClaims(strings.TrimPrefix(h, "Bearer "), &claims,
			func(t *jwt.Token) (any, error) { return a.jwtSecret, nil },
			jwt.WithValidMethods([]string{"HS256"}), jwt.WithIssuer("aarvix-nexus"))
		if err != nil || !tok.Valid {
			writeErr(w, http.StatusUnauthorized, "invalid or expired token")
			return
		}

		var u AuthUser
		var active bool
		var ver int
		err = a.db.QueryRow(r.Context(), `
			SELECT id::text, login_id, display_name, role, must_change_password, is_active, token_version
			FROM users WHERE id = $1::uuid`, claims.Subject).
			Scan(&u.ID, &u.LoginID, &u.Name, &u.Role, &u.MustChange, &active, &ver)
		// token is rejected if the account is disabled or the security admin revoked sessions
		if err != nil || !active || ver != claims.Ver || u.Role != claims.Role {
			writeErr(w, http.StatusUnauthorized, "session no longer valid")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
	})
}

func (a *App) handleMe(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userKey).(AuthUser)
	writeJSON(w, http.StatusOK, map[string]any{
		"id": u.ID, "login_id": u.LoginID, "display_name": u.Name,
		"role": u.Role, "must_change_password": u.MustChange,
	})
}
