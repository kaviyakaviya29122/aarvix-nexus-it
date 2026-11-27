package main

import (
"encoding/json"
"errors"
"log"
"net/http"
"regexp"
"strings"
"time"

"github.com/golang-jwt/jwt/v5"
"github.com/jackc/pgx/v5/pgconn"
"golang.org/x/crypto/bcrypt"
)

var (
workerIDRe = regexp.MustCompile(`^WRK-[0-9]{3}$`)
emailRe    = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
)

// super_admin is never creatable here: there is only one, seeded at startup
var creatableRoles = map[string]bool{
"manager_admin": true, "security_admin": true, "task_admin": true, "worker": true,
}

// bcrypt only uses the first 72 bytes, so longer passwords are rejected
func checkPassword(pw string) string {
if len(pw) < 10 {
return "password must be at least 10 characters"
}
if len(pw) > 72 {
return "password must be at most 72 characters"
}
return ""
}

// requireRole = requireAuth + role check. Blocked while password change is pending.
func (a *App) requireRole(roles ...string) func(http.Handler) http.Handler {
return func(next http.Handler) http.Handler {
return a.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
u := r.Context().Value(userKey).(AuthUser)
if u.MustChange {
writeErr(w, http.StatusForbidden, "password change required")
return
}
for _, role := range roles {
if u.Role == role {
next.ServeHTTP(w, r)
return
}
}
a.audit(r.Context(), &u.ID, "forbidden_role", r.URL.Path)
writeErr(w, http.StatusForbidden, "forbidden")
}))
}
}

// ---------- create user ----------

type createUserReq struct {
LoginID     string   `json:"login_id"`
DisplayName string   `json:"display_name"`
Role        string   `json:"role"`
Password    string   `json:"password"`
Skills      []string `json:"skills"`
Capacity    int      `json:"capacity"`
}

func (a *App) handleCreateUser(w http.ResponseWriter, r *http.Request) {
actor := r.Context().Value(userKey).(AuthUser)
r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
var req createUserReq
if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
writeErr(w, http.StatusBadRequest, "invalid request")
return
}

if !creatableRoles[req.Role] {
writeErr(w, http.StatusBadRequest, "role must be manager_admin, security_admin, task_admin or worker")
return
}
name := strings.TrimSpace(req.DisplayName)
if name == "" || len(name) > 100 {
writeErr(w, http.StatusBadRequest, "display_name is required (max 100 characters)")
return
}
if msg := checkPassword(req.Password); msg != "" {
writeErr(w, http.StatusBadRequest, msg)
return
}

loginID := strings.TrimSpace(req.LoginID)
if req.Role == "worker" {
loginID = strings.ToUpper(loginID)
if !workerIDRe.MatchString(loginID) {
writeErr(w, http.StatusBadRequest, "worker login_id must look like WRK-001")
return
}
} else {
loginID = strings.ToLower(loginID)
if !emailRe.MatchString(loginID) {
writeErr(w, http.StatusBadRequest, "admin login_id must be an email address")
return
}
}

capacity := req.Capacity
if capacity == 0 {
capacity = 3
}
if capacity < 1 || capacity > 20 {
writeErr(w, http.StatusBadRequest, "capacity must be between 1 and 20")
return
}
skills := req.Skills
if skills == nil {
skills = []string{}
}

hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcryptCost)
if err != nil {
writeErr(w, http.StatusInternalServerError, "server error")
return
}

ctx := r.Context()
tx, err := a.db.Begin(ctx)
if err != nil {
log.Printf("create user begin: %v", err)
writeErr(w, http.StatusInternalServerError, "server error")
return
}
defer tx.Rollback(ctx)

var newID string
err = tx.QueryRow(ctx, `
INSERT INTO users (login_id, display_name, role, password_hash, must_change_password, created_by)
VALUES ($1, $2, $3, $4, TRUE, $5::uuid)
RETURNING id::text`,
loginID, name, req.Role, string(hash), actor.ID).Scan(&newID)
if err == nil && req.Role == "worker" {
_, err = tx.Exec(ctx, `
INSERT INTO workers (user_id, worker_code, skills, capacity)
VALUES ($1::uuid, $2, $3, $4)`, newID, loginID, skills, capacity)
}
if err == nil {
err = tx.Commit(ctx)
}
if err != nil {
var pgErr *pgconn.PgError
if errors.As(err, &pgErr) && pgErr.Code == "23505" {
writeErr(w, http.StatusConflict, "login_id already exists")
return
}
log.Printf("create user: %v", err)
writeErr(w, http.StatusInternalServerError, "server error")
return
}

a.audit(ctx, &actor.ID, "user_created", loginID+" ("+req.Role+")")
writeJSON(w, http.StatusCreated, map[string]any{
"id": newID, "login_id": loginID, "display_name": name,
"role": req.Role, "must_change_password": true,
})
}

// ---------- change password ----------

type changePwReq struct {
CurrentPassword string `json:"current_password"`
NewPassword     string `json:"new_password"`
}

func (a *App) handleChangePassword(w http.ResponseWriter, r *http.Request) {
u := r.Context().Value(userKey).(AuthUser)
r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
var req changePwReq
if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
writeErr(w, http.StatusBadRequest, "invalid request")
return
}
if msg := checkPassword(req.NewPassword); msg != "" {
writeErr(w, http.StatusBadRequest, msg)
return
}
if req.NewPassword == req.CurrentPassword {
writeErr(w, http.StatusBadRequest, "new password must be different from the current one")
return
}

ctx := r.Context()
var hash string
if err := a.db.QueryRow(ctx, `SELECT password_hash FROM users WHERE id=$1::uuid`, u.ID).Scan(&hash); err != nil {
log.Printf("change pw read: %v", err)
writeErr(w, http.StatusInternalServerError, "server error")
return
}
if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.CurrentPassword)) != nil {
a.audit(ctx, &u.ID, "change_password_failed", u.LoginID)
writeErr(w, http.StatusBadRequest, "current password is incorrect")
return
}

newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcryptCost)
if err != nil {
writeErr(w, http.StatusInternalServerError, "server error")
return
}

// bumping token_version logs out every older token of this user
var ver int
err = a.db.QueryRow(ctx, `
UPDATE users
SET password_hash=$2, must_change_password=FALSE, failed_attempts=0,
    locked_until=NULL, token_version=token_version+1
WHERE id=$1::uuid
RETURNING token_version`, u.ID, string(newHash)).Scan(&ver)
if err != nil {
log.Printf("change pw update: %v", err)
writeErr(w, http.StatusInternalServerError, "server error")
return
}

now := time.Now()
claims := Claims{
Role: u.Role, Ver: ver,
RegisteredClaims: jwt.RegisteredClaims{
Subject:   u.ID,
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
a.audit(ctx, &u.ID, "password_changed", u.LoginID)
writeJSON(w, http.StatusOK, map[string]any{
"token": token, "expires_in": int(tokenTTL.Seconds()), "must_change_password": false,
})
}
