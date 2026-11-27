package main

import (
"errors"
"net/http"
"strconv"
"time"

"github.com/jackc/pgx/v5"
)

var allRoles = map[string]bool{
"super_admin": true, "manager_admin": true, "security_admin": true,
"task_admin": true, "worker": true,
}

type userView struct {
ID                 string     `json:"id"`
LoginID            string     `json:"login_id"`
DisplayName        string     `json:"display_name"`
Role               string     `json:"role"`
IsActive           bool       `json:"is_active"`
MustChangePassword bool       `json:"must_change_password"`
LockedUntil        *time.Time `json:"locked_until"`
CreatedAt          time.Time  `json:"created_at"`
Skills             []string   `json:"skills"`
Capacity           *int       `json:"capacity"`
}

func (a *App) handleListUsers(w http.ResponseWriter, r *http.Request) {
role := r.URL.Query().Get("role")
if role != "" && !allRoles[role] {
writeErr(w, http.StatusBadRequest, "invalid role filter")
return
}
limit := 50
if s := r.URL.Query().Get("limit"); s != "" {
n, err := strconv.Atoi(s)
if err != nil || n < 1 || n > 1000 {
writeErr(w, http.StatusBadRequest, "limit must be between 1 and 1000")
return
}
limit = n
}
rows, err := a.db.Query(r.Context(), `
SELECT u.id::text, u.login_id, u.display_name, u.role, u.is_active, u.must_change_password, u.locked_until, u.created_at,
       COALESCE(w.skills, '{}'), w.capacity
FROM users u LEFT JOIN workers w ON w.user_id = u.id
WHERE ($1 = '' OR u.role = $1)
ORDER BY u.created_at, u.login_id LIMIT $2`, role, limit)
if err != nil {
serverErr(w, "list users", err)
return
}
defer rows.Close()
out := []userView{}
for rows.Next() {
var u userView
if err := rows.Scan(&u.ID, &u.LoginID, &u.DisplayName, &u.Role, &u.IsActive,
&u.MustChangePassword, &u.LockedUntil, &u.CreatedAt, &u.Skills, &u.Capacity); err != nil {
serverErr(w, "list users scan", err)
return
}
out = append(out, u)
}
if err := rows.Err(); err != nil {
serverErr(w, "list users rows", err)
return
}
writeJSON(w, http.StatusOK, out)
}

// disable (active=false) or enable (active=true) an account
func (a *App) handleSetActive(active bool) http.HandlerFunc {
return func(w http.ResponseWriter, r *http.Request) {
actor := r.Context().Value(userKey).(AuthUser)
id := r.PathValue("id")
if !uuidRe.MatchString(id) {
writeErr(w, http.StatusBadRequest, "invalid user id")
return
}
ctx := r.Context()
tx, err := a.db.Begin(ctx)
if err != nil {
serverErr(w, "set active begin", err)
return
}
defer tx.Rollback(ctx)

var role, loginID string
err = tx.QueryRow(ctx, `SELECT role, login_id FROM users WHERE id=$1::uuid FOR UPDATE`, id).Scan(&role, &loginID)
if errors.Is(err, pgx.ErrNoRows) {
writeErr(w, http.StatusNotFound, "user not found")
return
}
if err != nil {
serverErr(w, "set active read", err)
return
}
if role == "super_admin" || id == actor.ID {
writeErr(w, http.StatusConflict, "this account cannot be disabled or enabled here")
return
}

if active {
_, err = tx.Exec(ctx, `
UPDATE users SET is_active=TRUE, failed_attempts=0, locked_until=NULL
WHERE id=$1::uuid`, id)
} else {
// token_version+1 also kills any token the user still holds
_, err = tx.Exec(ctx, `
UPDATE users SET is_active=FALSE, token_version=token_version+1
WHERE id=$1::uuid`, id)
}
if err != nil {
serverErr(w, "set active update", err)
return
}

released := int64(0)
if !active && role == "worker" {
// give the worker's live tasks back to the pool
tag, err := tx.Exec(ctx, `
WITH rel AS (
UPDATE task_assignments
SET status='revoked', ended_at=now(), end_reason='worker disabled'
WHERE worker_id=$1::uuid AND status IN ('assigned','accepted')
RETURNING task_id
)
UPDATE tasks t SET status='pending', updated_at=now()
FROM rel WHERE t.id = rel.task_id AND t.status IN ('assigned','in_progress')`, id)
if err != nil {
serverErr(w, "set active release", err)
return
}
released = tag.RowsAffected()
}
if err = tx.Commit(ctx); err != nil {
serverErr(w, "set active commit", err)
return
}

action := "user_disabled"
if active {
action = "user_enabled"
}
a.audit(ctx, &actor.ID, action, loginID)
writeJSON(w, http.StatusOK, map[string]any{
"id": id, "login_id": loginID, "is_active": active, "tasks_released": released,
})
}
}

func (a *App) handleRevokeSessions(w http.ResponseWriter, r *http.Request) {
actor := r.Context().Value(userKey).(AuthUser)
id := r.PathValue("id")
if !uuidRe.MatchString(id) {
writeErr(w, http.StatusBadRequest, "invalid user id")
return
}
ctx := r.Context()
var role, loginID string
err := a.db.QueryRow(ctx, `SELECT role, login_id FROM users WHERE id=$1::uuid`, id).Scan(&role, &loginID)
if errors.Is(err, pgx.ErrNoRows) {
writeErr(w, http.StatusNotFound, "user not found")
return
}
if err != nil {
serverErr(w, "revoke read", err)
return
}
if role == "super_admin" && actor.Role != "super_admin" {
a.audit(ctx, &actor.ID, "forbidden_revoke_super", loginID)
writeErr(w, http.StatusForbidden, "forbidden")
return
}
if _, err = a.db.Exec(ctx, `UPDATE users SET token_version=token_version+1 WHERE id=$1::uuid`, id); err != nil {
serverErr(w, "revoke update", err)
return
}
a.audit(ctx, &actor.ID, "sessions_revoked", loginID)
writeJSON(w, http.StatusOK, map[string]any{"id": id, "login_id": loginID, "sessions_revoked": true})
}
