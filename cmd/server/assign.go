package main

import (
"context"
"encoding/json"
"errors"
"io"
"log"
"net/http"
"strings"
"time"

"github.com/jackc/pgx/v5"
"github.com/jackc/pgx/v5/pgconn"
)

const (
assignLease = 10 * time.Minute // worker must accept within this
workLease   = 30 * time.Minute // after accepting, worker must finish within this
maxAttempts = 3                // after this many expired leases the task is marked failed
sweepEvery  = 30 * time.Second
)

func serverErr(w http.ResponseWriter, what string, err error) {
log.Printf("%s: %v", what, err)
writeErr(w, http.StatusInternalServerError, "server error")
}

// ---------- assign (admin side) ----------

type assignReq struct {
WorkerCode string `json:"worker_code"`
}

func (a *App) handleAssignTask(w http.ResponseWriter, r *http.Request) {
actor := r.Context().Value(userKey).(AuthUser)
taskID := r.PathValue("id")
if !uuidRe.MatchString(taskID) {
writeErr(w, http.StatusBadRequest, "invalid task id")
return
}
r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
var req assignReq
// an empty body is fine: it means "pick a worker for me"
if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
writeErr(w, http.StatusBadRequest, "invalid request")
return
}
code := strings.ToUpper(strings.TrimSpace(req.WorkerCode))
if code != "" && !workerIDRe.MatchString(code) {
writeErr(w, http.StatusBadRequest, "worker_code must look like WRK-001")
return
}

ctx := r.Context()
tx, err := a.db.Begin(ctx)
if err != nil {
serverErr(w, "assign begin", err)
return
}
defer tx.Rollback(ctx)

// lock the task row so two admins cannot assign the same task at once
var ttype, tstatus string
err = tx.QueryRow(ctx, `SELECT type, status FROM tasks WHERE id=$1::uuid FOR UPDATE`, taskID).Scan(&ttype, &tstatus)
if errors.Is(err, pgx.ErrNoRows) {
writeErr(w, http.StatusNotFound, "task not found")
return
}
if err != nil {
serverErr(w, "assign read task", err)
return
}
if tstatus != "pending" {
writeErr(w, http.StatusConflict, "only pending tasks can be assigned")
return
}

var workerID string
if code != "" {
err = tx.QueryRow(ctx, `
SELECT w.user_id::text FROM workers w JOIN users u ON u.id = w.user_id
WHERE w.worker_code = $1 AND u.is_active AND $2 = ANY(w.skills)`, code, ttype).Scan(&workerID)
} else {
err = tx.QueryRow(ctx, `
SELECT w.user_id::text FROM workers w JOIN users u ON u.id = w.user_id
WHERE u.is_active AND $1 = ANY(w.skills)
  AND (SELECT count(*) FROM task_assignments x
       WHERE x.worker_id = w.user_id AND x.status IN ('assigned','accepted')) < w.capacity
ORDER BY (SELECT count(*) FROM task_assignments x
          WHERE x.worker_id = w.user_id AND x.status IN ('assigned','accepted')), w.worker_code
LIMIT 1`, ttype).Scan(&workerID)
}
if errors.Is(err, pgx.ErrNoRows) {
writeErr(w, http.StatusConflict, "no suitable worker (inactive, missing the skill for this task type, or at capacity)")
return
}
if err != nil {
serverErr(w, "assign pick worker", err)
return
}

// lock the worker row, then check capacity, so parallel assigns cannot overfill a worker
var capacity, active int
if err = tx.QueryRow(ctx, `SELECT capacity FROM workers WHERE user_id=$1::uuid FOR UPDATE`, workerID).Scan(&capacity); err != nil {
serverErr(w, "assign lock worker", err)
return
}
if err = tx.QueryRow(ctx, `
SELECT count(*) FROM task_assignments
WHERE worker_id=$1::uuid AND status IN ('assigned','accepted')`, workerID).Scan(&active); err != nil {
serverErr(w, "assign count", err)
return
}
if active >= capacity {
writeErr(w, http.StatusConflict, "worker is at capacity")
return
}

var assignID string
var fence int
var lease time.Time
err = tx.QueryRow(ctx, `
INSERT INTO task_assignments (task_id, worker_id, fence_token, lease_expires_at, assigned_by)
VALUES ($1::uuid, $2::uuid,
        (SELECT COALESCE(MAX(fence_token), 0) + 1 FROM task_assignments WHERE task_id = $1::uuid),
        now() + make_interval(secs => $3), $4::uuid)
RETURNING id::text, fence_token, lease_expires_at`,
taskID, workerID, assignLease.Seconds(), actor.ID).Scan(&assignID, &fence, &lease)
if err != nil {
var pgErr *pgconn.PgError
if errors.As(err, &pgErr) && pgErr.Code == "23505" {
writeErr(w, http.StatusConflict, "task already has an active assignment")
return
}
serverErr(w, "assign insert", err)
return
}
if _, err = tx.Exec(ctx, `UPDATE tasks SET status='assigned', updated_at=now() WHERE id=$1::uuid`, taskID); err != nil {
serverErr(w, "assign update task", err)
return
}
if err = tx.Commit(ctx); err != nil {
serverErr(w, "assign commit", err)
return
}

a.audit(ctx, &actor.ID, "task_assigned", taskID+" -> "+workerID)
writeJSON(w, http.StatusCreated, map[string]any{
"assignment_id": assignID, "task_id": taskID, "worker_id": workerID,
"fence_token": fence, "status": "assigned", "lease_expires_at": lease,
})
}

// ---------- worker side ----------

type myAssignment struct {
AssignmentID string          `json:"assignment_id"`
FenceToken   int             `json:"fence_token"`
Status       string          `json:"status"`
LeaseExpires time.Time       `json:"lease_expires_at"`
TaskID       string          `json:"task_id"`
Type         string          `json:"type"`
Title        string          `json:"title"`
Payload      json.RawMessage `json:"payload"`
Priority     int             `json:"priority"`
Deadline     *time.Time      `json:"deadline"`
}

func (a *App) handleMyTasks(w http.ResponseWriter, r *http.Request) {
u := r.Context().Value(userKey).(AuthUser)
rows, err := a.db.Query(r.Context(), `
SELECT a.id::text, a.fence_token, a.status, a.lease_expires_at,
       t.id::text, t.type, t.title, t.payload::text, t.priority, t.deadline
FROM task_assignments a JOIN tasks t ON t.id = a.task_id
WHERE a.worker_id = $1::uuid AND a.status IN ('assigned','accepted')
ORDER BY t.priority DESC, a.assigned_at`, u.ID)
if err != nil {
serverErr(w, "my tasks", err)
return
}
defer rows.Close()
out := []myAssignment{}
for rows.Next() {
var m myAssignment
var payload string
if err := rows.Scan(&m.AssignmentID, &m.FenceToken, &m.Status, &m.LeaseExpires,
&m.TaskID, &m.Type, &m.Title, &payload, &m.Priority, &m.Deadline); err != nil {
serverErr(w, "my tasks scan", err)
return
}
m.Payload = json.RawMessage(payload)
out = append(out, m)
}
if err := rows.Err(); err != nil {
serverErr(w, "my tasks rows", err)
return
}
writeJSON(w, http.StatusOK, out)
}

type assignRow struct {
ID, TaskID, Status string
Fence              int
Live               bool // lease not expired yet (checked by the database clock)
}

// finds one of THIS worker's assignments and locks it; other workers' ids look like "not found"
func lockAssignment(ctx context.Context, tx pgx.Tx, id, workerID string) (assignRow, error) {
var ar assignRow
err := tx.QueryRow(ctx, `
SELECT id::text, task_id::text, status, fence_token, lease_expires_at > now()
FROM task_assignments WHERE id=$1::uuid AND worker_id=$2::uuid FOR UPDATE`, id, workerID).
Scan(&ar.ID, &ar.TaskID, &ar.Status, &ar.Fence, &ar.Live)
return ar, err
}

func (a *App) handleAcceptAssignment(w http.ResponseWriter, r *http.Request) {
u := r.Context().Value(userKey).(AuthUser)
id := r.PathValue("id")
if !uuidRe.MatchString(id) {
writeErr(w, http.StatusBadRequest, "invalid assignment id")
return
}
ctx := r.Context()
tx, err := a.db.Begin(ctx)
if err != nil {
serverErr(w, "accept begin", err)
return
}
defer tx.Rollback(ctx)

ar, err := lockAssignment(ctx, tx, id, u.ID)
if errors.Is(err, pgx.ErrNoRows) {
writeErr(w, http.StatusNotFound, "assignment not found")
return
}
if err != nil {
serverErr(w, "accept lock", err)
return
}
if ar.Status != "assigned" {
writeErr(w, http.StatusConflict, "assignment is not waiting for acceptance")
return
}
if !ar.Live {
writeErr(w, http.StatusConflict, "lease expired")
return
}

var lease time.Time
err = tx.QueryRow(ctx, `
UPDATE task_assignments SET status='accepted', lease_expires_at = now() + make_interval(secs => $2)
WHERE id=$1::uuid RETURNING lease_expires_at`, ar.ID, workLease.Seconds()).Scan(&lease)
if err != nil {
serverErr(w, "accept update", err)
return
}
if _, err = tx.Exec(ctx, `UPDATE tasks SET status='in_progress', updated_at=now() WHERE id=$1::uuid`, ar.TaskID); err != nil {
serverErr(w, "accept task", err)
return
}
if err = tx.Commit(ctx); err != nil {
serverErr(w, "accept commit", err)
return
}
a.audit(ctx, &u.ID, "assignment_accepted", ar.ID)
writeJSON(w, http.StatusOK, map[string]any{
"assignment_id": ar.ID, "status": "accepted", "fence_token": ar.Fence, "lease_expires_at": lease,
})
}

type declineReq struct {
Reason string `json:"reason"`
}

func (a *App) handleDeclineAssignment(w http.ResponseWriter, r *http.Request) {
u := r.Context().Value(userKey).(AuthUser)
id := r.PathValue("id")
if !uuidRe.MatchString(id) {
writeErr(w, http.StatusBadRequest, "invalid assignment id")
return
}
r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
var req declineReq
if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
writeErr(w, http.StatusBadRequest, "invalid request")
return
}
reason := strings.TrimSpace(req.Reason)
if len(reason) > 200 {
writeErr(w, http.StatusBadRequest, "reason is too long (max 200 characters)")
return
}
if reason == "" {
reason = "declined by worker"
}

ctx := r.Context()
tx, err := a.db.Begin(ctx)
if err != nil {
serverErr(w, "decline begin", err)
return
}
defer tx.Rollback(ctx)

ar, err := lockAssignment(ctx, tx, id, u.ID)
if errors.Is(err, pgx.ErrNoRows) {
writeErr(w, http.StatusNotFound, "assignment not found")
return
}
if err != nil {
serverErr(w, "decline lock", err)
return
}
if ar.Status != "assigned" && ar.Status != "accepted" {
writeErr(w, http.StatusConflict, "assignment is no longer active")
return
}
if _, err = tx.Exec(ctx, `
UPDATE task_assignments SET status='declined', ended_at=now(), end_reason=$2
WHERE id=$1::uuid`, ar.ID, reason); err != nil {
serverErr(w, "decline update", err)
return
}
// the task goes back to the pool so another worker can take it
if _, err = tx.Exec(ctx, `UPDATE tasks SET status='pending', updated_at=now() WHERE id=$1::uuid`, ar.TaskID); err != nil {
serverErr(w, "decline task", err)
return
}
if err = tx.Commit(ctx); err != nil {
serverErr(w, "decline commit", err)
return
}
a.audit(ctx, &u.ID, "assignment_declined", ar.ID)
writeJSON(w, http.StatusOK, map[string]any{"assignment_id": ar.ID, "status": "declined"})
}

type completeReq struct {
FenceToken int `json:"fence_token"`
}

func (a *App) handleCompleteAssignment(w http.ResponseWriter, r *http.Request) {
u := r.Context().Value(userKey).(AuthUser)
id := r.PathValue("id")
if !uuidRe.MatchString(id) {
writeErr(w, http.StatusBadRequest, "invalid assignment id")
return
}
r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
var req completeReq
if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.FenceToken < 1 {
writeErr(w, http.StatusBadRequest, "fence_token is required")
return
}

ctx := r.Context()
tx, err := a.db.Begin(ctx)
if err != nil {
serverErr(w, "complete begin", err)
return
}
defer tx.Rollback(ctx)

ar, err := lockAssignment(ctx, tx, id, u.ID)
if errors.Is(err, pgx.ErrNoRows) {
writeErr(w, http.StatusNotFound, "assignment not found")
return
}
if err != nil {
serverErr(w, "complete lock", err)
return
}
if ar.Status == "assigned" {
writeErr(w, http.StatusConflict, "assignment must be accepted first")
return
}
if ar.Status != "accepted" {
writeErr(w, http.StatusConflict, "assignment is no longer active")
return
}
if ar.Fence != req.FenceToken {
a.audit(ctx, &u.ID, "stale_fence_token", ar.ID)
writeErr(w, http.StatusConflict, "stale fence token")
return
}
if !ar.Live {
writeErr(w, http.StatusConflict, "lease expired")
return
}
if _, err = tx.Exec(ctx, `
UPDATE task_assignments SET status='completed', ended_at=now(), end_reason='completed'
WHERE id=$1::uuid`, ar.ID); err != nil {
serverErr(w, "complete update", err)
return
}
if _, err = tx.Exec(ctx, `UPDATE tasks SET status='completed', updated_at=now() WHERE id=$1::uuid`, ar.TaskID); err != nil {
serverErr(w, "complete task", err)
return
}
if err = tx.Commit(ctx); err != nil {
serverErr(w, "complete commit", err)
return
}
a.audit(ctx, &u.ID, "assignment_completed", ar.ID)
writeJSON(w, http.StatusOK, map[string]any{"assignment_id": ar.ID, "status": "completed"})
}

// ---------- lease sweeper ----------

// Every 30 seconds: assignments whose lease ran out are marked expired and their task goes
// back to pending (or failed after maxAttempts). One statement, so it is all-or-nothing.
func (a *App) leaseSweeper(ctx context.Context) {
t := time.NewTicker(sweepEvery)
defer t.Stop()
for {
select {
case <-ctx.Done():
return
case <-t.C:
tag, err := a.db.Exec(ctx, `
WITH expired AS (
UPDATE task_assignments
SET status='expired', ended_at=now(), end_reason='lease expired'
WHERE status IN ('assigned','accepted') AND lease_expires_at < now()
RETURNING task_id
)
UPDATE tasks t
SET attempts = t.attempts + 1,
    status = CASE WHEN t.attempts + 1 >= $1 THEN 'failed' ELSE 'pending' END,
    updated_at = now()
FROM expired e
WHERE t.id = e.task_id AND t.status IN ('assigned','in_progress')`, maxAttempts)
if err != nil {
log.Printf("lease sweep: %v", err)
continue
}
if n := tag.RowsAffected(); n > 0 {
log.Printf("lease sweep: %d task(s) released", n)
}
}
}
}
