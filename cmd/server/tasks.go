package main

import (
"encoding/json"
"errors"
"log"
"net/http"
"regexp"
"strconv"
"strings"
"time"

"github.com/jackc/pgx/v5"
"github.com/jackc/pgx/v5/pgconn"
)

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

var taskTypes = map[string]bool{
"bug_fix": true, "feature_development": true, "code_review": true, "qa_testing": true,
"deployment": true, "devops_cicd": true, "server_maintenance": true, "database_task": true,
"security_patch": true, "incident_response": true, "tech_support": true, "ui_ux_design": true,
"documentation": true, "requirement_analysis": true, "research": true, "other": true,
}

var taskStatuses = map[string]bool{
"pending": true, "assigned": true, "in_progress": true,
"completed": true, "failed": true, "cancelled": true,
}

type taskView struct {
ID        string          `json:"id"`
Type      string          `json:"type"`
Title     string          `json:"title"`
Payload   json.RawMessage `json:"payload"`
DedupeKey string          `json:"dedupe_key"`
Priority  int             `json:"priority"`
Deadline  *time.Time      `json:"deadline"`
Status    string          `json:"status"`
Attempts  int             `json:"attempts"`
CreatedAt time.Time       `json:"created_at"`
UpdatedAt time.Time       `json:"updated_at"`
}

const taskCols = `id::text, type, title, payload::text, dedupe_key, priority, deadline, status, attempts, created_at, updated_at`

type rowScanner interface{ Scan(dest ...any) error }

func scanTask(row rowScanner) (taskView, error) {
var t taskView
var payload string
err := row.Scan(&t.ID, &t.Type, &t.Title, &payload, &t.DedupeKey, &t.Priority,
&t.Deadline, &t.Status, &t.Attempts, &t.CreatedAt, &t.UpdatedAt)
t.Payload = json.RawMessage(payload)
return t, err
}

// ---------- create ----------

type createTaskReq struct {
Type      string          `json:"type"`
Title     string          `json:"title"`
Payload   json.RawMessage `json:"payload"`
DedupeKey string          `json:"dedupe_key"`
Priority  int             `json:"priority"`
Deadline  *time.Time      `json:"deadline"`
}

func (a *App) handleCreateTask(w http.ResponseWriter, r *http.Request) {
actor := r.Context().Value(userKey).(AuthUser)
r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
var req createTaskReq
if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
writeErr(w, http.StatusBadRequest, "invalid request")
return
}
if !taskTypes[req.Type] {
writeErr(w, http.StatusBadRequest, "unknown task type")
return
}
title := strings.TrimSpace(req.Title)
if title == "" || len(title) > 200 {
writeErr(w, http.StatusBadRequest, "title is required (max 200 characters)")
return
}
key := strings.TrimSpace(req.DedupeKey)
if key == "" {
// no ticket id given: every task is its own task
key = "auto:" + randomHex(8)
}
if len(key) > 200 {
writeErr(w, http.StatusBadRequest, "ticket id is too long (max 200 characters)")
return
}
prio := req.Priority
if prio == 0 {
prio = 5
}
if prio < 1 || prio > 10 {
writeErr(w, http.StatusBadRequest, "priority must be between 1 and 10")
return
}
payload := "{}"
if len(req.Payload) > 0 && string(req.Payload) != "null" {
if len(req.Payload) > 64*1024 {
writeErr(w, http.StatusBadRequest, "payload too large (max 64KB)")
return
}
var obj map[string]any
if err := json.Unmarshal(req.Payload, &obj); err != nil {
writeErr(w, http.StatusBadRequest, "payload must be a JSON object")
return
}
payload = string(req.Payload)
}

ctx := r.Context()
row := a.db.QueryRow(ctx, `
INSERT INTO tasks (type, title, payload, dedupe_key, priority, deadline, created_by)
VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7::uuid)
RETURNING `+taskCols, req.Type, title, payload, key, prio, req.Deadline, actor.ID)
t, err := scanTask(row)
if err != nil {
var pgErr *pgconn.PgError
if errors.As(err, &pgErr) && pgErr.Code == "23505" {
writeErr(w, http.StatusConflict, "a task with this dedupe_key already exists")
return
}
log.Printf("create task: %v", err)
writeErr(w, http.StatusInternalServerError, "server error")
return
}
a.audit(ctx, &actor.ID, "task_created", t.ID+" ("+t.Type+")")
writeJSON(w, http.StatusCreated, t)
}

// ---------- list / get ----------

func (a *App) handleListTasks(w http.ResponseWriter, r *http.Request) {
status := r.URL.Query().Get("status")
if status != "" && !taskStatuses[status] {
writeErr(w, http.StatusBadRequest, "invalid status filter")
return
}
limit := 50
if s := r.URL.Query().Get("limit"); s != "" {
n, err := strconv.Atoi(s)
if err != nil || n < 1 || n > 200 {
writeErr(w, http.StatusBadRequest, "limit must be between 1 and 200")
return
}
limit = n
}
rows, err := a.db.Query(r.Context(), `
SELECT `+taskCols+` FROM tasks
WHERE ($1 = '' OR status = $1)
ORDER BY priority DESC, created_at DESC
LIMIT $2`, status, limit)
if err != nil {
log.Printf("list tasks: %v", err)
writeErr(w, http.StatusInternalServerError, "server error")
return
}
defer rows.Close()
out := []taskView{}
for rows.Next() {
t, err := scanTask(rows)
if err != nil {
log.Printf("list tasks scan: %v", err)
writeErr(w, http.StatusInternalServerError, "server error")
return
}
out = append(out, t)
}
if err := rows.Err(); err != nil {
log.Printf("list tasks rows: %v", err)
writeErr(w, http.StatusInternalServerError, "server error")
return
}
writeJSON(w, http.StatusOK, out)
}

func (a *App) handleGetTask(w http.ResponseWriter, r *http.Request) {
id := r.PathValue("id")
if !uuidRe.MatchString(id) {
writeErr(w, http.StatusBadRequest, "invalid task id")
return
}
t, err := scanTask(a.db.QueryRow(r.Context(),
`SELECT `+taskCols+` FROM tasks WHERE id=$1::uuid`, id))
if errors.Is(err, pgx.ErrNoRows) {
writeErr(w, http.StatusNotFound, "task not found")
return
}
if err != nil {
log.Printf("get task: %v", err)
writeErr(w, http.StatusInternalServerError, "server error")
return
}
writeJSON(w, http.StatusOK, t)
}

// ---------- cancel ----------

func (a *App) handleCancelTask(w http.ResponseWriter, r *http.Request) {
actor := r.Context().Value(userKey).(AuthUser)
id := r.PathValue("id")
if !uuidRe.MatchString(id) {
writeErr(w, http.StatusBadRequest, "invalid task id")
return
}
ctx := r.Context()
// only a pending task can be cancelled here; assigned work needs its assignment revoked first
t, err := scanTask(a.db.QueryRow(ctx, `
UPDATE tasks SET status='cancelled', updated_at=now()
WHERE id=$1::uuid AND status='pending'
RETURNING `+taskCols, id))
if errors.Is(err, pgx.ErrNoRows) {
var exists bool
if e := a.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1::uuid)`, id).Scan(&exists); e != nil {
writeErr(w, http.StatusInternalServerError, "server error")
return
}
if !exists {
writeErr(w, http.StatusNotFound, "task not found")
return
}
writeErr(w, http.StatusConflict, "only pending tasks can be cancelled")
return
}
if err != nil {
log.Printf("cancel task: %v", err)
writeErr(w, http.StatusInternalServerError, "server error")
return
}
a.audit(ctx, &actor.ID, "task_cancelled", t.ID)
writeJSON(w, http.StatusOK, t)
}
