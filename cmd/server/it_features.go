package main

// IT-company additions: startup migration, bulk worker import, worker skill/capacity edit,
// and task comments.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// ---------- migration (safe to run on every start) ----------

func (a *App) migrate(ctx context.Context) error {
	types := make([]string, 0, len(taskTypes))
	for t := range taskTypes {
		types = append(types, "'"+t+"'")
	}
	sort.Strings(types)

	stmts := []string{
		// replace the old e-commerce type list; NOT VALID keeps any old rows readable
		`ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_type_check`,
		`ALTER TABLE tasks ADD CONSTRAINT tasks_type_check CHECK (type IN (` + strings.Join(types, ",") + `)) NOT VALID`,
		`CREATE TABLE IF NOT EXISTS task_comments (
			id         BIGSERIAL PRIMARY KEY,
			task_id    UUID NOT NULL REFERENCES tasks(id),
			author_id  UUID NOT NULL REFERENCES users(id),
			body       TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 2000),
			created_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`,
		`CREATE INDEX IF NOT EXISTS idx_comments_task ON task_comments(task_id, id)`,
	}
	for _, s := range stmts {
		if _, err := a.db.Exec(ctx, s); err != nil {
			return fmt.Errorf("migration failed on %q: %w", s[:40], err)
		}
	}
	return nil
}

// ---------- helpers ----------

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("crypto/rand failed: %v", err)
	}
	return hex.EncodeToString(b)
}

// 56 characters, no look-alikes (0/O, 1/l/I)
const pwAlphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func randomPassword(n int) string {
	out := make([]byte, 0, n)
	buf := make([]byte, 64)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			log.Fatalf("crypto/rand failed: %v", err)
		}
		for _, b := range buf {
			if b < 224 { // 224 = 56*4, avoids modulo bias
				out = append(out, pwAlphabet[int(b)%len(pwAlphabet)])
				if len(out) == n {
					break
				}
			}
		}
	}
	return string(out)
}

// returns a cleaned, de-duplicated skills list or an error message
func cleanSkills(in []string) ([]string, string) {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if !taskTypes[s] {
			return nil, "unknown skill: " + s
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, ""
}

// ---------- bulk import of workers ----------

type importWorker struct {
	DisplayName string   `json:"display_name"`
	Skills      []string `json:"skills"`
	Capacity    int      `json:"capacity"`
}

type importCred struct {
	LoginID      string `json:"login_id"`
	DisplayName  string `json:"display_name"`
	TempPassword string `json:"temp_password"`
}

func (a *App) handleImportWorkers(w http.ResponseWriter, r *http.Request) {
	actor := r.Context().Value(userKey).(AuthUser)
	// hashing many passwords takes a while, so allow this one request more time
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(3 * time.Minute))
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var req struct {
		Workers []importWorker `json:"workers"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	n := len(req.Workers)
	if n == 0 || n > 200 {
		writeErr(w, http.StatusBadRequest, "send between 1 and 200 workers at a time")
		return
	}
	for i := range req.Workers {
		wk := &req.Workers[i]
		wk.DisplayName = strings.TrimSpace(wk.DisplayName)
		if wk.DisplayName == "" || len(wk.DisplayName) > 100 {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("row %d: name is required (max 100 characters)", i+1))
			return
		}
		sk, msg := cleanSkills(wk.Skills)
		if msg != "" {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("row %d: %s", i+1, msg))
			return
		}
		wk.Skills = sk
		if wk.Capacity == 0 {
			wk.Capacity = 3
		}
		if wk.Capacity < 1 || wk.Capacity > 20 {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("row %d: capacity must be between 1 and 20", i+1))
			return
		}
	}

	// generate passwords and hash them 4 at a time
	pws := make([]string, n)
	hashes := make([][]byte, n)
	hashErr := make([]error, n)
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		pws[i] = randomPassword(12)
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			hashes[i], hashErr[i] = bcrypt.GenerateFromPassword([]byte(pws[i]), bcryptCost)
		}(i)
	}
	wg.Wait()
	for _, e := range hashErr {
		if e != nil {
			serverErr(w, "import hash", e)
			return
		}
	}

	ctx := r.Context()
	tx, err := a.db.Begin(ctx)
	if err != nil {
		serverErr(w, "import begin", err)
		return
	}
	defer tx.Rollback(ctx)

	// one import at a time, so two admins cannot get the same worker numbers
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727001)`); err != nil {
		serverErr(w, "import lock", err)
		return
	}
	var last int
	if err = tx.QueryRow(ctx,
		`SELECT COALESCE(MAX(SUBSTRING(worker_code FROM 5)::int), 0) FROM workers`).Scan(&last); err != nil {
		serverErr(w, "import next id", err)
		return
	}
	if last+n > 999 {
		writeErr(w, http.StatusConflict, fmt.Sprintf("only %d worker IDs left (the limit is WRK-999)", 999-last))
		return
	}

	creds := make([]importCred, 0, n)
	for i, wk := range req.Workers {
		code := fmt.Sprintf("WRK-%03d", last+1+i)
		var id string
		err = tx.QueryRow(ctx, `
INSERT INTO users (login_id, display_name, role, password_hash, must_change_password, created_by)
VALUES ($1, $2, 'worker', $3, TRUE, $4::uuid) RETURNING id::text`,
			code, wk.DisplayName, string(hashes[i]), actor.ID).Scan(&id)
		if err == nil {
			_, err = tx.Exec(ctx, `
INSERT INTO workers (user_id, worker_code, skills, capacity) VALUES ($1::uuid, $2, $3, $4)`,
				id, code, wk.Skills, wk.Capacity)
		}
		if err != nil {
			serverErr(w, "import insert", err)
			return
		}
		creds = append(creds, importCred{LoginID: code, DisplayName: wk.DisplayName, TempPassword: pws[i]})
	}
	if err = tx.Commit(ctx); err != nil {
		serverErr(w, "import commit", err)
		return
	}
	a.audit(ctx, &actor.ID, "workers_imported", fmt.Sprintf("%d workers, %s to %s", n, creds[0].LoginID, creds[n-1].LoginID))
	writeJSON(w, http.StatusCreated, map[string]any{"created": creds})
}

// ---------- change a worker's skills / capacity ----------

func (a *App) handleUpdateWorker(w http.ResponseWriter, r *http.Request) {
	actor := r.Context().Value(userKey).(AuthUser)
	code := strings.ToUpper(r.PathValue("code"))
	if !workerIDRe.MatchString(code) {
		writeErr(w, http.StatusBadRequest, "invalid worker id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Skills   *[]string `json:"skills"`
		Capacity *int      `json:"capacity"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	var skillsArg, capArg any
	if req.Skills != nil {
		sk, msg := cleanSkills(*req.Skills)
		if msg != "" {
			writeErr(w, http.StatusBadRequest, msg)
			return
		}
		skillsArg = sk
	}
	if req.Capacity != nil {
		if *req.Capacity < 1 || *req.Capacity > 20 {
			writeErr(w, http.StatusBadRequest, "capacity must be between 1 and 20")
			return
		}
		capArg = *req.Capacity
	}
	if skillsArg == nil && capArg == nil {
		writeErr(w, http.StatusBadRequest, "nothing to change")
		return
	}
	tag, err := a.db.Exec(r.Context(), `
UPDATE workers SET skills = COALESCE($2::text[], skills), capacity = COALESCE($3::int, capacity)
WHERE worker_code = $1`, code, skillsArg, capArg)
	if err != nil {
		serverErr(w, "update worker", err)
		return
	}
	if tag.RowsAffected() == 0 {
		writeErr(w, http.StatusNotFound, "worker not found")
		return
	}
	a.audit(r.Context(), &actor.ID, "worker_updated", code)
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

// ---------- task comments ----------

type commentView struct {
	ID        int64     `json:"id"`
	Author    string    `json:"author"`
	Role      string    `json:"role"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

// admins may use comments on any task; a worker only on tasks that were ever assigned to them
func (a *App) canUseComments(ctx context.Context, u AuthUser, taskID string) (bool, error) {
	if u.Role != "worker" {
		var exists bool
		err := a.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1::uuid)`, taskID).Scan(&exists)
		return exists, err
	}
	var ok bool
	err := a.db.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM task_assignments WHERE task_id=$1::uuid AND worker_id=$2::uuid)`,
		taskID, u.ID).Scan(&ok)
	return ok, err
}

func (a *App) handleListComments(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userKey).(AuthUser)
	id := r.PathValue("id")
	if !uuidRe.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	ok, err := a.canUseComments(r.Context(), u, id)
	if err != nil {
		serverErr(w, "comments access", err)
		return
	}
	if !ok {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	rows, err := a.db.Query(r.Context(), `
SELECT c.id, us.display_name, us.role, c.body, c.created_at
FROM task_comments c JOIN users us ON us.id = c.author_id
WHERE c.task_id = $1::uuid ORDER BY c.id LIMIT 500`, id)
	if err != nil {
		serverErr(w, "list comments", err)
		return
	}
	defer rows.Close()
	out := []commentView{}
	for rows.Next() {
		var c commentView
		if err := rows.Scan(&c.ID, &c.Author, &c.Role, &c.Body, &c.CreatedAt); err != nil {
			serverErr(w, "list comments scan", err)
			return
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		serverErr(w, "list comments rows", err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) handleAddComment(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userKey).(AuthUser)
	id := r.PathValue("id")
	if !uuidRe.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
	var req struct {
		Body string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	body := strings.TrimSpace(req.Body)
	if body == "" || len([]rune(body)) > 2000 {
		writeErr(w, http.StatusBadRequest, "comment must be 1 to 2000 characters")
		return
	}
	ok, err := a.canUseComments(r.Context(), u, id)
	if err != nil {
		serverErr(w, "comments access", err)
		return
	}
	if !ok {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if _, err = a.db.Exec(r.Context(),
		`INSERT INTO task_comments (task_id, author_id, body) VALUES ($1::uuid, $2::uuid, $3)`,
		id, u.ID, body); err != nil {
		serverErr(w, "add comment", err)
		return
	}
	a.audit(r.Context(), &u.ID, "task_comment", id)
	writeJSON(w, http.StatusCreated, map[string]string{"status": "added"})
}
