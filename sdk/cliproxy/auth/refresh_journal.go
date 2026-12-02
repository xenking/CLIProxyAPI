package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/oauthrefresh"
	log "github.com/sirupsen/logrus"
)

type refreshPhase string

const (
	refreshIntent    refreshPhase = "intent"
	refreshUncertain refreshPhase = "uncertain"
	refreshCommitted refreshPhase = "committed"
)

type refreshJournal struct {
	Credential string       `json:"credential_sha256"`
	Before     []string     `json:"refresh_generation_sha256"`
	Retired    []string     `json:"retired_generation_sha256,omitempty"`
	After      []string     `json:"committed_generation_sha256,omitempty"`
	Phase      refreshPhase `json:"state"`
	StartedAt  time.Time    `json:"started_at"`
	UpdatedAt  time.Time    `json:"updated_at"`
}

var journalLocks sync.Map
var activeRefreshJournals sync.Map

func lockJournal(path string) func() {
	v, _ := journalLocks.LoadOrStore(path, new(sync.Mutex))
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

type refreshJournalKey struct{}

type refreshTransaction struct {
	path    string
	record  refreshJournal
	attempt *oauthrefresh.Attempt
	saved   bool
}

func refreshGenerations(a *Auth) []string {
	if a == nil {
		return nil
	}
	tokens := []string{authRefreshToken(a)}
	if IsCodexAuthRecord(a) {
		tokens = append(tokens, authSIWCTokenField(a, "refresh_token"))
	}
	if strings.EqualFold(a.Provider, "meta") {
		tokens = append(tokens, authMetadataString(a, "dca_token"))
	}
	var generations []string
	for _, token := range tokens {
		if token != "" {
			generations = append(generations, oauthrefresh.Digest(token))
		}
	}
	slices.Sort(generations)
	return slices.Compact(generations)
}

func refreshJournalIdentity(a *Auth) string {
	return oauthrefresh.Digest(strings.ToLower(a.Provider) + "\x00" + a.ID)
}

// UsesRefreshJournal reports whether the manager owns a local durable journal.
func (m *Manager) UsesRefreshJournal() bool { return m.refreshJournalDir() != "" }

func (m *Manager) refreshJournalDir() string {
	m.mu.RLock()
	store, _ := m.store.(interface{ RefreshJournalDir() string })
	m.mu.RUnlock()
	if store == nil {
		return ""
	}
	return store.RefreshJournalDir()
}

func journalPath(dir string, a *Auth) string {
	return filepath.Join(dir, ".refresh-"+refreshJournalIdentity(a)+".journal")
}

func readRefreshJournal(path, identity string) (refreshJournal, error) {
	var record refreshJournal
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return record, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &record)
	}
	if err != nil || record.Credential != identity || len(record.Before) == 0 ||
		(record.Phase != refreshIntent && record.Phase != refreshUncertain && record.Phase != refreshCommitted) {
		return refreshJournal{}, errors.New("invalid or unreadable OAuth refresh journal")
	}
	return record, nil
}

func (r refreshJournal) blocks(generations []string) bool {
	if r.Phase == refreshIntent || r.Phase == refreshUncertain {
		return true
	}
	for _, digest := range generations {
		if slices.Contains(r.Retired, digest) || (slices.Contains(r.Before, digest) && !slices.Contains(r.After, digest)) {
			return true
		}
	}
	return false
}

func checkRefreshJournal(dir string, a *Auth) bool {
	generations := refreshGenerations(a)
	if dir == "" || len(generations) == 0 || IsConfigAPIKeyAuth(a) || IsPluginVirtualAuth(a) {
		return false
	}
	path := journalPath(dir, a)
	if _, active := activeRefreshJournals.Load(path); active {
		return false
	}
	r, err := readRefreshJournal(path, refreshJournalIdentity(a))
	return err != nil || r.blocks(generations)
}

func recoverRefreshJournal(dir string, a *Auth) bool {
	if !checkRefreshJournal(dir, a) {
		return false
	}
	path := journalPath(dir, a)
	unlock := lockJournal(path)
	defer unlock()
	if _, active := activeRefreshJournals.Load(path); active {
		return false
	}
	if r, err := readRefreshJournal(path, refreshJournalIdentity(a)); err == nil && r.Phase == refreshIntent {
		r.Phase, r.UpdatedAt = refreshUncertain, time.Now().UTC()
		if err := oauthrefresh.Replace(path, r); err != nil {
			log.WithError(err).Warn("could not mark recovered refresh intent uncertain")
		}
	}
	return true
}

const refreshUncertainCode = "oauth_refresh_uncertain"

// RefreshJournalError describes a credential that must be reauthenticated.
func RefreshJournalError(a *Auth) error {
	if a != nil && a.LastError != nil && a.LastError.Code == refreshUncertainCode {
		return oauthrefresh.ErrRelogin
	}
	return nil
}

func markRefreshUncertain(a *Auth) {
	a.Unavailable = true
	a.Status = StatusError
	a.StatusMessage = oauthrefresh.ErrRelogin.Error()
	a.LastError = &Error{Code: refreshUncertainCode, Message: a.StatusMessage, HTTPStatus: http.StatusUnauthorized}
	a.NextRefreshAfter = time.Time{}
	a.NextRetryAfter = time.Time{}
}

func (m *Manager) publishRefreshUncertain(base *Auth) {
	m.mu.Lock()
	current := m.auths[base.ID]
	if current == nil || !slices.Equal(refreshGenerations(base), refreshGenerations(current)) {
		m.mu.Unlock()
		return
	}
	markRefreshUncertain(current)
	current.Generation++
	if m.scheduler != nil {
		m.scheduler.upsertAuth(current.Clone())
	}
	m.mu.Unlock()
	m.queueRefreshUnschedule(base.ID)
	log.WithField("provider", base.Provider).Warn(oauthrefresh.ErrRelogin)
}

func (m *Manager) beginRefreshTransaction(ctx context.Context, a *Auth) (context.Context, *refreshTransaction, error) {
	dir := m.refreshJournalDir()
	generations := refreshGenerations(a)
	if dir == "" || len(generations) == 0 || IsConfigAPIKeyAuth(a) || IsPluginVirtualAuth(a) {
		return ctx, nil, nil
	}
	path := journalPath(dir, a)
	identity := refreshJournalIdentity(a)
	unlock := lockJournal(path)
	defer unlock()
	prior, err := readRefreshJournal(path, identity)
	if err != nil || prior.blocks(generations) {
		if err == nil && prior.Phase == refreshIntent {
			prior.Phase = refreshUncertain
			prior.UpdatedAt = time.Now().UTC()
			if errWrite := oauthrefresh.Replace(path, prior); errWrite != nil {
				log.WithError(errWrite).Warn("could not mark recovered refresh intent uncertain")
			}
		}
		m.publishRefreshUncertain(a)
		return ctx, nil, oauthrefresh.ErrRelogin
	}
	now := time.Now().UTC()
	tx := &refreshTransaction{path: path, record: refreshJournal{
		Credential: identity, Before: generations, Retired: prior.Retired, Phase: refreshIntent, StartedAt: now, UpdatedAt: now,
	}}
	activeRefreshJournals.Store(path, struct{}{})
	if err := oauthrefresh.Replace(path, tx.record); err != nil {
		activeRefreshJournals.Delete(path)
		return ctx, nil, fmt.Errorf("cannot durably begin OAuth refresh: %w", err)
	}
	ctx, tx.attempt = oauthrefresh.WithAttempt(ctx)
	return context.WithValue(WithoutSkipPersist(ctx), refreshJournalKey{}, tx), tx, nil
}

func (tx *refreshTransaction) release() { activeRefreshJournals.Delete(tx.path) }

func refreshTransactionFrom(ctx context.Context) *refreshTransaction {
	if ctx == nil {
		return nil
	}
	tx, _ := ctx.Value(refreshJournalKey{}).(*refreshTransaction)
	return tx
}

func (tx *refreshTransaction) write(phase refreshPhase, after []string) error {
	unlock := lockJournal(tx.path)
	defer unlock()
	if err := tx.validate(); err != nil {
		return err
	}
	r := tx.record
	r.Phase, r.After, r.UpdatedAt = phase, after, time.Now().UTC()
	if phase == refreshCommitted {
		for _, digest := range r.Before {
			if !slices.Contains(after, digest) && !slices.Contains(r.Retired, digest) {
				r.Retired = append(r.Retired, digest)
			}
		}
	}
	return oauthrefresh.Replace(tx.path, r)
}

// CommitRefreshSave must finish and sync the actual credential before the journal is sealed;
// the manager does not publish the new credential until both steps succeed.
func CommitRefreshSave(ctx context.Context, path string, a *Auth) error {
	tx := refreshTransactionFrom(ctx)
	if tx == nil {
		return nil
	}
	if path == "" {
		return errors.New("OAuth refresh did not persist a credential file")
	}
	if err := oauthrefresh.SyncFile(path); err != nil {
		return err
	}
	if err := oauthrefresh.SyncDir(filepath.Dir(path)); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var metadata map[string]any
	if err := json.Unmarshal(data, &metadata); err != nil {
		return err
	}
	diskGenerations := refreshGenerations(&Auth{Provider: a.Provider, Metadata: metadata})
	if !slices.Equal(diskGenerations, refreshGenerations(a)) {
		return errors.New("persisted OAuth refresh generation did not match the refresh result")
	}
	if err := tx.write(refreshCommitted, diskGenerations); err != nil {
		return err
	}
	tx.saved = true
	return nil
}

func (tx *refreshTransaction) validate() error {
	r, err := readRefreshJournal(tx.path, tx.record.Credential)
	if err != nil || r.Phase != refreshIntent || !r.StartedAt.Equal(tx.record.StartedAt) {
		return errors.New("OAuth refresh journal intent was superseded")
	}
	return nil
}

// ValidateRefreshSave checks ownership immediately before the file store writes.
func ValidateRefreshSave(ctx context.Context) error {
	if tx := refreshTransactionFrom(ctx); tx != nil {
		return tx.validate()
	}
	return nil
}

// CompleteRefreshLogin is called only by the file store for an explicit OAuth login.
// A file edit or a restored old backup is not a successful login.
func CompleteRefreshLogin(dir, path string, a *Auth) error {
	if dir == "" || a == nil {
		return nil
	}
	identity := refreshJournalIdentity(a)
	jp := journalPath(dir, a)
	unlock := lockJournal(jp)
	defer unlock()
	r, err := readRefreshJournal(jp, identity)
	if err != nil {
		return err
	}
	if r.Phase != refreshUncertain && r.Phase != refreshIntent {
		return nil
	}
	var metadata map[string]any
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return err
	}
	actual := &Auth{Provider: a.Provider, Metadata: metadata}
	generation := refreshGenerations(actual)
	if len(generation) == 0 {
		return oauthrefresh.ErrRelogin
	}
	for _, digest := range generation {
		if slices.Contains(r.Before, digest) || slices.Contains(r.Retired, digest) {
			return oauthrefresh.ErrRelogin
		}
	}
	if err := oauthrefresh.SyncFile(path); err != nil {
		return err
	}
	if err := oauthrefresh.SyncDir(filepath.Dir(path)); err != nil {
		return err
	}
	r.Retired = append(r.Retired, r.Before...)
	slices.Sort(r.Retired)
	r.Retired = slices.Compact(r.Retired)
	r.Phase, r.After, r.UpdatedAt = refreshCommitted, generation, time.Now().UTC()
	return oauthrefresh.Replace(jp, r)
}

func (m *Manager) failRefreshTransaction(tx *refreshTransaction, a *Auth, uncertain bool, cause error) error {
	if !uncertain {
		if err := tx.write(refreshCommitted, tx.record.Before); err == nil {
			return cause
		}
	}
	if err := tx.write(refreshUncertain, nil); err != nil {
		// Intent is already durable and blocks the same generation after a crash.
		log.WithError(err).Warn("could not mark OAuth refresh uncertain")
	}
	m.publishRefreshUncertain(a)
	return oauthrefresh.ErrRelogin
}
