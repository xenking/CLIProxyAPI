package auth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/oauthrefresh"
)

type journalTestStore struct {
	Store
	dir  string
	auth *Auth
}

func (s *journalTestStore) RefreshJournalDir() string { return s.dir }
func (s *journalTestStore) List(_ context.Context) ([]*Auth, error) {
	return []*Auth{s.auth.Clone()}, nil
}

func TestRefreshJournalCrashPoints(t *testing.T) {
	for _, tc := range []struct {
		name      string
		begin     bool
		saved     bool
		committed bool
		blocked   bool
	}{
		{"before intent", false, false, false, false},
		{"after intent before send", true, false, false, true},
		{"after provider committed before local save", true, false, false, true},
		{"after durable credential before journal seal", true, true, false, true},
		{"after journal seal", true, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := &Auth{ID: "fixture.json", Provider: "claude", Metadata: map[string]any{"refresh_token": "fixture-old"}}
			current := before.Clone()
			dir := t.TempDir()
			s := &journalTestStore{dir: dir, auth: current}
			m := NewManager(s, nil, nil)
			path := filepath.Join(dir, before.ID)
			var ctx context.Context
			var tx *refreshTransaction
			if tc.begin {
				var err error
				ctx, tx, err = m.beginRefreshTransaction(t.Context(), before)
				if err != nil {
					t.Fatal(err)
				}
				r, err := readRefreshJournal(journalPath(dir, before), refreshJournalIdentity(before))
				if err != nil || r.Phase != refreshIntent {
					t.Fatalf("intent = %#v, %v", r, err)
				}
			}
			if tc.saved {
				current.Metadata["refresh_token"] = "fixture-next"
			}
			if err := oauthrefresh.Replace(path, current.Metadata); err != nil {
				t.Fatal(err)
			}
			if tc.committed {
				if err := CommitRefreshSave(ctx, path, current); err != nil {
					t.Fatal(err)
				}
			}
			if tx != nil {
				tx.release()
			}
			restarted := NewManager(s, nil, nil)
			if err := restarted.Load(t.Context()); err != nil {
				t.Fatal(err)
			}
			got, _ := restarted.GetByID(before.ID)
			if (RefreshJournalError(got) != nil) != tc.blocked {
				t.Fatalf("restart status=%q, blocked want %v", got.StatusMessage, tc.blocked)
			}
			if tc.blocked {
				r, err := readRefreshJournal(journalPath(dir, before), refreshJournalIdentity(before))
				if err != nil || r.Phase != refreshUncertain {
					t.Fatalf("restart journal=%#v, %v", r, err)
				}
				if _, _, err := restarted.beginRefreshTransaction(t.Context(), got); !errors.Is(err, oauthrefresh.ErrRelogin) {
					t.Fatalf("refresh after crash: %v", err)
				}
				if err := CompleteRefreshLogin(dir, path, before); tc.saved && err != nil {
					t.Fatal(err)
				} else if !tc.saved && !errors.Is(err, oauthrefresh.ErrRelogin) {
					t.Fatalf("old token accepted: %v", err)
				}
				if !tc.saved {
					got.Metadata["refresh_token"] = "fixture-login"
					if err := oauthrefresh.Replace(path, got.Metadata); err != nil {
						t.Fatal(err)
					}
					if !checkRefreshJournal(dir, got) {
						t.Fatal("unproven file edit cleared uncertainty")
					}
					if err := CompleteRefreshLogin(dir, path, got); err != nil {
						t.Fatal(err)
					}
				}
				if !checkRefreshJournal(dir, before) {
					t.Fatal("restored stale credential permitted")
				}
				current.Metadata["refresh_token"] = "fixture-next"
				if !tc.saved {
					current.Metadata["refresh_token"] = "fixture-login"
				}
				if checkRefreshJournal(dir, current) {
					t.Fatal("new login did not clear journal")
				}
			}
		})
	}
}

func TestRefreshJournalRejectsBrokenJournal(t *testing.T) {
	a := &Auth{ID: "fixture.json", Provider: "claude", Metadata: map[string]any{"refresh_token": "test"}}
	dir := t.TempDir()
	if err := os.WriteFile(journalPath(dir, a), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	m := NewManager(&journalTestStore{dir: dir, auth: a}, nil, nil)
	if err := m.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, _ := m.GetByID(a.ID)
	if !errors.Is(RefreshJournalError(got), oauthrefresh.ErrRelogin) {
		t.Fatalf("account allowed with malformed journal: %#v", got)
	}
}
