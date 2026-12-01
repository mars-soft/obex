package inventory

import (
	"testing"
	"time"
)

func TestReplaceAllPrunesStaleAssetsAndPreservesRotationTimestamp(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rot := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	_, err = s.UpsertAssets([]Asset{
		{ID: "keep-1", Name: "Key 1", LastRotatedAt: &rot},
		{ID: "stale-2", Name: "Old Ghost"},
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := s.ReplaceAll([]Asset{
		{ID: "keep-1", Name: "Key 1 updated"},
		{ID: "new-3", Name: "Key 3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Assets) != 2 {
		t.Fatalf("expected 2 assets after ReplaceAll pruning, got %d", len(snap.Assets))
	}
	for _, a := range snap.Assets {
		if a.ID == "stale-2" {
			t.Fatalf("stale asset was not pruned")
		}
		if a.ID == "keep-1" && (a.LastRotatedAt == nil || !a.LastRotatedAt.Equal(rot)) {
			t.Fatalf("expected LastRotatedAt preserved on keep-1, got %v", a.LastRotatedAt)
		}
	}

	if _, err := s.ReplaceAll([]Asset{{ID: "new-3", Name: "Key 3"}}); err != nil {
		t.Fatal(err)
	}
	reappeared, err := s.ReplaceAll([]Asset{{ID: "keep-1", Name: "Key 1 back"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(reappeared.Assets) != 1 || reappeared.Assets[0].LastRotatedAt == nil || !reappeared.Assets[0].LastRotatedAt.Equal(rot) {
		t.Fatalf("expected LastRotatedAt restored after transient disappearance, got %+v", reappeared.Assets)
	}
}
