package loglight

import (
	"context"
	"testing"

	"github.com/nizartuanku/loglight/core"
)

func TestCollect_UnreadableSourceIsAFinding(t *testing.T) {
	st := NewMemStore()
	if err := st.PutSource(SourceConfig{Name: "auth", Type: "file", Params: map[string]string{"path": "/nope"}}); err != nil {
		t.Fatal(err)
	}
	reason := "open /nope: no such file or directory"
	c := New(st, nil)
	c.Problem = func(string) string { return reason }
	got, err := c.Collect(context.Background(), core.Target{Canonical: "auth"})
	if err != nil || len(got) != 1 || got[0].Check != "ingest.source_down" || got[0].Severity != core.SeverityHigh {
		t.Fatalf("got %+v, %v", got, err)
	}
	if err := got[0].ValidateForIngest(); err != nil {
		t.Fatal(err)
	}
	reason = ""
	if got, _ = c.Collect(context.Background(), core.Target{Canonical: "auth"}); len(got) != 0 {
		t.Fatalf("a readable source must not keep the finding: %+v", got)
	}
}
