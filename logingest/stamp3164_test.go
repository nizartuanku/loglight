package logingest

import (
	"testing"
	"time"
)

func TestSyslog3164_LocalZone(t *testing.T) {
	want := time.Date(2026, 12, 29, 5, 54, 22, 0, time.UTC)
	for _, tc := range []struct {
		zone   string
		offset int
		stamp  string
	}{
		{"UTC", 0, "Dec 29 05:54:22"},
		{"WIB", 7 * 3600, "Dec 29 12:54:22"},
		{"EST", -5 * 3600, "Dec 29 00:54:22"},
	} {
		now := want.Add(2 * time.Second).In(time.FixedZone(tc.zone, tc.offset))
		old := ParseSyslog("<130>"+tc.stamp+" host decoy[1]: x", now)
		if !old.Timestamp.Equal(want) {
			t.Errorf("%s: RFC3164 = %v, want %v", tc.zone, old.Timestamp.UTC(), want)
		}
		// The same instant in RFC5424 must land on the same moment.
		cur := ParseSyslog("<130>1 "+want.In(now.Location()).Format(time.RFC3339)+" host decoy 1 - - x", now)
		if !cur.Timestamp.Equal(old.Timestamp) {
			t.Errorf("%s: RFC5424 %v and RFC3164 %v disagree", tc.zone, cur.Timestamp.UTC(), old.Timestamp.UTC())
		}
	}
}

func TestSyslog3164_YearRollover(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 5, 0, time.UTC)
	if got := ParseSyslog("<13>Dec 31 23:59:58 host app: x", now).Timestamp; got.Year() != 2026 {
		t.Errorf("a December line received in January = %v, want 2026", got)
	}
	now = time.Date(2026, 12, 31, 23, 59, 58, 0, time.UTC)
	if got := ParseSyslog("<13>Jan  1 00:00:03 host app: x", now).Timestamp; got.Year() != 2027 {
		t.Errorf("a January line received in December = %v, want 2027", got)
	}
}
