package history

import (
	"strconv"
	"strings"
	"testing"
)

func domains(entries []Entry) string {
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Domain)
	}
	return strings.Join(names, " ")
}

func TestDisabledRecordsNothing(t *testing.T) {
	history := New(false, 10)
	history.Record(Entry{Domain: "secret.example"})
	if got := history.Newest(10); len(got) != 0 {
		t.Errorf("recorded %v", got)
	}
}

func TestRingKeepsNewest(t *testing.T) {
	history := New(true, 3)
	for index := range 5 {
		history.Record(Entry{Domain: strconv.Itoa(index)})
		if index == 1 && domains(history.Newest(10)) != "1 0" {
			t.Errorf("partial ring = %s", domains(history.Newest(10)))
		}
	}
	if got := domains(history.Newest(10)); got != "4 3 2" {
		t.Errorf("newest = %s", got)
	}
	if got := domains(history.Newest(2)); got != "4 3" {
		t.Errorf("newest 2 = %s", got)
	}
}

func TestTurningOffErases(t *testing.T) {
	history := New(true, 3)
	for range 4 {
		history.Record(Entry{Domain: "a"})
	}
	history.SetEnabled(false)
	history.SetEnabled(true)
	if len(history.Newest(10)) != 0 || !history.Enabled() {
		t.Error("entries survived being turned off")
	}
	history.Record(Entry{Domain: "b"})
	if got := domains(history.Newest(10)); got != "b" {
		t.Errorf("after turning on = %s", got)
	}
}
