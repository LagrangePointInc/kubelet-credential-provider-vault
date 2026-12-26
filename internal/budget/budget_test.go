package budget_test

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/budget"
)

// Each phase, begun as late as it may and as slow as it may be, leaves its
// reserve before its limit. A changed constant that breaks this fails here,
// before any clock runs.
func TestTable(t *testing.T) {
	t.Parallel()
	limits := []time.Duration{budget.Begin, budget.Decide, budget.Answer, budget.End, budget.Log, budget.Exit, budget.Promise}
	if len(budget.Table) != len(limits) {
		t.Fatalf("%d rows, want %d", len(budget.Table), len(limits))
	}
	begins := time.Duration(0)
	for i, p := range budget.Table {
		if p.Until != limits[i] || p.Until <= begins {
			t.Errorf("%s: the limit is %v, after %v", p.Name, p.Until, begins)
		}
		if i > 0 && p.Reserve <= 0 {
			t.Errorf("%s: no reserve", p.Name)
		}
		if over := begins + p.Waits + p.Reserve; over > p.Until {
			t.Errorf("%s: begun at %v it needs until %v, and its limit is %v", p.Name, begins, over, p.Until)
		}
		begins = p.Until
	}
	if waits := budget.Table[1].Waits; waits < 3*budget.Call {
		t.Errorf("three calls that decide need %v, the table gives them %v", 3*budget.Call, waits)
	}
	if 2*budget.Connect > budget.Call {
		t.Errorf("a connection and a handshake at their slowest do not fit into a call")
	}
	if kubelet := time.Minute; 2*budget.Promise > kubelet || budget.Promise != 30*time.Second {
		t.Errorf("the promise is %v, want the 30 seconds that README.md gives, half of the kubelet's %v", budget.Promise, kubelet)
	}
}

// A wait has its own length, and what is left of its phase if that is less.
func TestWithin(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		time.Sleep(2 * time.Second)
		for limit, want := range map[time.Duration]time.Duration{9 * time.Second: 5 * time.Second, 5 * time.Second: 5 * time.Second, 4 * time.Second: 4 * time.Second, time.Second: time.Second} {
			if got := budget.Within(start, limit, 3*time.Second).Sub(start); got != want {
				t.Errorf("a limit of %v: until %v, want %v", limit, got, want)
			}
		}
	})
}

// README.md says the same.
func TestReadme(t *testing.T) {
	t.Parallel()
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, time0, _ := strings.Cut(string(readme), "\n## Time\n")
	time0, _, _ = strings.Cut(time0, "\n## ")
	var says []string
	for _, line := range strings.Split(time0, "\n") {
		if cell, _, ok := strings.Cut(strings.TrimPrefix(line, "| "), " |"); ok && strings.HasPrefix(line, "| ") {
			if _, err := strconv.Atoi(cell); err == nil {
				says = append(says, cell)
			}
		}
	}
	var want []string
	for _, p := range budget.Table {
		want = append(want, strconv.FormatFloat(p.Until.Seconds(), 'f', -1, 64))
	}
	if strings.Join(says, " ") != strings.Join(want, " ") {
		t.Errorf("README.md has the seconds %q, the table %q", says, want)
	}
}
