package cloud

import (
	"context"
	"errors"
	"testing"
	"time"
)

// DeepSeek 代码评审 #1: expired state must actually be swept.
func TestReviewSweepRuns(t *testing.T) {
	a := &Auth{}
	a.init()
	now := a.Now()
	a.mu.Lock()
	a.flows["f"] = &flow{id: "f", expires: now.Add(-time.Minute)}
	a.enrolls["e"] = &enrollment{expires: now.Add(-time.Minute)}
	a.ipHits["1.2.3.4"] = []time.Time{now.Add(-2 * time.Hour)}
	a.mu.Unlock()
	a.mu.Lock()
	a.maybeSweep(now.Add(2 * time.Second))
	_, f := a.flows["f"]
	_, e := a.enrolls["e"]
	_, ip := a.ipHits["1.2.3.4"]
	a.mu.Unlock()
	if f || e || ip {
		t.Fatalf("not swept: flow %v enroll %v ip %v", f, e, ip)
	}
}

// #2: the start guard counts from Start (process start), not the first request.
func TestReviewGuardFromStart(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	a := &Auth{StartGuard: time.Minute, Now: func() time.Time { return clock }}
	a.Start()
	clock = clock.Add(2 * time.Minute)
	if a.starting(clock) {
		t.Fatal("guard still on two minutes after start")
	}
}

// #3: unsigned finish/claim endpoints verify ECDSA; they must be rate limited per IP.
func TestReviewVerifyLimited(t *testing.T) {
	a := &Auth{}
	a.init()
	limited := false
	for i := 0; i < 1000; i++ {
		if !a.VerifyAllowed("9.9.9.9") {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("1000 signature checks from one IP not limited")
	}
}

type failSender struct{}

func (failSender) Send(context.Context, string, string) error { return errors.New("smtp down") }

// #4: a failed send does not use up the identity's quota.
func TestReviewFailedSendKeepsQuota(t *testing.T) {
	a := &Auth{Store: openStore(t, "cn"), Node: "cn", ClusterKey: testCluster, Codes: map[string]CodeSender{"email": failSender{}}}
	if _, err := a.StartCode(context.Background(), "email", "x@example.com", "1.1.1.1", nil); err == nil {
		t.Fatal("send failure not reported")
	}
	a.Codes["email"] = nopSender{}
	if _, err := a.StartCode(context.Background(), "email", "x@example.com", "1.1.1.1", nil); err != nil {
		t.Fatalf("retry after failed send: %v", err)
	}
}

type nopSender struct{}

func (nopSender) Send(context.Context, string, string) error { return nil }

func (failSender) Kind() string { return "email" }
func (nopSender) Kind() string  { return "email" }
