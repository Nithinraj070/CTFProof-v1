package exposure

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"
)

func TestMemberResponseRejectsForgeryAndMissingRows(t *testing.T) {
	valid := memberFrame{SourceID: 3, MemberID: 2, Status: RootScanned}
	cases := []struct {
		name string
		row  memberFrame
	}{
		{"foreign source", memberFrame{SourceID: 4, MemberID: 2, Status: RootScanned}},
		{"foreign member", memberFrame{SourceID: 3, MemberID: 3, Status: RootScanned}},
		{"invalid flags", memberFrame{SourceID: 3, MemberID: 2, Status: RootScanned, Redactions: 1 << 31}},
		{"invalid state", memberFrame{SourceID: 3, MemberID: 2, Status: RootExcluded}},
		{"unbounded hits", memberFrame{SourceID: 3, MemberID: 2, Status: RootScanned, Count: 65535}},
		{"missing hit record", memberFrame{SourceID: 3, MemberID: 2, Status: RootScanned, Count: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var frame bytes.Buffer
			if err := binary.Write(&frame, wireOrder, tc.row); err != nil {
				t.Fatal(err)
			}
			allowance, _ := NewContentAllowance(0, 32)
			if result, err := ReadMember(&frame, 3, 2, "a.zip", "d/b.txt", 5, &allowance); err == nil || result.Status != 0 {
				t.Fatal("forgery was accepted")
			}
		})
	}
	var frame bytes.Buffer
	valid.Count = 1
	_ = binary.Write(&frame, wireOrder, valid)
	_ = binary.Write(&frame, wireOrder, memberHit{Offset: 4, Match: textMatch{Line: 3, Column: 4, Rule: exactFlag}})
	allowance, _ := NewContentAllowance(0, 32)
	if _, err := ReadMember(&frame, 3, 2, "a.zip", "d/b.txt", 5, &allowance); err == nil {
		t.Fatal("impossible location was accepted")
	}
}

func TestMemberResponseOmittedPolicyMaskCannotDiscloseName(t *testing.T) {
	const canary = "TESTVALUE-DECLARED-NAME-5794"
	name := "solutions/" + canary + ".txt"
	text := []byte("ordinary content")
	policy := Policy{declaredFlags: []string{canary}}
	allowance, _ := NewContentAllowance(0, 32)
	plan := allowance.PlanMember(name, uint64(len(text)))
	var wire bytes.Buffer
	if err := policy.WriteMember(&wire, 3, 2, name, text, plan, &allowance); err != nil {
		t.Fatal(err)
	}
	var row memberFrame
	if err := binary.Read(bytes.NewReader(wire.Bytes()), wireOrder, &row); err != nil || row.Redactions == 0 {
		t.Fatal("fixture has no genuine policy redaction")
	}
	row.Redactions = 0
	var tampered bytes.Buffer
	if err := binary.Write(&tampered, wireOrder, row); err != nil {
		t.Fatal(err)
	}
	tampered.Write(wire.Bytes()[binary.Size(row):])
	allowance, _ = NewContentAllowance(0, 32)
	scan, err := ReadMember(&tampered, 3, 2, "a.zip", name, uint64(len(text)), &allowance)
	if err != nil || scan.Status != RootScanned || len(scan.Findings) != 1 || scan.Findings[0].Member != Redacted {
		t.Fatal("parent did not safely handle the otherwise valid frame")
	}
	encoded, err := json.Marshal(scan)
	if err != nil || bytes.Contains(encoded, []byte(canary)) {
		t.Fatal("tampered frame exposed the declared value")
	}
}
