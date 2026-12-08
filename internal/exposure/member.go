package exposure

import (
	"encoding/binary"
	"io"
	"strings"

	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/report"
)

// ContentAllowance comes from the verified release scan and is carried across
// ZIPs. Both sides debit actual verified text sizes and emitted findings.
type ContentAllowance struct {
	Text     Budget
	Findings int
}

func (r RootScan) ContentAllowance() ContentAllowance {
	return ContentAllowance{Text: Budget{used: r.textBytes}, Findings: maxRootFindings - len(r.findings)}
}

func NewContentAllowance(textUsed uint64, findings int) (ContentAllowance, bool) {
	if textUsed > limits.MaxTextBytes || findings < 0 || findings > maxRootFindings {
		return ContentAllowance{}, false
	}
	return ContentAllowance{Text: Budget{used: textUsed}, Findings: findings}, true
}

type MemberPlan struct {
	status RootStatus
	paths  int
}

func (a *ContentAllowance) PlanMember(name string, size uint64) MemberPlan {
	paths := pathFindingCount(name)
	if paths > a.Findings {
		return MemberPlan{status: RootIncomplete}
	}
	a.Findings -= paths
	if !isSupportedText(name) {
		return MemberPlan{status: RootUnsupported, paths: paths}
	}
	if !a.Text.TryReserve(size) {
		return MemberPlan{status: RootIncomplete, paths: paths}
	}
	return MemberPlan{status: RootScanned, paths: paths}
}

func (p MemberPlan) NeedsText() bool { return p.status == RootScanned }

type memberFrame struct {
	SourceID   uint32
	MemberID   uint32
	Redactions uint32
	Count      uint16
	Status     RootStatus
}

type memberHit struct {
	Offset uint32
	Match  textMatch
}

// WriteMember sends fixed records only. The parent supplies both IDs and
// retains its own copy of the validated layout metadata, never member text.
func (p Policy) WriteMember(w io.Writer, sourceID, memberID uint32, name string, text []byte, plan MemberPlan, allowance *ContentAllowance) error {
	row := memberFrame{SourceID: sourceID, MemberID: memberID, Redactions: pathRedactions(name, p), Status: plan.status}
	var found []memberHit
	if plan.NeedsText() {
		hits, status := scanText(text, p, allowance.Findings)
		matches, err := locateMatches(text, hits)
		if err != nil {
			return ErrInvalidPolicy
		}
		found = make([]memberHit, len(matches))
		for i, match := range matches {
			found[i] = memberHit{Offset: hits[i].Offset, Match: match}
		}
		switch status {
		case textInvalid:
			row.Status = RootFailed
		case textFindingLimit:
			row.Status = RootIncomplete
		case textUnsupported:
			row.Status = RootUnsupported
		}
	}
	row.Count = uint16(len(found))
	allowance.Findings -= len(found)
	if err := binary.Write(w, wireOrder, row); err != nil {
		return err
	}
	return binary.Write(w, wireOrder, found)
}

type MemberScan struct {
	Status   RootStatus
	Findings []report.ExposureFinding
}

func ReadMember(r io.Reader, sourceID, memberID uint32, archiveLocation, name string, size uint64, allowance *ContentAllowance) (MemberScan, error) {
	plan := allowance.PlanMember(name, size)
	var row memberFrame
	if binary.Read(r, wireOrder, &row) != nil || row.SourceID != sourceID || row.MemberID != memberID ||
		row.Redactions>>uint(strings.Count(name, "/")+1) != 0 || int(row.Count) > allowance.Findings {
		return MemberScan{}, ErrInvalidPolicy
	}
	if !plan.NeedsText() {
		if row.Status != plan.status || row.Count != 0 {
			return MemberScan{}, ErrInvalidPolicy
		}
	} else {
		switch row.Status {
		case RootScanned, RootUnsupported:
		case RootFailed:
			if row.Count != 0 {
				return MemberScan{}, ErrInvalidPolicy
			}
		case RootIncomplete:
			if int(row.Count) != allowance.Findings {
				return MemberScan{}, ErrInvalidPolicy
			}
		default:
			return MemberScan{}, ErrInvalidPolicy
		}
	}
	hits := make([]memberHit, row.Count)
	if binary.Read(r, wireOrder, hits) != nil {
		return MemberScan{}, ErrInvalidPolicy
	}
	result := MemberScan{Status: row.Status}
	if plan.paths != 0 {
		result.Findings = appendPathFindings(result.Findings, name, archiveLocation)
	}
	for i, hit := range hits {
		m := hit.Match
		if m.Rule < exactFlag || m.Rule > databaseURI || m.Line == 0 || m.Column == 0 ||
			uint64(hit.Offset) >= size || uint64(m.Line)+uint64(m.Column)-2 > uint64(hit.Offset) ||
			m.Line == 1 && uint64(hit.Offset) > 4*uint64(m.Column-1) {
			return MemberScan{}, ErrInvalidPolicy
		}
		if i > 0 && !orderedMemberHit(hits[i-1], hit) {
			return MemberScan{}, ErrInvalidPolicy
		}
		result.Findings = append(result.Findings, findingAt(archiveLocation, m))
	}
	for i := range result.Findings {
		// The parent can validate the bitmap's bounds but cannot prove that
		// it covers every policy-derived literal. Use the fixed fallback
		// even for a well-formed frame whose worker omitted a required bit.
		result.Findings[i].Member = Redacted
	}
	allowance.Findings -= len(hits)
	return result, nil
}

// The parent checks offsets and monotonicity. The worker owns the decoded
// text and computes exact line and column there.
func orderedMemberHit(previous, current memberHit) bool {
	p, c := previous.Match, current.Match
	if current.Offset < previous.Offset || c.Line < p.Line {
		return false
	}
	if current.Offset == previous.Offset {
		return c.Line == p.Line && c.Column == p.Column && c.Rule > p.Rule
	}
	delta := uint64(current.Offset - previous.Offset)
	if c.Line > p.Line {
		return delta >= uint64(c.Line-p.Line)+uint64(c.Column-1)
	}
	if c.Column <= p.Column {
		return false
	}
	columns := uint64(c.Column - p.Column)
	return delta >= columns && delta <= 4*columns
}
