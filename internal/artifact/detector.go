package artifact

import (
	"bytes"
	"context"
	"io"
	"strconv"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

const (
	MaxStreamBytes     uint64 = 16 << 20
	MaxRuleCount              = 64
	MaxRuleBytes              = 1024
	MaxRuleSetBytes           = 64 << 10
	MaxFormatBodyBytes        = 4096
	ScanChunkBytes            = 32 << 10
)

type LiteralFormat struct {
	ID           string
	Prefix       string
	Suffix       string
	MaxBodyBytes uint32
}

type Rules struct {
	exact   []string
	formats []LiteralFormat
	maxSpan int
}

// String and GoString keep owner-supplied flag material out of diagnostics.
func (Rules) String() string   { return "artifact.Rules<redacted>" }
func (Rules) GoString() string { return "artifact.Rules<redacted>" }

func NewRules(exact []string, formats []LiteralFormat) (Rules, error) {
	if len(exact)+len(formats) > MaxRuleCount {
		return Rules{}, ErrInvalid
	}
	rules := Rules{exact: append([]string(nil), exact...), formats: append([]LiteralFormat(nil), formats...), maxSpan: 1}
	var total int
	for _, flag := range rules.exact {
		if flag == "" || len(flag) > MaxRuleBytes || !utf8.ValidString(flag) {
			return Rules{}, ErrInvalid
		}
		total += len(flag)
		if len(flag) > rules.maxSpan {
			rules.maxSpan = len(flag)
		}
	}
	for _, format := range rules.formats {
		if !safeID.MatchString(format.ID) || format.Prefix == "" || format.Suffix == "" ||
			len(format.Prefix) > MaxRuleBytes || len(format.Suffix) > MaxRuleBytes ||
			!utf8.ValidString(format.Prefix) || !utf8.ValidString(format.Suffix) ||
			format.MaxBodyBytes == 0 || format.MaxBodyBytes > MaxFormatBodyBytes {
			return Rules{}, ErrInvalid
		}
		total += len(format.Prefix) + len(format.Suffix)
		span := len(format.Prefix) + int(format.MaxBodyBytes) + len(format.Suffix)
		if span > rules.maxSpan {
			rules.maxSpan = span
		}
	}
	if total > MaxRuleSetBytes {
		return Rules{}, ErrBudget
	}
	return rules, nil
}

func (r Rules) Valid() bool {
	compiled, err := NewRules(r.exact, r.formats)
	return err == nil && compiled.maxSpan == r.maxSpan
}

type BudgetLimits struct {
	InputBytes    uint64
	OutputBytes   uint64
	Items         uint64
	Findings      uint64
	ResponseBytes uint64
}

// Budget is parent-owned aggregate accounting and can only move forward.
type Budget struct {
	mu       sync.Mutex
	max      BudgetLimits
	input    uint64
	output   uint64
	items    uint64
	findings uint64
	response uint64
}

func NewBudget(max BudgetLimits) (*Budget, error) {
	if max.InputBytes == 0 || max.OutputBytes == 0 || max.Items == 0 || max.Findings == 0 || max.ResponseBytes == 0 ||
		max.InputBytes > MaxSourceBytes || max.OutputBytes > MaxStreamBytes || max.Items > MaxWorkerItems || max.ResponseBytes > MaxResponseBytes || max.Findings > MaxFindings {
		return nil, ErrInvalid
	}
	return &Budget{max: max}, nil
}

const (
	MaxSourceBytes uint64 = 64 << 20
)

type Usage struct{ InputBytes, OutputBytes, Items, Findings, ResponseBytes uint64 }

func (b *Budget) Usage() Usage {
	if b == nil {
		return Usage{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return Usage{b.input, b.output, b.items, b.findings, b.response}
}

func (b *Budget) reserve(field *uint64, maximum, amount uint64) error {
	if b == nil {
		return ErrBudget
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if *field > maximum || amount > maximum-*field {
		return ErrBudget
	}
	*field += amount
	return nil
}

func (b *Budget) ChargeInput(n uint64) error   { return b.reserve(&b.input, b.max.InputBytes, n) }
func (b *Budget) ChargeOutput(n uint64) error  { return b.reserve(&b.output, b.max.OutputBytes, n) }
func (b *Budget) ChargeItem(n uint64) error    { return b.reserve(&b.items, b.max.Items, n) }
func (b *Budget) ChargeFinding(n uint64) error { return b.reserve(&b.findings, b.max.Findings, n) }
func (b *Budget) ChargeResponse(n uint64) error {
	return b.reserve(&b.response, b.max.ResponseBytes, n)
}

// ReserveWorkerWork charges the maximum output and item allowance before a
// worker receives data. Reported worker metrics cannot restore that allowance.
func (b *Budget) ReserveWorkerWork(plan WorkPlan, maxOutput, maxItems, maxFindings, maxResponse uint64) (WorkerAllowance, error) {
	if !plan.Valid() || maxOutput == 0 || maxItems == 0 || maxItems > plan.maxItems || maxItems > MaxWorkerItems || maxFindings == 0 || maxFindings > MaxFindings || maxResponse == 0 {
		return WorkerAllowance{}, ErrInvalid
	}
	if b == nil {
		return WorkerAllowance{}, ErrBudget
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	input := plan.spec.ContentBytes
	if maxOutput > MaxStreamBytes || maxFindings > MaxFindings || maxResponse > MaxResponseBytes ||
		b.input > b.max.InputBytes || input > b.max.InputBytes-b.input || b.output > b.max.OutputBytes || maxOutput > b.max.OutputBytes-b.output ||
		b.items > b.max.Items || maxItems > b.max.Items-b.items || b.findings > b.max.Findings || maxFindings > b.max.Findings-b.findings || b.response > b.max.ResponseBytes || maxResponse > b.max.ResponseBytes-b.response {
		return WorkerAllowance{}, ErrBudget
	}
	b.input += input
	b.output += maxOutput
	b.items += maxItems
	b.findings += maxFindings
	b.response += maxResponse
	return WorkerAllowance{planDigest: plan.requestDigest, maxInput: input, maxOutput: maxOutput, maxItems: maxItems, maxFindings: maxFindings, maxResponse: maxResponse, consumed: &atomic.Bool{}}, nil
}

type ScanResult struct {
	Disposition      Disposition
	CoverageComplete bool
	Findings         []Finding
	BytesRead        uint64
}

// ScanUTF8 consumes a caller-decoded strict UTF-8 text surface. It never
// exposes matched values. Offsets identify UTF-8 bytes in this stream.
func ScanUTF8(ctx context.Context, reader io.Reader, descriptor StreamDescriptor, rules Rules, budget *Budget) (ScanResult, error) {
	result := ScanResult{Disposition: DispositionNotInspected}
	if ctx == nil || reader == nil || descriptor.validate() != nil || !rules.Valid() || budget == nil {
		return result, ErrInvalid
	}
	if budget.max.Findings == 0 || uint64(rules.maxSpan) > MaxFormatBodyBytes+2*MaxRuleBytes {
		return result, ErrInvalid
	}
	result.Disposition = DispositionPartial
	carry := make([]byte, 0, rules.maxSpan-1)
	partialUTF8 := make([]byte, 0, 4)
	readBuffer := make([]byte, ScanChunkBytes)
	var processed uint64
	findings := make(map[string]Finding)
	for {
		if err := ctx.Err(); err != nil {
			result.Findings = orderedFindings(findings)
			return result, ErrBudget
		}
		usage := budget.Usage()
		streamRemaining := MaxStreamBytes - result.BytesRead
		budgetRemaining := budget.max.InputBytes - usage.InputBytes
		remaining := streamRemaining
		if budgetRemaining < remaining {
			remaining = budgetRemaining
		}
		readBufferLength := len(readBuffer)
		if remaining == 0 {
			readBufferLength = 1
		} else if remaining < uint64(readBufferLength) {
			readBufferLength = int(remaining)
		}
		n, readErr := reader.Read(readBuffer[:readBufferLength])
		if n > 0 {
			if uint64(n) > streamRemaining || uint64(n) > budgetRemaining {
				result.Findings = orderedFindings(findings)
				return result, ErrBudget
			}
			if budget.ChargeInput(uint64(n)) != nil {
				result.Findings = orderedFindings(findings)
				return result, ErrBudget
			}
			result.BytesRead += uint64(n)
			combined := make([]byte, 0, len(partialUTF8)+n)
			combined = append(combined, partialUTF8...)
			combined = append(combined, readBuffer[:n]...)
			complete, tail, valid := splitUTF8(combined)
			if !valid {
				result.Findings = orderedFindings(findings)
				return result, ErrInvalid
			}
			partialUTF8 = append(partialUTF8[:0], tail...)
			if len(complete) > 0 {
				joined := make([]byte, 0, len(carry)+len(complete))
				joined = append(joined, carry...)
				joined = append(joined, complete...)
				base := processed - uint64(len(carry))
				if err := matchChunk(ctx, joined, base, processed+uint64(len(complete)), descriptor, rules, findings, budget); err != nil {
					result.Findings = orderedFindings(findings)
					return result, err
				}
				processed += uint64(len(complete))
				keep := rules.maxSpan - 1
				if keep > len(joined) {
					keep = len(joined)
				}
				carry = append(carry[:0], joined[len(joined)-keep:]...)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			result.Findings = orderedFindings(findings)
			return result, ErrInvalid
		}
		if n == 0 {
			result.Findings = orderedFindings(findings)
			return result, ErrInvalid
		}
	}
	if err := ctx.Err(); err != nil {
		result.Findings = orderedFindings(findings)
		return result, ErrBudget
	}
	if len(partialUTF8) != 0 || result.BytesRead > MaxStreamBytes {
		result.Findings = orderedFindings(findings)
		return result, ErrBudget
	}
	result.Findings = orderedFindings(findings)
	result.Disposition = DispositionFullyInspected
	result.CoverageComplete = true
	return result, nil
}

func splitUTF8(data []byte) (complete, tail []byte, valid bool) {
	for offset := 0; offset < len(data); {
		if !utf8.FullRune(data[offset:]) {
			return data[:offset], data[offset:], true
		}
		r, size := utf8.DecodeRune(data[offset:])
		if r == utf8.RuneError && size == 1 && data[offset] >= utf8.RuneSelf {
			return nil, nil, false
		}
		offset += size
	}
	return data, nil, true
}

func matchChunk(ctx context.Context, data []byte, base, streamEnd uint64, descriptor StreamDescriptor, rules Rules, found map[string]Finding, budget *Budget) error {
	add := func(rule, severity string, offset uint64, length int) error {
		key := rule + ":" + strconv.FormatUint(offset, 10)
		if existing, ok := found[key]; ok {
			if uint32(length) > existing.Length {
				existing.Length = uint32(length)
				found[key] = existing
			}
			return nil
		}
		if len(found) >= MaxFindings || budget.ChargeFinding(1) != nil {
			return ErrBudget
		}
		found[key] = Finding{RuleID: rule, Severity: severity, SourceID: descriptor.SourceID, ParentID: descriptor.ParentID, StreamID: descriptor.StreamID, SurfaceID: descriptor.SurfaceID, Offset: offset, Length: uint32(length), OffsetKind: descriptor.OffsetKind, Evidence: "[REDACTED]"}
		return nil
	}
	minimum := base
	if streamEnd > uint64(len(data)) {
		minimum = streamEnd - uint64(len(data))
	}
	for _, flag := range rules.exact {
		if ctx.Err() != nil {
			return ErrBudget
		}
		for offset := 0; offset <= len(data)-len(flag); {
			relative := bytes.Index(data[offset:], []byte(flag))
			if relative < 0 {
				break
			}
			start := offset + relative
			absolute := base + uint64(start)
			if absolute >= minimum && absolute+uint64(len(flag)) <= streamEnd {
				if err := add("FLAG-EXACT-DECLARED", "BLOCKER", absolute, len(flag)); err != nil {
					return err
				}
			}
			offset = start + 1
		}
	}
	for _, format := range rules.formats {
		if ctx.Err() != nil {
			return ErrBudget
		}
		// Prefixes and suffixes each advance monotonically through this chunk.
		// Reusing the earliest suffix at or after each body start avoids
		// rescanning MaxBodyBytes for every repeated prefix.
		nextSuffix := -1
		for search := 0; search < len(data); {
			if search%4096 == 0 && ctx.Err() != nil {
				return ErrBudget
			}
			relative := bytes.Index(data[search:], []byte(format.Prefix))
			if relative < 0 {
				break
			}
			start := search + relative
			bodyStart := start + len(format.Prefix)
			lastSuffixStart := bodyStart + int(format.MaxBodyBytes)
			if nextSuffix < bodyStart {
				nextSuffix = -1
				if bodyStart <= len(data) {
					if rel := bytes.Index(data[bodyStart:], []byte(format.Suffix)); rel >= 0 {
						nextSuffix = bodyStart + rel
					}
				}
			}
			if nextSuffix < 0 {
				break
			}
			if nextSuffix >= 0 && nextSuffix <= lastSuffixStart {
				end := nextSuffix + len(format.Suffix)
				absolute := base + uint64(start)
				if absolute >= minimum && base+uint64(end) <= streamEnd {
					if err := add("FLAG-FORMAT-CANDIDATE", "WARNING", absolute, end-start); err != nil {
						return err
					}
				}
			}
			search = start + 1
		}
	}
	return nil
}

func orderedFindings(found map[string]Finding) []Finding {
	result := make([]Finding, 0, len(found))
	for _, finding := range found {
		result = append(result, finding)
	}
	for i := 1; i < len(result); i++ {
		for j := i; j > 0 && (result[j].Offset < result[j-1].Offset || result[j].Offset == result[j-1].Offset && result[j].RuleID < result[j-1].RuleID); j-- {
			result[j], result[j-1] = result[j-1], result[j]
		}
	}
	return result
}
