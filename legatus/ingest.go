package legatus

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// IngestFiles reads report JSON files from disk and builds a DashboardData model.
// Missing, unreadable, symlinked, or non-regular files are captured as InvalidReport
// entries so healthy reports remain visible to the operator.
func IngestFiles(paths []string, opts Options) DashboardData {
	cfg := opts.normalized()
	inputs := make([]Input, 0, len(paths))
	for _, p := range paths {
		inputs = append(inputs, ReadFileInput(p, cfg.MaxInputBytes))
	}
	return Ingest(inputs, cfg)
}

// CollectDirJSONFiles returns sorted paths to all regular *.json files directly
// inside dir. Symbolic links, FIFOs, sockets, devices, and subdirectories are excluded.
func CollectDirJSONFiles(dir string) ([]string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open directory %q: %w", dir, err)
	}
	defer root.Close()

	dirFile, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open directory handle %q: %w", dir, err)
	}
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return nil, fmt.Errorf("read directory %q: %w", dir, err)
	}

	var names []string
	for _, e := range entries {
		if e.Type().IsDir() {
			continue
		}
		if !strings.EqualFold(filepath.Ext(e.Name()), ".json") {
			continue
		}
		if e.Type() != 0 && !e.Type().IsRegular() {
			continue
		}
		fi, err := root.Lstat(e.Name())
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	paths := make([]string, 0, len(names))
	for _, name := range names {
		paths = append(paths, filepath.Join(dir, name))
	}
	return paths, nil
}

// ReadDirInputs scans dir using an os.Root confinement handle, reading regular *.json
// files without following symbolic links or opening special files (such as FIFOs).
// Any *.json symlink or non-regular entry is rejected as an InvalidReport input
// without opening or exposing its target contents.
func ReadDirInputs(dir string, maxBytes int64) ([]Input, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxInputBytes
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open directory %q: %w", dir, err)
	}
	defer root.Close()

	dirFile, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open directory handle %q: %w", dir, err)
	}
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return nil, fmt.Errorf("read directory %q: %w", dir, err)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	cleanDir := filepath.Clean(dir)
	inputs := make([]Input, 0, len(entries))
	for _, e := range entries {
		// Skip real subdirectories; symlinks to directories have ModeSymlink, not ModeDir.
		if e.Type().IsDir() {
			continue
		}
		name := e.Name()
		if !strings.EqualFold(filepath.Ext(name), ".json") {
			continue
		}
		source := filepath.Join(cleanDir, name)

		// Reject symlinks and special files before attempting any open.
		if e.Type() != 0 && !e.Type().IsRegular() {
			inputs = append(inputs, Input{
				Source: source,
				Err:    validateRegularMode(e.Type()),
			})
			continue
		}

		data, err := openRegularInRoot(root, name, maxBytes)
		if err != nil {
			inputs = append(inputs, Input{Source: source, Err: err})
			continue
		}
		inputs = append(inputs, Input{Source: source, Data: data})
	}
	return inputs, nil
}

// probeLimit returns maxBytes+1 (one extra byte to detect oversized input)
// without overflowing int64 when maxBytes == math.MaxInt64.
func probeLimit(maxBytes int64) int64 {
	if maxBytes >= math.MaxInt64 {
		return math.MaxInt64
	}
	return maxBytes + 1
}

// ReadLimited reads up to maxBytes+1 from r so callers can detect oversized streams.
func ReadLimited(r io.Reader, source string, maxBytes int64) Input {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxInputBytes
	}
	data, err := io.ReadAll(io.LimitReader(r, probeLimit(maxBytes)))
	if err != nil {
		return Input{Source: source, Err: err}
	}
	return Input{Source: source, Data: data}
}

// ReadFileInput reads a single regular JSON report file from disk up to maxBytes
// without following symlinks or opening special files (such as FIFOs/devices).
func ReadFileInput(path string, maxBytes int64) Input {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxInputBytes
	}
	cleanPath := filepath.Clean(path)
	data, err := openRegularFile(path, maxBytes)
	if err != nil {
		return Input{Source: cleanPath, Err: err}
	}
	return Input{Source: cleanPath, Data: data}
}

type sizeLimitError struct {
	actual int64
	limit  int64
}

func (e *sizeLimitError) Error() string {
	return fmt.Sprintf("input exceeds maximum allowed size (%d bytes > %d bytes limit)", e.actual, e.limit)
}

type unsafeFileError struct {
	reason string
}

func (e *unsafeFileError) Error() string {
	return e.reason
}

// ParseReport parses and validates a single agent-report/v1 JSON payload using
// DefaultMaxJSONDepth. It rejects invalid UTF-8, repeated JSON object keys at
// any nesting level, excessive nesting depth, trailing tokens, and schema errors.
func ParseReport(data []byte) (Report, map[string]any, []string, InvalidCode, error) {
	return ParseReportWithDepth(data, DefaultMaxJSONDepth)
}

// ParseReportWithDepth parses and validates a single agent-report/v1 JSON payload
// with an explicit maximum JSON nesting depth.
func ParseReportWithDepth(data []byte, maxDepth int) (Report, map[string]any, []string, InvalidCode, error) {
	if maxDepth <= 0 {
		maxDepth = DefaultMaxJSONDepth
	}
	if !utf8.Valid(data) {
		return Report{}, nil, nil, InvalidCodeInvalidUTF8, errors.New("input contains invalid UTF-8 bytes")
	}

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return Report{}, nil, nil, InvalidCodeEmpty, errors.New("input is empty")
	}
	if hasUnpairedSurrogateEscape(trimmed) {
		return Report{}, nil, nil, InvalidCodeInvalidUTF8, errors.New("input contains unpaired UTF-16 surrogate escape")
	}

	if code, err := validateStrictJSON(trimmed, maxDepth); err != nil {
		return Report{}, nil, nil, code, err
	}

	var top map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&top); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return Report{}, nil, nil, InvalidCodeInvalidJSON, fmt.Errorf("top-level JSON value must be an object: %w", err)
		}
		return Report{}, nil, nil, InvalidCodeInvalidJSON, fmt.Errorf("malformed JSON: %w", err)
	}
	if top == nil {
		return Report{}, nil, nil, InvalidCodeInvalidJSON, errors.New("top-level JSON value must be an object, got null")
	}

	// Required field: schema
	schemaRaw, ok := top["schema"]
	if !ok {
		return Report{}, nil, nil, InvalidCodeInvalidSchema, fmt.Errorf("missing required field \"schema\" (expected %q)", SchemaVersion)
	}
	var schema string
	if err := decodeStrictString(schemaRaw, &schema); err != nil {
		return Report{}, nil, nil, InvalidCodeInvalidType, fmt.Errorf("field \"schema\": %w", err)
	}
	if schema != SchemaVersion {
		return Report{}, nil, nil, InvalidCodeInvalidSchema, fmt.Errorf("unsupported schema %q (expected %q)", schema, SchemaVersion)
	}

	// Required field: project
	projectRaw, ok := top["project"]
	if !ok {
		return Report{}, nil, nil, InvalidCodeMissingField, errors.New("missing required field \"project\"")
	}
	var project string
	if err := decodeStrictString(projectRaw, &project); err != nil {
		return Report{}, nil, nil, InvalidCodeInvalidType, fmt.Errorf("field \"project\": %w", err)
	}
	if strings.TrimSpace(project) == "" {
		return Report{}, nil, nil, InvalidCodeMissingField, errors.New("field \"project\" must be a non-empty string")
	}

	// Required field: status
	statusRaw, ok := top["status"]
	if !ok {
		return Report{}, nil, nil, InvalidCodeInvalidStatus, errors.New("missing required field \"status\" (allowed: ok, attention, error)")
	}
	var statusStr string
	if err := decodeStrictString(statusRaw, &statusStr); err != nil {
		return Report{}, nil, nil, InvalidCodeInvalidType, fmt.Errorf("field \"status\": %w", err)
	}
	status := Status(statusStr)
	if !status.Valid() {
		return Report{}, nil, nil, InvalidCodeInvalidStatus, fmt.Errorf("invalid status %q (allowed: ok, attention, error)", statusStr)
	}

	// Required field: summary
	summaryRaw, ok := top["summary"]
	if !ok {
		return Report{}, nil, nil, InvalidCodeMissingField, errors.New("missing required field \"summary\"")
	}
	var summary string
	if err := decodeStrictString(summaryRaw, &summary); err != nil {
		return Report{}, nil, nil, InvalidCodeInvalidType, fmt.Errorf("field \"summary\": %w", err)
	}
	if strings.TrimSpace(summary) == "" {
		return Report{}, nil, nil, InvalidCodeMissingField, errors.New("field \"summary\" must be a non-empty string")
	}

	// Required field: result (must be a JSON object)
	resultRaw, ok := top["result"]
	if !ok {
		return Report{}, nil, nil, InvalidCodeInvalidResult, errors.New("missing required field \"result\" (must be a JSON object)")
	}
	resultMap, err := decodeResultObject(resultRaw)
	if err != nil {
		return Report{}, nil, nil, InvalidCodeInvalidResult, err
	}

	// Record any extra top-level keys for transparency.
	var extraKeys []string
	for k := range top {
		switch k {
		case "schema", "project", "status", "summary", "result":
		default:
			extraKeys = append(extraKeys, k)
		}
	}
	sort.Strings(extraKeys)

	// Canonicalize result RawMessage deterministically.
	canonicalResult, err := json.Marshal(resultMap)
	if err != nil {
		return Report{}, nil, nil, InvalidCodeInvalidResult, fmt.Errorf("marshal canonical result: %w", err)
	}

	rep := Report{
		Schema:  schema,
		Project: project,
		Status:  status,
		Summary: summary,
		Result:  json.RawMessage(canonicalResult),
	}
	return rep, resultMap, extraKeys, "", nil
}

type jsonFrame struct {
	kind          byte // '{' or '['
	expectKey     bool
	keys          map[string]struct{}
	reservedLower map[string]string
}

func isReservedEnvelopeKey(lower string) bool {
	switch lower {
	case "schema", "project", "status", "summary", "result":
		return true
	default:
		return false
	}
}

// validateStrictJSON performs a single streaming token pass before map decoding to
// enforce root-object structure, bounded nesting depth, zero repeated object keys
// at every depth (plus case-variant collisions on top-level envelope keys), and
// zero trailing tokens.
func validateStrictJSON(trimmed []byte, maxDepth int) (InvalidCode, error) {
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	firstTok, err := dec.Token()
	if err != nil {
		return InvalidCodeInvalidJSON, fmt.Errorf("malformed JSON: %w", err)
	}
	delim, ok := firstTok.(json.Delim)
	if !ok || delim != '{' {
		return InvalidCodeInvalidJSON, errors.New("top-level JSON value must be an object")
	}

	stack := []jsonFrame{
		{
			kind:          '{',
			expectKey:     true,
			keys:          make(map[string]struct{}),
			reservedLower: make(map[string]string),
		},
	}

	for len(stack) > 0 {
		tok, err := dec.Token()
		if err != nil {
			return InvalidCodeInvalidJSON, fmt.Errorf("malformed JSON: %w", err)
		}

		top := &stack[len(stack)-1]
		if d, isDelim := tok.(json.Delim); isDelim {
			switch d {
			case '{':
				if top.kind == '{' && top.expectKey {
					return InvalidCodeInvalidJSON, errors.New("malformed JSON: unexpected '{' where object key expected")
				}
				if len(stack)+1 > maxDepth {
					return InvalidCodeTooDeep, fmt.Errorf("JSON nesting depth exceeds maximum allowed depth (%d)", maxDepth)
				}
				stack = append(stack, jsonFrame{
					kind:      '{',
					expectKey: true,
					keys:      make(map[string]struct{}),
				})
			case '[':
				if top.kind == '{' && top.expectKey {
					return InvalidCodeInvalidJSON, errors.New("malformed JSON: unexpected '[' where object key expected")
				}
				if len(stack)+1 > maxDepth {
					return InvalidCodeTooDeep, fmt.Errorf("JSON nesting depth exceeds maximum allowed depth (%d)", maxDepth)
				}
				stack = append(stack, jsonFrame{kind: '['})
			case '}':
				if top.kind != '{' || !top.expectKey {
					return InvalidCodeInvalidJSON, errors.New("malformed JSON: unexpected '}'")
				}
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].kind == '{' {
					stack[len(stack)-1].expectKey = true
				}
			case ']':
				if top.kind != '[' {
					return InvalidCodeInvalidJSON, errors.New("malformed JSON: unexpected ']'")
				}
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].kind == '{' {
					stack[len(stack)-1].expectKey = true
				}
			}
			continue
		}

		if top.kind == '{' {
			if top.expectKey {
				key, isStr := tok.(string)
				if !isStr {
					return InvalidCodeInvalidJSON, errors.New("malformed JSON: object key must be a string")
				}
				if _, dup := top.keys[key]; dup {
					return InvalidCodeDuplicateKey, fmt.Errorf("duplicate JSON object key %q", key)
				}
				top.keys[key] = struct{}{}
				if len(stack) == 1 {
					lower := strings.ToLower(key)
					if isReservedEnvelopeKey(lower) {
						if prev, exists := top.reservedLower[lower]; exists && prev != key {
							return InvalidCodeDuplicateKey, fmt.Errorf("ambiguous case-variant top-level key %q conflicts with %q", key, prev)
						}
						top.reservedLower[lower] = key
					}
				}
				top.expectKey = false
			} else {
				// Scalar value for current key.
				top.expectKey = true
			}
		}
	}

	// Ensure no trailing tokens follow the root JSON object.
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return InvalidCodeTrailingData, errors.New("unexpected trailing JSON data after root object")
		}
		return InvalidCodeTrailingData, fmt.Errorf("unexpected trailing data after root JSON object: %w", err)
	}
	return "", nil
}

// hasUnpairedSurrogateEscape detects lone UTF-16 surrogate escapes (\uD800-\uDFFF)
// inside JSON string literals, which encoding/json would otherwise silently turn into U+FFFD.
func hasUnpairedSurrogateEscape(data []byte) bool {
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= len(data) {
			return false
		}
		next := data[i+1]
		if next != 'u' {
			i++
			continue
		}
		if i+6 > len(data) {
			return false
		}
		v, err := strconv.ParseUint(string(data[i+2:i+6]), 16, 16)
		if err != nil {
			i++
			continue
		}
		i += 5
		if v >= 0xD800 && v <= 0xDBFF {
			// High surrogate must be immediately followed by a valid low surrogate \uDC00-\uDFFF.
			if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
				return true
			}
			low, err := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
			if err != nil || low < 0xDC00 || low > 0xDFFF {
				return true
			}
			i += 6
		} else if v >= 0xDC00 && v <= 0xDFFF {
			// Lone low surrogate.
			return true
		}
	}
	return false
}

func decodeStrictString(raw json.RawMessage, dst *string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return errors.New("must be a JSON string")
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return fmt.Errorf("must be a valid JSON string: %w", err)
	}
	return nil
}

func decodeResultObject(raw json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("field \"result\" must be a JSON object")
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("field \"result\" is not a valid JSON object: %w", err)
	}
	if m == nil {
		return nil, errors.New("field \"result\" must be a JSON object, got null")
	}
	return m, nil
}

// Ingest validates a slice of raw Inputs, computes provenance digests, inspects
// optional signed nexum/event/v1 event-chain and action-expiry metadata, detects
// duplicates relative to the retained report under the configured DedupePolicy,
// and returns a complete DashboardData.
func Ingest(inputs []Input, opts Options) DashboardData {
	cfg := opts.normalized()
	nowTime := cfg.Now().UTC()
	nowUTC := nowTime.Format(time.RFC3339)

	allValid := make([]IngestedReport, 0, len(inputs))
	invalid := make([]InvalidReport, 0)

	for i, in := range inputs {
		idx := i + 1
		source := in.Source
		if strings.TrimSpace(source) == "" {
			source = fmt.Sprintf("<input-%d>", idx)
		}

		if in.Err != nil {
			code := InvalidCodeReadError
			var sizeErr *sizeLimitError
			var unsafeErr *unsafeFileError
			var sizeBytes int64
			switch {
			case errors.As(in.Err, &sizeErr):
				code = InvalidCodeTooLarge
				sizeBytes = sizeErr.actual
			case errors.As(in.Err, &unsafeErr):
				code = InvalidCodeUnsafeFile
			case errors.Is(in.Err, fs.ErrPermission):
				code = InvalidCodeReadError
			}
			invalid = append(invalid, InvalidReport{
				Provenance: Provenance{
					Source:     source,
					InputIndex: idx,
					SizeBytes:  sizeBytes,
					IngestedAt: nowUTC,
				},
				Code:    code,
				Message: in.Err.Error(),
			})
			continue
		}

		sizeBytes := int64(len(in.Data))
		rawSum := sha256.Sum256(in.Data)
		rawHex := hex.EncodeToString(rawSum[:])

		if sizeBytes > cfg.MaxInputBytes {
			invalid = append(invalid, InvalidReport{
				Provenance: Provenance{
					Source:     source,
					InputIndex: idx,
					RawSHA256:  rawHex,
					SizeBytes:  sizeBytes,
					IngestedAt: nowUTC,
				},
				Code:    InvalidCodeTooLarge,
				Message: fmt.Sprintf("input exceeds maximum allowed size (%d bytes > %d bytes limit)", sizeBytes, cfg.MaxInputBytes),
			})
			continue
		}

		rep, resultMap, extraKeys, errCode, err := ParseReportWithDepth(in.Data, cfg.MaxJSONDepth)
		if err != nil {
			snippet := ""
			if !cfg.SkipFormatting {
				snippet = safeSnippet(in.Data)
			}
			invalid = append(invalid, InvalidReport{
				Provenance: Provenance{
					Source:     source,
					InputIndex: idx,
					RawSHA256:  rawHex,
					SizeBytes:  sizeBytes,
					IngestedAt: nowUTC,
				},
				Code:       errCode,
				Message:    err.Error(),
				RawSnippet: snippet,
			})
			continue
		}

		canonBytes, _ := json.Marshal(rep)
		canonSum := sha256.Sum256(canonBytes)
		canonHex := hex.EncodeToString(canonSum[:])

		eventChain := InspectEventChain(resultMap)
		actionExpiry := InspectActionExpiry(resultMap, eventChain, nowTime)

		var (
			prettyResult string
			fields       []EvidenceField
			preview      []EvidenceField
			searchIndex  string
		)
		if !cfg.SkipFormatting {
			prettyResult = formatJSONBytesBounded(rep.Result, cfg.MaxPrettyBytes)
			fieldPrettyCap := cfg.MaxPrettyBytes
			if fieldPrettyCap > DefaultMaxFieldPrettyBytes {
				fieldPrettyCap = DefaultMaxFieldPrettyBytes
			}
			fields = extractEvidenceFields(resultMap, fieldPrettyCap)
			preview = fields
			if len(preview) > maxPreviewFields {
				preview = preview[:maxPreviewFields]
			}
			searchIndex = buildSearchIndex(rep, source, fields, eventChain, actionExpiry)
		}

		normProject := strings.ToLower(strings.TrimSpace(rep.Project))
		ingested := IngestedReport{
			Report: rep,
			Provenance: Provenance{
				Source:          source,
				InputIndex:      idx,
				RawSHA256:       rawHex,
				CanonicalSHA256: canonHex,
				SizeBytes:       sizeBytes,
				IngestedAt:      nowUTC,
			},
			NormalizedProject: normProject,
			EventChain:        eventChain,
			ActionExpiry:      actionExpiry,
			EvidenceFields:    fields,
			PreviewFields:     preview,
			ResultPrettyJSON:  prettyResult,
			ResultKeyCount:    len(resultMap),
			ExtraTopKeys:      extraKeys,
			SearchIndex:       searchIndex,
		}
		allValid = append(allValid, ingested)
	}

	displayed, skipped, exactDupes, conflictDupes := resolveDuplicates(allValid, cfg.Dedupe)

	// Build deterministic unique project list.
	projectSet := make(map[string]struct{}, len(allValid))
	for _, r := range allValid {
		projectSet[r.NormalizedProject] = struct{}{}
	}
	projects := make([]string, 0, len(projectSet))
	for p := range projectSet {
		projects = append(projects, p)
	}
	sort.Strings(projects)

	counts := Counts{
		TotalInputs:           len(inputs),
		Valid:                 len(allValid),
		Displayed:             len(displayed),
		UniqueProjects:        len(projects),
		Duplicates:            exactDupes + conflictDupes,
		ExactDuplicates:       exactDupes,
		ConflictingDuplicates: conflictDupes,
		SkippedDuplicates:     len(skipped),
		Invalid:               len(invalid),
	}
	for _, r := range displayed {
		switch r.Report.Status {
		case StatusOK:
			counts.OK++
		case StatusAttention:
			counts.Attention++
		case StatusError:
			counts.Error++
		}
		if r.EventChain != nil {
			switch r.EventChain.Status {
			case EventChainVerified:
				counts.VerifiedEventChains++
			case EventChainInvalid:
				counts.InvalidEventChains++
			}
		}
		if r.ActionExpiry != nil {
			counts.ActiveActions += r.ActionExpiry.Active
			counts.ExpiredActions += r.ActionExpiry.Expired
			counts.ChangedActions += r.ActionExpiry.Changed
			counts.InvalidActionExpiries += r.ActionExpiry.Invalid
		}
	}

	fleet := computeFleetStatus(counts)

	return DashboardData{
		Title:             cfg.Title,
		Generator:         GeneratorID,
		Schema:            SchemaVersion,
		GeneratedAt:       nowUTC,
		DedupePolicy:      cfg.Dedupe,
		FleetStatus:       fleet,
		Counts:            counts,
		Reports:           displayed,
		SkippedDuplicates: skipped,
		Invalid:           invalid,
		Projects:          projects,
		CSP:               dashboardCSP,
	}
}

// resolveDuplicates classifies duplicates consistently relative to each project's
// retained anchor report under policy (first report for keep/first, last report for last).
func resolveDuplicates(allValid []IngestedReport, policy DedupePolicy) ([]IngestedReport, []SkippedDuplicate, int, int) {
	if len(allValid) == 0 {
		return allValid, nil, 0, 0
	}

	switch policy {
	case DedupeLast:
		lastIdxByProject := make(map[string]int, len(allValid))
		for i, r := range allValid {
			lastIdxByProject[r.NormalizedProject] = i
		}
		displayed := make([]IngestedReport, 0, len(lastIdxByProject))
		var skipped []SkippedDuplicate
		var exactDupes, conflictDupes int

		for i, r := range allValid {
			anchorIdx := lastIdxByProject[r.NormalizedProject]
			if i != anchorIdx {
				retained := allValid[anchorIdx]
				kind := DuplicateConflict
				if r.Provenance.CanonicalSHA256 == retained.Provenance.CanonicalSHA256 {
					kind = DuplicateExact
					exactDupes++
				} else {
					conflictDupes++
				}
				skipped = append(skipped, SkippedDuplicate{
					Project:         r.Report.Project,
					Status:          r.Report.Status,
					Provenance:      r.Provenance,
					DuplicateKind:   kind,
					RetainedIndex:   retained.Provenance.InputIndex,
					RetainedSource:  retained.Provenance.Source,
					DedupePolicyHit: DedupeLast,
				})
				continue
			}
			r.DuplicateKind = DuplicateNone
			r.DuplicateOfIndex = 0
			r.DuplicateOfSource = ""
			r.HasLaterDuplicate = false
			displayed = append(displayed, r)
		}
		return displayed, skipped, exactDupes, conflictDupes

	case DedupeFirst:
		firstIdxByProject := make(map[string]int, len(allValid))
		displayed := make([]IngestedReport, 0, len(allValid))
		var skipped []SkippedDuplicate
		var exactDupes, conflictDupes int

		for i, r := range allValid {
			if anchorIdx, exists := firstIdxByProject[r.NormalizedProject]; exists {
				retained := allValid[anchorIdx]
				kind := DuplicateConflict
				if r.Provenance.CanonicalSHA256 == retained.Provenance.CanonicalSHA256 {
					kind = DuplicateExact
					exactDupes++
				} else {
					conflictDupes++
				}
				skipped = append(skipped, SkippedDuplicate{
					Project:         r.Report.Project,
					Status:          r.Report.Status,
					Provenance:      r.Provenance,
					DuplicateKind:   kind,
					RetainedIndex:   retained.Provenance.InputIndex,
					RetainedSource:  retained.Provenance.Source,
					DedupePolicyHit: DedupeFirst,
				})
				continue
			}
			firstIdxByProject[r.NormalizedProject] = i
			displayed = append(displayed, r)
		}
		return displayed, skipped, exactDupes, conflictDupes

	default:
		// DedupeKeep: retain all valid reports and annotate duplicates relative to the first seen per project.
		firstIdxByProject := make(map[string]int, len(allValid))
		var exactDupes, conflictDupes int

		for i := range allValid {
			key := allValid[i].NormalizedProject
			if anchorIdx, exists := firstIdxByProject[key]; exists {
				anchor := &allValid[anchorIdx]
				anchor.HasLaterDuplicate = true
				allValid[i].DuplicateOfIndex = anchor.Provenance.InputIndex
				allValid[i].DuplicateOfSource = anchor.Provenance.Source
				if allValid[i].Provenance.CanonicalSHA256 == anchor.Provenance.CanonicalSHA256 {
					allValid[i].DuplicateKind = DuplicateExact
					exactDupes++
				} else {
					allValid[i].DuplicateKind = DuplicateConflict
					conflictDupes++
				}
			} else {
				firstIdxByProject[key] = i
			}
		}
		return allValid, nil, exactDupes, conflictDupes
	}
}

func computeFleetStatus(c Counts) FleetStatus {
	if c.Displayed == 0 && c.Invalid == 0 {
		return FleetEmpty
	}
	if c.Error > 0 {
		return FleetError
	}
	if c.Attention > 0 || c.Invalid > 0 || c.ConflictingDuplicates > 0 ||
		c.InvalidEventChains > 0 || c.ExpiredActions > 0 || c.ChangedActions > 0 || c.InvalidActionExpiries > 0 {
		return FleetAttention
	}
	if c.Displayed == 0 {
		return FleetEmpty
	}
	return FleetOK
}

func extractEvidenceFields(result map[string]any, maxFieldPrettyBytes int) []EvidenceField {
	if len(result) == 0 {
		return nil
	}
	keys := make([]string, 0, len(result))
	for k := range result {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	fields := make([]EvidenceField, 0, len(keys))
	for _, k := range keys {
		v := result[k]
		switch typed := v.(type) {
		case nil:
			fields = append(fields, EvidenceField{Key: k, Value: "null", SummaryVal: "null"})
		case bool:
			s := fmt.Sprintf("%t", typed)
			fields = append(fields, EvidenceField{Key: k, Value: s, SummaryVal: s})
		case json.Number:
			s := typed.String()
			fields = append(fields, EvidenceField{Key: k, Value: s, SummaryVal: truncateRunes(s, 48)})
		case string:
			fields = append(fields, EvidenceField{Key: k, Value: typed, SummaryVal: truncateRunes(typed, 48)})
		default:
			compact, err := json.Marshal(typed)
			var formatted string
			if err != nil {
				formatted = fmt.Sprintf("%v", typed)
			} else {
				formatted = formatJSONBytesBounded(compact, maxFieldPrettyBytes)
			}
			fields = append(fields, EvidenceField{
				Key:        k,
				Value:      formatted,
				IsComplex:  true,
				SummaryVal: summarizeComplex(typed),
			})
		}
	}
	return fields
}

// formatJSONBytesBounded pretty-prints compact JSON using two-space indentation
// while capping formatted output to maxPrettyBytes; if indentation would exceed
// maxPrettyBytes, it aborts immediately and falls back to compact JSON.
func formatJSONBytesBounded(compact []byte, maxPrettyBytes int) string {
	if maxPrettyBytes <= 0 || len(compact) > maxPrettyBytes {
		return string(compact)
	}
	var out bytes.Buffer
	grow := len(compact) * 2
	if grow > maxPrettyBytes {
		grow = maxPrettyBytes
	}
	out.Grow(grow)

	inString := false
	escaped := false
	depth := 0

	writeIndent := func(d int) bool {
		if out.Len()+1+d*2 > maxPrettyBytes {
			return false
		}
		out.WriteByte('\n')
		for i := 0; i < d; i++ {
			out.WriteString("  ")
		}
		return true
	}

	for i := 0; i < len(compact); i++ {
		c := compact[i]
		if inString {
			if out.Len()+1 > maxPrettyBytes {
				return string(compact)
			}
			out.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}

		switch c {
		case '"':
			if out.Len()+1 > maxPrettyBytes {
				return string(compact)
			}
			out.WriteByte(c)
			inString = true
		case '{', '[':
			closing := byte('}')
			if c == '[' {
				closing = ']'
			}
			if i+1 < len(compact) && compact[i+1] == closing {
				if out.Len()+2 > maxPrettyBytes {
					return string(compact)
				}
				out.WriteByte(c)
				out.WriteByte(closing)
				i++
				continue
			}
			if out.Len()+1 > maxPrettyBytes {
				return string(compact)
			}
			out.WriteByte(c)
			depth++
			if !writeIndent(depth) {
				return string(compact)
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return string(compact)
			}
			if !writeIndent(depth) {
				return string(compact)
			}
			if out.Len()+1 > maxPrettyBytes {
				return string(compact)
			}
			out.WriteByte(c)
		case ',':
			if out.Len()+1 > maxPrettyBytes {
				return string(compact)
			}
			out.WriteByte(c)
			if !writeIndent(depth) {
				return string(compact)
			}
		case ':':
			if out.Len()+2 > maxPrettyBytes {
				return string(compact)
			}
			out.WriteString(": ")
		default:
			if out.Len()+1 > maxPrettyBytes {
				return string(compact)
			}
			out.WriteByte(c)
		}
	}
	return out.String()
}

func summarizeComplex(v any) string {
	switch typed := v.(type) {
	case map[string]any:
		if len(typed) == 1 {
			return "{1 key}"
		}
		return fmt.Sprintf("{%d keys}", len(typed))
	case []any:
		if len(typed) == 1 {
			return "[1 item]"
		}
		return fmt.Sprintf("[%d items]", len(typed))
	default:
		return "object"
	}
}

func buildSearchIndex(rep Report, source string, fields []EvidenceField, chain *EventChainSummary, expiry *ActionExpirySummary) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(rep.Project))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(string(rep.Status)))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(rep.Summary))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(source))
	if chain != nil {
		b.WriteString(" nexum/event/v1 chain-")
		b.WriteString(string(chain.Status))
		for _, comp := range chain.Components {
			b.WriteByte(' ')
			b.WriteString(strings.ToLower(comp))
		}
	}
	if expiry != nil {
		if expiry.Expired > 0 {
			b.WriteString(" expired action-expired")
		}
		if expiry.Changed > 0 {
			b.WriteString(" changed action-changed")
		}
		if expiry.Invalid > 0 {
			b.WriteString(" action-invalid")
		}
		for _, item := range expiry.Items {
			b.WriteByte(' ')
			b.WriteString(strings.ToLower(item.Action))
		}
	}
	for _, f := range fields {
		b.WriteByte(' ')
		b.WriteString(strings.ToLower(f.Key))
		if !f.IsComplex {
			b.WriteByte(' ')
			b.WriteString(strings.ToLower(truncateRunes(f.Value, 128)))
		}
		if b.Len() >= maxSearchIndexRunes {
			break
		}
	}
	return truncateRunes(b.String(), maxSearchIndexRunes)
}

func safeSnippet(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	truncated := false
	raw := data
	if len(raw) > maxSnippetBytes {
		raw = raw[:maxSnippetBytes]
		truncated = true
	}
	s := strings.ToValidUTF8(string(raw), "\uFFFD")
	if truncated {
		s += "… (truncated)"
	}
	return s
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes]) + "…"
}
