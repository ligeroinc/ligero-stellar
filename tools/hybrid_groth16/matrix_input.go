package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// MatrixSource describes the raw stage-0 occurrence stream, before equal
// coordinates are summed into the algebraic matrix used by the circuit.
type MatrixSource struct {
	Path                string `json:"path"`
	Format              string `json:"format"`
	SHA256              string `json:"sha256"`
	ConstraintRows      int    `json:"constraint_rows"`
	RawEntries          int    `json:"raw_entries"`
	DistinctCoordinates int    `json:"distinct_coordinates"`
	ZeroCoordinates     int    `json:"zero_coordinates_removed"`
}

// LoadStage0Matrix retains the original exponents: constraint rows 1..M
// become indices 1..M of an (M+1)-row matrix with an unused row zero.
// Column zero is retained because it represents the affine constant.
func LoadStage0Matrix(path string) (*Matrix, *MatrixSource, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.Open(abs)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	a, source, err := readStage0Matrix(f)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", abs, err)
	}
	source.Path = abs
	return a, source, nil
}

func readStage0Matrix(r io.Reader) (*Matrix, *MatrixSource, error) {
	h := sha256.New()
	scanner := bufio.NewScanner(io.TeeReader(r, h))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	a := &Matrix{}
	source := &MatrixSource{Format: "ligetron-stage0-matrix-v1"}
	line := 0
	modulusSeen, columnsSeen, complete := false, false, false
	modulus := fr.Modulus()
	var coefficient big.Int
	var maxRow, maxCol uint32
	for scanner.Scan() {
		line++
		text := scanner.Text()
		fail := func(message string) (*Matrix, *MatrixSource, error) {
			return nil, nil, fmt.Errorf("line %d: %s", line, message)
		}
		if line == 1 {
			if text != "# "+source.Format {
				return fail("missing stage-0 matrix format header")
			}
			continue
		}
		if complete {
			return fail("content after completion trailer")
		}
		fields := strings.Split(text, "\t")
		if strings.HasPrefix(text, "#") {
			switch fields[0] {
			case "# modulus":
				if modulusSeen || len(fields) != 2 || fields[1] != modulus.String() {
					return fail("missing, duplicated, or incompatible BN254 modulus")
				}
				modulusSeen = true
			case "# columns":
				if columnsSeen || text != "# columns\trow_exponent\twitness_column\tcoefficient" {
					return fail("invalid or duplicated column header")
				}
				columnsSeen = true
			case "# complete":
				if !modulusSeen || !columnsSeen || len(fields) != 4 {
					return fail("invalid completion trailer")
				}
				m, errM := strconv.ParseUint(fields[1], 10, 32)
				n, errN := strconv.ParseUint(fields[2], 10, 32)
				e, errE := strconv.ParseUint(fields[3], 10, 64)
				if errM != nil || errN != nil || errE != nil || m == 0 || n == 0 || e != uint64(len(a.Entries)) {
					return fail("invalid dimensions or occurrence count")
				}
				if uint64(maxRow) > m || (len(a.Entries) != 0 && uint64(maxCol) >= n) {
					return fail("entry outside declared matrix dimensions")
				}
				a.Rows, a.Cols = int(m)+1, int(n)
				source.ConstraintRows, source.RawEntries = int(m), int(e)
				complete = true
			default:
				return fail("unrecognized header")
			}
			continue
		}
		if !modulusSeen || !columnsSeen || len(fields) != 3 {
			return fail("expected three tab-separated entry fields after headers")
		}
		i, errI := strconv.ParseUint(fields[0], 10, 32)
		j, errJ := strconv.ParseUint(fields[1], 10, 32)
		c, ok := coefficient.SetString(fields[2], 10)
		if errI != nil || errJ != nil || i == 0 || !ok || c.Sign() < 0 || c.Cmp(modulus) >= 0 {
			return fail("invalid exponent, column, or noncanonical field coefficient")
		}
		var value fr.Element
		value.SetBigInt(c)
		a.Entries = append(a.Entries, Entry{Row: uint32(i), Col: uint32(j), Value: value})
		maxRow, maxCol = max(maxRow, uint32(i)), max(maxCol, uint32(j))
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	if !complete {
		return nil, nil, fmt.Errorf("incomplete stage-0 export: completion trailer is required")
	}
	source.SHA256 = hex.EncodeToString(h.Sum(nil))
	slices.SortFunc(a.Entries, func(a, b Entry) int {
		if a.Row != b.Row {
			return int(a.Row) - int(b.Row)
		}
		return int(a.Col) - int(b.Col)
	})
	kept := 0
	for start := 0; start < len(a.Entries); {
		entry := a.Entries[start]
		end := start + 1
		for end < len(a.Entries) && a.Entries[end].Row == entry.Row && a.Entries[end].Col == entry.Col {
			entry.Value.Add(&entry.Value, &a.Entries[end].Value)
			end++
		}
		source.DistinctCoordinates++
		if entry.Value.IsZero() {
			source.ZeroCoordinates++
		} else {
			a.Entries[kept] = entry
			kept++
		}
		start = end
	}
	a.Entries = a.Entries[:kept]
	return a, source, nil
}
