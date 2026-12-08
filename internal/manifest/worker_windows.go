//go:build windows

package manifest

import (
	"context"
	"encoding/binary"
	"errors"
	"io"

	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/workerjob"
)

func WorkerMain(input io.Reader, output io.Writer) int {
	var length [4]byte
	if _, err := io.ReadFull(input, length[:]); err != nil {
		return 2
	}
	n := binary.LittleEndian.Uint32(length[:])
	if uint64(n) > limits.MaxManifestBytes {
		return writeResponse(output, statusBad, n, 0)
	}
	data := make([]byte, int(n))
	if _, err := io.ReadFull(input, data); err != nil {
		return 2
	}
	var trailing [1]byte
	for {
		read, err := input.Read(trailing[:])
		if read != 0 {
			return writeResponse(output, statusBad, n, 0)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 2
		}
	}
	nodes, err := parseDocument(data)
	status := byte(statusBad)
	if err == nil {
		status = statusGood
	}
	return writeResponse(output, status, n, nodes)
}

func writeResponse(w io.Writer, status byte, inputBytes, nodes uint32) int {
	frame := make([]byte, responseSize)
	copy(frame[:4], "CTFM")
	binary.LittleEndian.PutUint16(frame[4:6], 1)
	frame[6] = status
	binary.LittleEndian.PutUint32(frame[8:12], inputBytes)
	binary.LittleEndian.PutUint32(frame[12:16], nodes)
	n, err := w.Write(frame)
	if err != nil || n != len(frame) {
		return 2
	}
	return 0
}

func runWorker(ctx context.Context, data []byte) (Result, error) {
	var frame [responseSize]byte
	err := workerjob.Run(ctx, workerMarker, "TestCTFProofTrustedWorkerProcess", func(input io.WriteCloser, output io.Reader) error {
		var length [4]byte
		binary.LittleEndian.PutUint32(length[:], uint32(len(data)))
		if writeAll(input, length[:]) != nil || writeAll(input, data) != nil || input.Close() != nil {
			return ErrIncomplete
		}
		if _, err := io.ReadFull(output, frame[:]); err != nil {
			return ErrIncomplete
		}
		return validateResponse(frame[:], uint32(len(data)))
	})
	if err != nil {
		return Result{}, ErrIncomplete
	}
	return Result{Nodes: binary.LittleEndian.Uint32(frame[12:16])}, nil
}
func validateResponse(frame []byte, expectedInput uint32) error {
	if len(frame) != responseSize || string(frame[:4]) != "CTFM" ||
		binary.LittleEndian.Uint16(frame[4:6]) != 1 || frame[7] != 0 ||
		frame[6] != statusGood || binary.LittleEndian.Uint32(frame[8:12]) != expectedInput {
		return ErrIncomplete
	}
	nodes := binary.LittleEndian.Uint32(frame[12:16])
	if nodes == 0 || nodes > limits.MaxYAMLNodes {
		return ErrIncomplete
	}
	return nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
