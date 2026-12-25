package wire

import (
	"encoding/binary"
	"io"
)

func ReadFrame(source io.Reader) ([]byte, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(source, prefix[:]); err != nil {
		return nil, err
	}
	frame := make([]byte, binary.BigEndian.Uint16(prefix[:]))
	if _, err := io.ReadFull(source, frame); err != nil {
		return nil, err
	}
	return frame, nil
}

func WriteFrame(target io.Writer, message []byte) error {
	if len(message) > MaxMessageLength {
		return ErrTooLarge
	}
	frame := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(message)), uint16(len(message)))
	_, err := target.Write(append(frame, message...))
	return err
}
