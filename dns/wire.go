package dns

import (
	"encoding/binary"
	"fmt"
	"strings"
)

func ParseMessage(data []byte) (*Message, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("message too short: %d bytes (minimum 12)", len(data))
	}

	msg := &Message{}

	h, pos, err := ParseHeader(data)
	if err != nil {
		return nil, fmt.Errorf("parse header: %w", err)
	}
	msg.Header = *h

	totalRecords := int(h.QDCount) + int(h.ANCount) + int(h.NSCount) + int(h.ARCount)
	if totalRecords > 100 {
		return nil, fmt.Errorf("suspicious message: too many records (%d)", totalRecords)
	}

	for i := 0; i < int(msg.Header.QDCount); i++ {
		q, newPos, err := ParseQuestion(data, pos)
		if err != nil {
			return nil, fmt.Errorf("parse question %d: %w", i, err)
		}
		msg.Questions = append(msg.Questions, *q)
		pos = newPos
	}

	for i := 0; i < int(msg.Header.ANCount); i++ {
		rr, newPos, err := ParseResourceRecord(data, pos)
		if err != nil {
			return nil, fmt.Errorf("parse answer %d: %w", i, err)
		}
		msg.Answers = append(msg.Answers, *rr)
		pos = newPos
	}

	for i := 0; i < int(msg.Header.NSCount); i++ {
		rr, newPos, err := ParseResourceRecord(data, pos)
		if err != nil {
			return nil, fmt.Errorf("parse authority %d: %w", i, err)
		}
		msg.Authority = append(msg.Authority, *rr)
		pos = newPos
	}

	for i := 0; i < int(msg.Header.ARCount); i++ {
		rr, newPos, err := ParseResourceRecord(data, pos)
		if err != nil {
			return nil, fmt.Errorf("parse additional %d: %w", i, err)
		}
		msg.Additional = append(msg.Additional, *rr)
		pos = newPos
	}

	return msg, nil
}

func ParseHeader(data []byte) (*Header, int, error) {
	if len(data) < 12 {
		return nil, 0, fmt.Errorf("header too short: %d bytes", len(data))
	}

	h := &Header{
		ID:      binary.BigEndian.Uint16(data[0:2]),
		Flags:   binary.BigEndian.Uint16(data[2:4]),
		QDCount: binary.BigEndian.Uint16(data[4:6]),
		ANCount: binary.BigEndian.Uint16(data[6:8]),
		NSCount: binary.BigEndian.Uint16(data[8:10]),
		ARCount: binary.BigEndian.Uint16(data[10:12]),
	}

	return h, 12, nil
}

func ParseQuestion(data []byte, offset int) (*Question, int, error) {
	name, pos, err := DecodeName(data, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("decode name: %w", err)
	}

	if pos+4 > len(data) {
		return nil, 0, fmt.Errorf("question extends beyond packet: need %d bytes, have %d", pos+4, len(data))
	}

	q := &Question{
		Name:  name,
		Type:  binary.BigEndian.Uint16(data[pos : pos+2]),
		Class: binary.BigEndian.Uint16(data[pos+2 : pos+4]),
	}

	return q, pos + 4, nil
}

func ParseResourceRecord(data []byte, offset int) (*ResourceRecord, int, error) {
	name, pos, err := DecodeName(data, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("decode name: %w", err)
	}

	if pos+10 > len(data) {
		return nil, 0, fmt.Errorf("RR header extends beyond packet: need %d bytes, have %d", pos+10, len(data))
	}

	rr := &ResourceRecord{
		Name:    name,
		Type:    binary.BigEndian.Uint16(data[pos : pos+2]),
		Class:   binary.BigEndian.Uint16(data[pos+2 : pos+4]),
		TTL:     binary.BigEndian.Uint32(data[pos+4 : pos+8]),
		DataLen: binary.BigEndian.Uint16(data[pos+8 : pos+10]),
	}

	pos += 10

	if pos+int(rr.DataLen) > len(data) {
		return nil, 0, fmt.Errorf("RR data extends beyond packet: need %d bytes, have %d", pos+int(rr.DataLen), len(data))
	}

	rr.Data = make([]byte, rr.DataLen)
	copy(rr.Data, data[pos:pos+int(rr.DataLen)])
	pos += int(rr.DataLen)

	return rr, pos, nil
}

func DecodeName(data []byte, offset int) (string, int, error) {
	return decodeNameRecursive(data, offset, make(map[int]bool), offset)
}

func decodeNameRecursive(data []byte, offset int, visited map[int]bool, startOffset int) (string, int, error) {
	var name []string
	pos := offset
	consumedBytes := 0

	for {
		if pos >= len(data) {
			return "", 0, fmt.Errorf("name extends beyond packet at offset %d", pos)
		}

		if data[pos]&0xC0 == 0xC0 {
			if pos+1 >= len(data) {
				return "", 0, fmt.Errorf("incomplete compression pointer at offset %d", pos)
			}

			ptr := int((uint16(data[pos]&0x3F) << 8) | uint16(data[pos+1]))

			if ptr >= len(data) {
				return "", 0, fmt.Errorf("compression pointer %d exceeds packet length %d", ptr, len(data))
			}

			if visited[ptr] {
				return "", 0, fmt.Errorf("compression loop detected: pointer %d already visited", ptr)
			}
			visited[ptr] = true

			pointedName, _, err := decodeNameRecursive(data, ptr, visited, ptr)
			if err != nil {
				return "", 0, fmt.Errorf("following compression pointer: %w", err)
			}

			if pointedName != "." {
				pointedLabels := strings.Split(pointedName, ".")
				name = append(name, pointedLabels...)
			}

			consumedBytes = 2
			break
		}

		length := int(data[pos])
		pos++
		consumedBytes++

		if length == 0 {
			break
		}

		if pos+length > len(data) {
			return "", 0, fmt.Errorf("label extends beyond packet: need %d bytes, have %d", pos+length, len(data))
		}

		label := string(data[pos : pos+length])
		name = append(name, label)
		pos += length
		consumedBytes += length
	}

	if len(name) == 0 {
		return ".", startOffset + consumedBytes, nil
	}

	result := strings.Join(name, ".")
	return result, startOffset + consumedBytes, nil
}

func EncodeName(name string) ([]byte, error) {
	if name == "." {
		return []byte{0}, nil
	}

	var result []byte
	labels := strings.Split(name, ".")

	for _, label := range labels {
		if len(label) == 0 {
			continue
		}
		if len(label) > 63 {
			return nil, fmt.Errorf("label too long: %s (max 63 bytes)", label)
		}
		result = append(result, byte(len(label)))
		result = append(result, []byte(label)...)
	}

	result = append(result, 0)

	if len(result) > 255 {
		return nil, fmt.Errorf("name too long: %d bytes (max 255)", len(result))
	}

	return result, nil
}

func BuildMessage(msg *Message) ([]byte, error) {
	var data []byte

	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[0:2], msg.Header.ID)
	binary.BigEndian.PutUint16(header[2:4], msg.Header.Flags)
	binary.BigEndian.PutUint16(header[4:6], uint16(len(msg.Questions)))
	binary.BigEndian.PutUint16(header[6:8], uint16(len(msg.Answers)))
	binary.BigEndian.PutUint16(header[8:10], uint16(len(msg.Authority)))
	binary.BigEndian.PutUint16(header[10:12], uint16(len(msg.Additional)))
	data = append(data, header...)

	for _, q := range msg.Questions {
		nameBytes, err := EncodeName(q.Name)
		if err != nil {
			return nil, fmt.Errorf("encode question name: %w", err)
		}
		data = append(data, nameBytes...)

		typeBytes := make([]byte, 2)
		binary.BigEndian.PutUint16(typeBytes, q.Type)
		data = append(data, typeBytes...)

		classBytes := make([]byte, 2)
		binary.BigEndian.PutUint16(classBytes, q.Class)
		data = append(data, classBytes...)
	}

	allRRs := [][]ResourceRecord{msg.Answers, msg.Authority, msg.Additional}
	for _, rrs := range allRRs {
		for _, rr := range rrs {
			nameBytes, err := EncodeName(rr.Name)
			if err != nil {
				return nil, fmt.Errorf("encode RR name: %w", err)
			}
			data = append(data, nameBytes...)

			typeBytes := make([]byte, 2)
			binary.BigEndian.PutUint16(typeBytes, rr.Type)
			data = append(data, typeBytes...)

			classBytes := make([]byte, 2)
			binary.BigEndian.PutUint16(classBytes, rr.Class)
			data = append(data, classBytes...)

			ttlBytes := make([]byte, 4)
			binary.BigEndian.PutUint32(ttlBytes, rr.TTL)
			data = append(data, ttlBytes...)

			dataLenBytes := make([]byte, 2)
			binary.BigEndian.PutUint16(dataLenBytes, uint16(len(rr.Data)))
			data = append(data, dataLenBytes...)

			data = append(data, rr.Data...)
		}
	}

	return data, nil
}

func BuildQuery(name string, qtype uint16) *Message {
	msg := &Message{
		Header: Header{
			ID:      uint16(12345),
			QDCount: 1,
		},
		Questions: []Question{
			{
				Name:  name,
				Type:  qtype,
				Class: ClassIN,
			},
		},
	}
	msg.Header.SetRD(true)
	return msg
}
