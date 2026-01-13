package dns

type Message struct {
	Header     Header
	Questions  []Question
	Answers    []ResourceRecord
	Authority  []ResourceRecord
	Additional []ResourceRecord
}

type Header struct {
	ID      uint16
	Flags   uint16
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

type ResourceRecord struct {
	Name    string
	Type    uint16
	Class   uint16
	TTL     uint32
	DataLen uint16
	Data    []byte
}

func (h *Header) IsResponse() bool {
	return (h.Flags & FlagQR) != 0
}

func (h *Header) GetRCode() uint8 {
	return uint8(h.Flags & 0x000F)
}

func (h *Header) SetRCode(rcode uint8) {
	h.Flags = (h.Flags & 0xFFF0) | uint16(rcode&0x0F)
}

func (h *Header) SetQR(isResponse bool) {
	if isResponse {
		h.Flags |= FlagQR
	} else {
		h.Flags &^= FlagQR
	}
}

func (h *Header) SetRD(desired bool) {
	if desired {
		h.Flags |= FlagRD
	} else {
		h.Flags &^= FlagRD
	}
}
