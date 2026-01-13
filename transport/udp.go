package transport

import (
	"fmt"
	"net"
	"time"
)

type UDPTransport struct {
	conn *net.UDPConn
}

func NewUDPTransport() (*UDPTransport, error) {
	addr, err := net.ResolveUDPAddr("udp", ":0")
	if err != nil {
		return nil, fmt.Errorf("resolve UDP addr: %w", err)
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen UDP: %w", err)
	}

	return &UDPTransport{conn: conn}, nil
}

func (t *UDPTransport) SendQuery(server string, port int, msg []byte, timeout time.Duration) ([]byte, error) {
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", server, port))
	if err != nil {
		return nil, fmt.Errorf("resolve server address: %w", err)
	}

	if err := t.conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("set write deadline: %w", err)
	}

	_, err = t.conn.WriteToUDP(msg, addr)
	if err != nil {
		return nil, fmt.Errorf("write UDP: %w", err)
	}

	if err := t.conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("set read deadline: %w", err)
	}

	buffer := make([]byte, 4096)
	n, _, err := t.conn.ReadFromUDP(buffer)
	if err != nil {
		return nil, fmt.Errorf("read UDP: %w", err)
	}

	return buffer[:n], nil
}

func (t *UDPTransport) SendQueryWithRetry(server string, port int, msg []byte, timeout time.Duration, maxRetries int) ([]byte, error) {
	var lastErr error

	for attempt := 0; attempt < maxRetries; attempt++ {
		response, err := t.SendQuery(server, port, msg, timeout)
		if err == nil {
			return response, nil
		}

		lastErr = err

		if attempt < maxRetries-1 {
			backoff := time.Duration(1<<uint(attempt)) * time.Second
			time.Sleep(backoff)
		}
	}

	return nil, fmt.Errorf("failed after %d attempts: %w", maxRetries, lastErr)
}

func (t *UDPTransport) Close() error {
	if t.conn != nil {
		return t.conn.Close()
	}
	return nil
}
