package resolver

import (
	"crypto/rand"
	"dns-resolver/cache"
	"dns-resolver/dns"
	"dns-resolver/transport"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"time"
)

var (
	ErrNXDOMAIN         = errors.New("domain does not exist")
	ErrMaxDepthExceeded = errors.New("maximum resolution depth exceeded")
	ErrNoNameservers    = errors.New("no nameservers found")
	ErrTimeout          = errors.New("query timeout")
)

type Resolver struct {
	cache       *cache.Cache
	transport   *transport.UDPTransport
	rootServers []string
}

func NewResolver() (*Resolver, error) {
	udpTransport, err := transport.NewUDPTransport()
	if err != nil {
		return nil, fmt.Errorf("create UDP transport: %w", err)
	}

	return &Resolver{
		cache:       cache.NewCache(),
		transport:   udpTransport,
		rootServers: RootServers,
	}, nil
}

func (r *Resolver) Resolve(name string, qtype uint16) ([]dns.ResourceRecord, error) {
	if err := validateDomainName(name); err != nil {
		return nil, fmt.Errorf("invalid domain name: %w", err)
	}

	key := r.cache.GenerateKey(name, qtype)
	if entry, ok := r.cache.Get(key); ok {
		log.Printf("Cache HIT: %s (type %d)", name, qtype)
		if entry.Negative {
			return nil, ErrNXDOMAIN
		}
		return entry.Records, nil
	}

	log.Printf("Cache MISS: %s (type %d)", name, qtype)

	records, err := r.ResolveIterative(name, qtype)

	if err == nil {
		minTTL := uint32(3600)
		for _, rr := range records {
			if rr.TTL < minTTL {
				minTTL = rr.TTL
			}
		}

		entry := &cache.CacheEntry{
			Records:   records,
			ExpiresAt: time.Now().Add(time.Duration(minTTL) * time.Second),
			Negative:  false,
		}
		r.cache.Set(key, entry)
	} else if err == ErrNXDOMAIN {
		entry := &cache.CacheEntry{
			Records:   nil,
			ExpiresAt: time.Now().Add(60 * time.Second),
			Negative:  true,
		}
		r.cache.Set(key, entry)
	}

	return records, err
}

func (r *Resolver) ResolveIterative(name string, qtype uint16) ([]dns.ResourceRecord, error) {
	servers := r.rootServers
	visited := make(map[string]bool)
	maxDepth := 30

	log.Printf("Starting iterative resolution for %s (type %d)", name, qtype)

	for depth := 0; depth < maxDepth; depth++ {
		log.Printf("Resolution depth %d, trying %d server(s)", depth, len(servers))

		var lastErr error
		for _, server := range servers {
			if visited[server] {
				log.Printf("Skipping already visited server: %s", server)
				continue
			}
			visited[server] = true

			log.Printf("Querying %s for %s", server, name)

			queryID := make([]byte, 2)
			if _, err := rand.Read(queryID); err != nil {
				log.Printf("Failed to generate query ID: %v", err)
				continue
			}
			id := uint16(queryID[0])<<8 | uint16(queryID[1])

			query := &dns.Message{
				Header: dns.Header{
					ID:      id,
					QDCount: 1,
				},
				Questions: []dns.Question{
					{
						Name:  name,
						Type:  qtype,
						Class: dns.ClassIN,
					},
				},
			}
			query.Header.SetRD(true)

			queryBytes, err := dns.BuildMessage(query)
			if err != nil {
				log.Printf("Failed to build query: %v", err)
				lastErr = err
				continue
			}

			startTime := time.Now()
			responseBytes, err := r.transport.SendQueryWithRetry(
				server, 53, queryBytes, 5*time.Second, 3,
			)
			queryDuration := time.Since(startTime)

			if err != nil {
				log.Printf("Query to %s failed after %v: %v", server, queryDuration, err)
				lastErr = err
				continue
			}

			log.Printf("Received response from %s in %v (%d bytes)", server, queryDuration, len(responseBytes))

			response, err := dns.ParseMessage(responseBytes)
			if err != nil {
				log.Printf("Failed to parse response from %s: %v", server, err)
				lastErr = err
				continue
			}

			if response.Header.ID != id {
				log.Printf("Query ID mismatch: expected %d, got %d", id, response.Header.ID)
				lastErr = fmt.Errorf("query ID mismatch")
				continue
			}

			if len(response.Answers) > 0 {
				log.Printf("Received %d answer(s)", len(response.Answers))
				var matchingAnswers []dns.ResourceRecord
				for _, ans := range response.Answers {
					if ans.Type == qtype {
						matchingAnswers = append(matchingAnswers, ans)
					}
				}
				if len(matchingAnswers) > 0 {
					log.Printf("Found %d matching answer(s) for %s", len(matchingAnswers), name)
					return matchingAnswers, nil
				}
			}

			rcode := response.Header.GetRCode()
			if rcode == dns.RCodeNXDomain {
				log.Printf("NXDOMAIN response for %s", name)
				return nil, ErrNXDOMAIN
			}

			if rcode != dns.RCodeSuccess {
				log.Printf("Error response code %d from %s", rcode, server)
				lastErr = fmt.Errorf("DNS error code %d", rcode)
				continue
			}

			if len(response.Authority) > 0 {
				log.Printf("Received referral with %d authority record(s)", len(response.Authority))
				nameservers := r.ExtractNameservers(response.Authority, response.Additional)
				if len(nameservers) > 0 {
					log.Printf("Extracted %d nameserver(s) from referral", len(nameservers))
					servers = nameservers
					break
				}
				log.Printf("No nameserver IPs found in referral")
			}

			if len(response.Answers) > 0 {
				log.Printf("Returning %d answer(s) (type may not match)", len(response.Answers))
				return response.Answers, nil
			}

			log.Printf("No answer or referral from %s", server)
		}

		if lastErr != nil && depth == 0 {
			continue
		}
		if lastErr != nil {
			return nil, fmt.Errorf("all servers failed at depth %d: %w", depth, lastErr)
		}
	}

	log.Printf("Maximum resolution depth (%d) exceeded for %s", maxDepth, name)
	return nil, ErrMaxDepthExceeded
}

func (r *Resolver) ExtractNameservers(authority []dns.ResourceRecord, additional []dns.ResourceRecord) []string {
	nsNames := make(map[string]bool)
	for _, rr := range authority {
		if rr.Type == dns.TypeNS {
			nsName := r.parseNameFromData(rr.Data)
			if nsName != "" {
				nsNames[strings.ToLower(nsName)] = true
			}
		}
	}

	if len(nsNames) == 0 {
		return nil
	}

	nsNameToIPs := make(map[string][]string)
	for _, rr := range additional {
		var ip string
		var nsName string

		if rr.Type == dns.TypeA && len(rr.Data) == 4 {
			ip = net.IP(rr.Data).String()
			nsName = strings.ToLower(rr.Name)
		} else if rr.Type == dns.TypeAAAA && len(rr.Data) == 16 {
			ip = net.IP(rr.Data).String()
			nsName = strings.ToLower(rr.Name)
		}

		if ip != "" && nsName != "" {
			if nsNames[nsName] {
				nsNameToIPs[nsName] = append(nsNameToIPs[nsName], ip)
			}
		}
	}

	var nsIPs []string
	ipSet := make(map[string]bool)

	for _, ips := range nsNameToIPs {
		for _, ip := range ips {
			if !ipSet[ip] {
				nsIPs = append(nsIPs, ip)
				ipSet[ip] = true
			}
		}
	}

	if len(nsIPs) > 0 {
		return nsIPs
	}

	var resolvedIPs []string
	for nsName := range nsNames {
		records, err := r.ResolveIterative(nsName, dns.TypeA)
		if err == nil {
			for _, rr := range records {
				if rr.Type == dns.TypeA && len(rr.Data) == 4 {
					ip := net.IP(rr.Data).String()
					if !ipSet[ip] {
						resolvedIPs = append(resolvedIPs, ip)
						ipSet[ip] = true
					}
				}
			}
		}
		records, err = r.ResolveIterative(nsName, dns.TypeAAAA)
		if err == nil {
			for _, rr := range records {
				if rr.Type == dns.TypeAAAA && len(rr.Data) == 16 {
					ip := net.IP(rr.Data).String()
					if !ipSet[ip] {
						resolvedIPs = append(resolvedIPs, ip)
						ipSet[ip] = true
					}
				}
			}
		}
	}

	return resolvedIPs
}

func (r *Resolver) parseNameFromData(data []byte) string {
	var labels []string
	pos := 0

	for pos < len(data) {
		length := int(data[pos])
		pos++

		if length == 0 {
			break
		}

		if pos+length > len(data) {
			return ""
		}

		label := string(data[pos : pos+length])
		labels = append(labels, label)
		pos += length
	}

	return strings.Join(labels, ".")
}

func validateDomainName(name string) error {
	if name == "" {
		return fmt.Errorf("domain name cannot be empty")
	}

	if len(name) > 253 {
		return fmt.Errorf("domain name too long: %d characters (max 253)", len(name))
	}

	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) > 63 {
			return fmt.Errorf("label too long: %s (%d bytes, max 63)", label, len(label))
		}
		if len(label) == 0 && name != "." {
			return fmt.Errorf("empty label in domain name")
		}
	}

	return nil
}

func (r *Resolver) Close() error {
	return r.transport.Close()
}
