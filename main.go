package main

import (
	"dns-resolver/dns"
	"dns-resolver/resolver"
	"fmt"
	"log"
	"net"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s <domain> [type]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  domain: domain name to resolve (e.g., example.com)\n")
		fmt.Fprintf(os.Stderr, "  type: record type (A or AAAA, default: A)\n")
		os.Exit(1)
	}

	domain := os.Args[1]
	qtype := dns.TypeA

	if len(os.Args) >= 3 {
		switch os.Args[2] {
		case "A", "a":
			qtype = dns.TypeA
		case "AAAA", "aaaa":
			qtype = dns.TypeAAAA
		default:
			log.Fatalf("Unknown record type: %s (use A or AAAA)", os.Args[2])
		}
	}

	r, err := resolver.NewResolver()
	if err != nil {
		log.Fatalf("Failed to create resolver: %v", err)
	}
	defer r.Close()

	fmt.Printf("Resolving %s (type %d)...\n", domain, qtype)
	records, err := r.Resolve(domain, qtype)
	if err != nil {
		log.Fatalf("Resolution failed: %v", err)
	}

	fmt.Printf("\nFound %d record(s):\n", len(records))
	for i, rr := range records {
		fmt.Printf("\nRecord %d:\n", i+1)
		fmt.Printf("  Name: %s\n", rr.Name)
		fmt.Printf("  Type: %d", rr.Type)
		switch rr.Type {
		case dns.TypeA:
			fmt.Printf(" (A)")
		case dns.TypeAAAA:
			fmt.Printf(" (AAAA)")
		case dns.TypeNS:
			fmt.Printf(" (NS)")
		}
		fmt.Printf("\n")
		fmt.Printf("  Class: %d\n", rr.Class)
		fmt.Printf("  TTL: %d seconds\n", rr.TTL)

		switch rr.Type {
		case dns.TypeA:
			if len(rr.Data) == 4 {
				ip := net.IP(rr.Data)
				fmt.Printf("  Address: %s\n", ip.String())
			}
		case dns.TypeAAAA:
			if len(rr.Data) == 16 {
				ip := net.IP(rr.Data)
				fmt.Printf("  Address: %s\n", ip.String())
			}
		case dns.TypeNS:
			fmt.Printf("  Nameserver: %s\n", string(rr.Data))
		default:
			fmt.Printf("  Data: %v\n", rr.Data)
		}
	}
}
