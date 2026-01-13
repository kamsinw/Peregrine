package cache

import (
	"dns-resolver/dns"
	"fmt"
	"strings"
	"sync"
	"time"
)

type CacheEntry struct {
	Records   []dns.ResourceRecord
	ExpiresAt time.Time
	Negative  bool
}

type Cache struct {
	entries sync.Map
}

func NewCache() *Cache {
	c := &Cache{}
	go c.cleanupLoop()
	return c
}

func (c *Cache) Get(key string) (*CacheEntry, bool) {
	entry, ok := c.entries.Load(key)
	if !ok {
		return nil, false
	}

	e := entry.(*CacheEntry)
	if time.Now().After(e.ExpiresAt) {
		c.entries.Delete(key)
		return nil, false
	}

	return e, true
}

func (c *Cache) Set(key string, entry *CacheEntry) {
	c.entries.Store(key, entry)
}

func (c *Cache) GenerateKey(name string, qtype uint16) string {
	return fmt.Sprintf("%s:%d", strings.ToLower(name), qtype)
}

func (c *Cache) cleanupLoop() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		c.cleanup()
	}
}

func (c *Cache) cleanup() {
	now := time.Now()
	c.entries.Range(func(key, value interface{}) bool {
		entry := value.(*CacheEntry)
		if now.After(entry.ExpiresAt) {
			c.entries.Delete(key)
		}
		return true
	})
}
