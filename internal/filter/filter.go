package filter

import (
	"fmt"
	"strconv"
	"strings"
)

// Config holds compiled filter patterns.
type Config struct {
	ExcludeInstances []*Pattern       // Patterns to match InstanceName or FriendlyName
	ExcludePorts     []*PortExclusion // Instance:port exclusions
}

// PortExclusion represents an instance:port exclusion rule.
type PortExclusion struct {
	InstancePattern *Pattern
	Port            int
}

// New creates a filter Config from raw pattern strings.
func New(excludeInstances, excludePorts []string) (*Config, error) {
	cfg := &Config{}

	// Compile instance exclusion patterns
	for _, pat := range excludeInstances {
		p, err := Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("invalid instance exclusion pattern: %w", err)
		}
		cfg.ExcludeInstances = append(cfg.ExcludeInstances, p)
	}

	// Parse and compile port exclusion patterns
	for _, spec := range excludePorts {
		pe, err := parsePortExclusion(spec)
		if err != nil {
			return nil, fmt.Errorf("invalid port exclusion %q: %w", spec, err)
		}
		cfg.ExcludePorts = append(cfg.ExcludePorts, pe)
	}

	return cfg, nil
}

// parsePortExclusion parses "instance:port" format.
func parsePortExclusion(spec string) (*PortExclusion, error) {
	// Find the last colon to split instance pattern from port
	// This handles cases like "/regex:pattern/:22"
	lastColon := strings.LastIndex(spec, ":")
	if lastColon == -1 {
		return nil, fmt.Errorf("missing port separator ':'")
	}

	instancePat := spec[:lastColon]
	portStr := spec[lastColon+1:]

	if instancePat == "" {
		return nil, fmt.Errorf("empty instance pattern")
	}

	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("invalid port number %q: %w", portStr, err)
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("port %d out of range (1-65535)", port)
	}

	pattern, err := Compile(instancePat)
	if err != nil {
		return nil, err
	}

	return &PortExclusion{
		InstancePattern: pattern,
		Port:            port,
	}, nil
}

// ShouldExcludeInstance returns true if the instance should be excluded.
func (c *Config) ShouldExcludeInstance(instanceName, friendlyName string) bool {
	if c == nil {
		return false
	}
	for _, p := range c.ExcludeInstances {
		if p.Match(instanceName) || p.Match(friendlyName) {
			return true
		}
	}
	return false
}

// ShouldExcludePort returns true if the specific port should be excluded for this instance.
func (c *Config) ShouldExcludePort(instanceName, friendlyName string, port int) bool {
	if c == nil {
		return false
	}
	for _, pe := range c.ExcludePorts {
		if pe.Port == port {
			if pe.InstancePattern.Match(instanceName) || pe.InstancePattern.Match(friendlyName) {
				return true
			}
		}
	}
	return false
}
