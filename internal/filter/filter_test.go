package filter

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNew(t *testing.T) {
	cfg, err := New(
		[]string{"Test*", "/^ADS/"},
		[]string{"GameServer1:22", "*:8080"},
	)
	require.NoError(t, err)
	assert.Len(t, cfg.ExcludeInstances, 2)
	assert.Len(t, cfg.ExcludePorts, 2)
}

func TestNewEmpty(t *testing.T) {
	cfg, err := New(nil, nil)
	require.NoError(t, err)
	assert.Empty(t, cfg.ExcludeInstances)
	assert.Empty(t, cfg.ExcludePorts)
}

func TestNewInvalidInstancePattern(t *testing.T) {
	_, err := New([]string{"/[invalid/"}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "instance exclusion")
}

func TestNewInvalidPortExclusion(t *testing.T) {
	tests := []struct {
		name    string
		spec    string
		errPart string
	}{
		{"no colon", "GameServer22", "missing port separator"},
		{"empty instance", ":22", "empty instance pattern"},
		{"invalid port", "GameServer:abc", "invalid port number"},
		{"port too high", "GameServer:99999", "out of range"},
		{"port zero", "GameServer:0", "out of range"},
		{"negative port", "GameServer:-1", "out of range"},
		{"invalid regex", "/[invalid/:22", "invalid regex"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(nil, []string{tt.spec})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errPart)
		})
	}
}

func TestShouldExcludeInstance(t *testing.T) {
	cfg, err := New([]string{"Test*", "ADS*"}, nil)
	require.NoError(t, err)

	tests := []struct {
		instanceName string
		friendlyName string
		excluded     bool
	}{
		{"TestServer1", "My Test Server", true},  // instanceName matches
		{"GameServer1", "TestGame", true},        // friendlyName matches
		{"GameServer1", "My Game Server", false}, // neither matches
		{"ADS01", "Control Panel", true},         // instanceName matches
		{"Server", "ADS Control", true},          // friendlyName matches
		{"Production", "Live Server", false},     // neither matches
	}

	for _, tt := range tests {
		name := tt.instanceName + "/" + tt.friendlyName
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.excluded, cfg.ShouldExcludeInstance(tt.instanceName, tt.friendlyName))
		})
	}
}

func TestShouldExcludeInstanceWithRegex(t *testing.T) {
	cfg, err := New([]string{"/(?i)test/", "/^ADS[0-9]+$/"}, nil)
	require.NoError(t, err)

	tests := []struct {
		instanceName string
		friendlyName string
		excluded     bool
	}{
		{"TestServer", "Game", true},  // case-insensitive match
		{"testserver", "Game", true},  // lowercase
		{"TESTSERVER", "Game", true},  // uppercase
		{"ADS01", "Control", true},    // regex match
		{"ADS123", "Control", true},   // regex match
		{"ADS", "Control", false},     // no digits, doesn't match
		{"MyADS01", "Control", false}, // prefix, doesn't match anchored regex
	}

	for _, tt := range tests {
		name := tt.instanceName + "/" + tt.friendlyName
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.excluded, cfg.ShouldExcludeInstance(tt.instanceName, tt.friendlyName))
		})
	}
}

func TestShouldExcludePort(t *testing.T) {
	cfg, err := New(nil, []string{"GameServer1:22", "*Server*:8080"})
	require.NoError(t, err)

	tests := []struct {
		instanceName string
		friendlyName string
		port         int
		excluded     bool
	}{
		{"GameServer1", "Game 1", 22, true},     // exact match
		{"GameServer1", "Game 1", 25565, false}, // wrong port
		{"GameServer2", "Game 2", 22, false},    // wrong instance
		{"TestServer", "Test", 8080, true},      // glob match
		{"MyServer", "My", 8080, true},          // glob match
		{"MyServerApp", "App", 8080, true},      // glob match
		{"Client", "Client", 8080, false},       // no match
		{"Game", "TestServer", 8080, true},      // friendlyName matches
	}

	for _, tt := range tests {
		name := fmt.Sprintf("%s:%d", tt.instanceName, tt.port)
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.excluded, cfg.ShouldExcludePort(tt.instanceName, tt.friendlyName, tt.port))
		})
	}
}

func TestShouldExcludePortWithRegex(t *testing.T) {
	cfg, err := New(nil, []string{"/^Game/:22", "/(?i)server/:8080"})
	require.NoError(t, err)

	tests := []struct {
		instanceName string
		friendlyName string
		port         int
		excluded     bool
	}{
		{"GameServer1", "GS1", 22, true},  // regex match
		{"MyGame", "MG", 22, false},       // regex anchored, no match
		{"TestServer", "TS", 8080, true},  // case-insensitive match
		{"testserver", "ts", 8080, true},  // lowercase
		{"Client", "CLIENT", 8080, false}, // no match
	}

	for _, tt := range tests {
		name := fmt.Sprintf("%s:%d", tt.instanceName, tt.port)
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.excluded, cfg.ShouldExcludePort(tt.instanceName, tt.friendlyName, tt.port))
		})
	}
}

func TestNilConfig(t *testing.T) {
	var cfg *Config
	assert.False(t, cfg.ShouldExcludeInstance("any", "name"))
	assert.False(t, cfg.ShouldExcludePort("any", "name", 22))
}

func TestParsePortExclusionWithColonInRegex(t *testing.T) {
	// Regex patterns may contain colons, so we use the last colon as separator
	cfg, err := New(nil, []string{"/test:pattern/:22"})
	require.NoError(t, err)
	require.Len(t, cfg.ExcludePorts, 1)

	assert.Equal(t, 22, cfg.ExcludePorts[0].Port)
	assert.True(t, cfg.ExcludePorts[0].InstancePattern.Match("test:pattern"))
	assert.True(t, cfg.ExcludePorts[0].InstancePattern.Match("mytest:pattern"))
}

func TestWildcardPortExclusion(t *testing.T) {
	// Exclude port 22 from all instances
	cfg, err := New(nil, []string{"*:22"})
	require.NoError(t, err)

	assert.True(t, cfg.ShouldExcludePort("AnyInstance", "Any Name", 22))
	assert.True(t, cfg.ShouldExcludePort("Another", "Server", 22))
	assert.False(t, cfg.ShouldExcludePort("AnyInstance", "Any Name", 23))
}
