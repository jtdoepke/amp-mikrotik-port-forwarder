package filter

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompileGlob(t *testing.T) {
	tests := []struct {
		pattern string
		matches []string
		noMatch []string
	}{
		{"GameServer*", []string{"GameServer1", "GameServerABC"}, []string{"MyGameServer", "gameserver1"}},
		{"*Server*", []string{"GameServer1", "MyServerApp", "Server"}, []string{"Game", "Srv"}},
		{"Server?", []string{"Server1", "ServerA"}, []string{"Server", "Server12"}},
		{"Game.Server", []string{"Game.Server"}, []string{"GameXServer", "Game Server"}},
		{"exact", []string{"exact"}, []string{"exactly", "notexact"}},
		{"*", []string{"anything", "", "Game Server 1"}, nil},
		{"???", []string{"abc", "123"}, []string{"ab", "abcd"}},
	}

	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			p, err := Compile(tt.pattern)
			require.NoError(t, err)
			assert.Equal(t, PatternGlob, p.Type)

			for _, m := range tt.matches {
				assert.True(t, p.Match(m), "expected %q to match %q", tt.pattern, m)
			}
			for _, m := range tt.noMatch {
				assert.False(t, p.Match(m), "expected %q to NOT match %q", tt.pattern, m)
			}
		})
	}
}

func TestCompileRegex(t *testing.T) {
	tests := []struct {
		pattern string
		matches []string
		noMatch []string
	}{
		{"/^Game.*$/", []string{"GameServer1", "Game"}, []string{"MyGame", "game"}},
		{"/(?i)game/", []string{"Game", "game", "GAME", "MyGame"}, []string{"Server"}},
		{"/Server[0-9]+/", []string{"Server1", "Server123"}, []string{"ServerABC", "Server"}},
		{"/test:pattern/", []string{"test:pattern", "mytest:pattern"}, []string{"testpattern"}},
	}

	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			p, err := Compile(tt.pattern)
			require.NoError(t, err)
			assert.Equal(t, PatternRegex, p.Type)

			for _, m := range tt.matches {
				assert.True(t, p.Match(m), "expected %q to match %q", tt.pattern, m)
			}
			for _, m := range tt.noMatch {
				assert.False(t, p.Match(m), "expected %q to NOT match %q", tt.pattern, m)
			}
		})
	}
}

func TestCompileInvalidRegex(t *testing.T) {
	_, err := Compile("/[invalid/")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid regex")
}

func TestCompileEdgeCases(t *testing.T) {
	// Single slash is treated as glob, not regex
	p, err := Compile("/")
	require.NoError(t, err)
	assert.Equal(t, PatternGlob, p.Type)
	assert.True(t, p.Match("/"))

	// Empty string between slashes is treated as glob
	p, err = Compile("//")
	require.NoError(t, err)
	assert.Equal(t, PatternGlob, p.Type)

	// Pattern with special regex chars treated as glob
	p, err = Compile("Game[1]")
	require.NoError(t, err)
	assert.Equal(t, PatternGlob, p.Type)
	assert.True(t, p.Match("Game[1]"))
	assert.False(t, p.Match("Game1"))
}

func TestPatternOriginal(t *testing.T) {
	p, err := Compile("Test*")
	require.NoError(t, err)
	assert.Equal(t, "Test*", p.Original)

	p, err = Compile("/regex/")
	require.NoError(t, err)
	assert.Equal(t, "/regex/", p.Original)
}
