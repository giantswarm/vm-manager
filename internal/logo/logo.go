// Package logo holds the vm-manager logo and advertises it as the MCP icon
// (serverInfo.icons) of vm-manager's MCP server, which muster shows for the
// server (its MCPServer's status.icon). docs/assets carries the same two files
// for the README; the package's test keeps them identical.
package logo

import (
	_ "embed"

	brandmcpgo "github.com/giantswarm/mcp-toolkit/brand/mcpgo"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

var (
	// light is the logo for a light background: a navy V with a white
	// dashed outline inside.
	//
	//go:embed logo.svg
	light []byte

	// dark is its variant for a dark background: the V light, the outline navy.
	//
	//go:embed logo-dark.svg
	dark []byte
)

// Icons returns the logo as MCP icons, the light-background variant first.
func Icons() []mcp.Icon {
	return []mcp.Icon{icon(light, mcp.IconThemeLight), icon(dark, mcp.IconThemeDark)}
}

// WithIcons returns a server option that sets [Icons] as the server's icons.
func WithIcons() server.ServerOption {
	return server.WithIcons(Icons()...)
}

func icon(svg []byte, theme mcp.IconTheme) mcp.Icon {
	i := brandmcpgo.Icon(svg)
	i.Theme = theme
	return i
}
