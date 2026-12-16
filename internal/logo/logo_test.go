package logo

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const dataURIPrefix = "data:image/svg+xml;base64,"

// musterIconLimit is the longest data: URI muster keeps as an MCPServer's
// status.icon.
const musterIconLimit = 64 << 10

// TestDocsAssetsAreTheEmbeddedLogo keeps the README's logo and the MCP icon
// one logo: docs/assets holds the same bytes as this package.
func TestDocsAssetsAreTheEmbeddedLogo(t *testing.T) {
	assets := os.DirFS("../../docs/assets")
	for file, embedded := range map[string][]byte{"logo.svg": light, "logo-dark.svg": dark} {
		docs, err := fs.ReadFile(assets, file)
		require.NoError(t, err)
		assert.True(t, bytes.Equal(docs, embedded), "docs/assets/%s differs from internal/logo/%s", file, file)
	}
}

func TestIcons(t *testing.T) {
	icons := Icons()
	require.Len(t, icons, 2)
	assert.Equal(t, mcp.IconThemeLight, icons[0].Theme, "the light-background variant comes first")
	assert.Equal(t, mcp.IconThemeDark, icons[1].Theme)

	for i, want := range [][]byte{light, dark} {
		icon := icons[i]
		assert.Equal(t, "image/svg+xml", icon.MIMEType)
		assert.Equal(t, []string{"any"}, icon.Sizes)
		require.True(t, strings.HasPrefix(icon.Src, dataURIPrefix), icon.Src)
		assert.LessOrEqual(t, len(icon.Src), musterIconLimit)

		got, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(icon.Src, dataURIPrefix))
		require.NoError(t, err)
		assert.Equal(t, want, got)

		var root struct {
			XMLName xml.Name
		}
		require.NoError(t, xml.Unmarshal(got, &root))
		assert.Equal(t, xml.Name{Space: "http://www.w3.org/2000/svg", Local: "svg"}, root.XMLName)
	}
}
