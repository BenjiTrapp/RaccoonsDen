package lots

import (
	"context"
	"net/http"
)

// notionVersion is the Notion API version pinned in the required Notion-Version
// header.
const notionVersion = "2022-06-28"

// NotionBackend relays messages through the children of a Notion block (a page
// or a container block). Post appends a paragraph block; Read lists the block's
// children and returns each paragraph's text. Traffic goes to api.notion.com.
//
// Auth is an internal integration token (secret_…) shared with the block.
// Rest-gaps: Notion caps a rich_text run at 2000 characters, so a single
// message must stay under that (larger payloads should use a higher-bandwidth
// backend); Read does not follow the has_more/next_cursor pagination (reads the
// first page of children); blocks are not deleted after reading (dedup handled
// by the Channel/Beacon layer).
type NotionBackend struct {
	Token      string       // integration token
	BlockID    string       // page/block whose children carry messages
	Version    string       // Notion-Version header (default notionVersion)
	BaseURL    string       // API base (default https://api.notion.com)
	HTTPClient *http.Client // optional; defaults to the uTLS client
}

// NewNotionBackend builds a Notion backend for the given parent block/page ID.
func NewNotionBackend(token, blockID string) *NotionBackend {
	return &NotionBackend{Token: token, BlockID: blockID, Version: notionVersion, BaseURL: "https://api.notion.com"}
}

func (n *NotionBackend) Name() string { return "notion:" + n.BlockID }

func (n *NotionBackend) client() *http.Client { return clientFor(n.HTTPClient, n.BaseURL) }

func (n *NotionBackend) headers() map[string]string {
	ver := n.Version
	if ver == "" {
		ver = notionVersion
	}
	return bearer(n.Token, map[string]string{"Notion-Version": ver})
}

// paragraph builds a Notion paragraph block carrying content in a single
// rich_text run.
func paragraph(content string) map[string]any {
	return map[string]any{
		"object": "block",
		"type":   "paragraph",
		"paragraph": map[string]any{
			"rich_text": []map[string]any{
				{"type": "text", "text": map[string]any{"content": content}},
			},
		},
	}
}

func (n *NotionBackend) Post(ctx context.Context, content string) error {
	u := n.BaseURL + "/v1/blocks/" + n.BlockID + "/children"
	body := map[string]any{"children": []map[string]any{paragraph(content)}}
	return doJSON(ctx, n.client(), http.MethodPatch, u, n.headers(), body, nil)
}

func (n *NotionBackend) Read(ctx context.Context) ([]string, error) {
	u := n.BaseURL + "/v1/blocks/" + n.BlockID + "/children?page_size=100"
	var resp struct {
		Results []struct {
			Type      string `json:"type"`
			Paragraph struct {
				RichText []struct {
					PlainText string `json:"plain_text"`
					Text      struct {
						Content string `json:"content"`
					} `json:"text"`
				} `json:"rich_text"`
			} `json:"paragraph"`
		} `json:"results"`
	}
	if err := doJSON(ctx, n.client(), http.MethodGet, u, n.headers(), nil, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range resp.Results {
		if r.Type != "paragraph" {
			continue
		}
		var s string
		for _, rt := range r.Paragraph.RichText {
			// plain_text is what the API returns on read; text.content is the
			// mirror used on write. Prefer plain_text, fall back to content.
			if rt.PlainText != "" {
				s += rt.PlainText
			} else {
				s += rt.Text.Content
			}
		}
		if s != "" {
			out = append(out, s)
		}
	}
	return out, nil
}
