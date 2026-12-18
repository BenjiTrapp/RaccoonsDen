package armory

import (
	"internal/sync-mesh/pkg/bof/busybof"
)

type EmbeddedProvider struct{}

func NewEmbeddedProvider() *EmbeddedProvider {
	return &EmbeddedProvider{}
}

func (p *EmbeddedProvider) Name() Source {
	return SourceEmbedded
}

func (p *EmbeddedProvider) List() ([]Entry, error) {
	tools := busybof.ListTools()
	entries := make([]Entry, 0, len(tools))
	for _, t := range tools {
		entries = append(entries, Entry{
			Name:        t.CommandName,
			Description: t.Description,
			Author:      "BusyBOF",
			Source:      SourceEmbedded,
			Arch:        RuntimeArch(),
			OS:          OSLinux,
			Format:      FormatELF,
			EntryPoint:  "go",
			Tags:        []string{"busybof", "embedded"},
			Cached:      true,
		})
	}
	return entries, nil
}

func (p *EmbeddedProvider) Fetch(name string) ([]byte, error) {
	return busybof.GetBOF(name)
}
