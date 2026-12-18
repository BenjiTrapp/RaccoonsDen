package vscodeext

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http"
	"strings"
)

// MaxIconBytes caps an operator-supplied icon. 512 KiB is generous for a
// 128x128 marketplace icon and still keeps a .vsix from ballooning on an
// upload this package cannot otherwise bound.
const MaxIconBytes = 512 * 1024

// iconPath is where Tree() writes a non-empty Icon inside the extension
// tree — unconditionally, before VSIX() has had a chance to accept or
// refuse it (Ruling F3) — following the real marketplace's own convention
// of a flat "icon.png" at the extension's root. It is also the value
// Manifest() renders into package.json's "icon" field and the path
// vsixManifestXML() declares as the Icons.Default asset, so the file, the
// manifest and the OPC asset list cannot name three different things. The
// name is fixed: an operator who uploads a GIF or JPEG that passes VSIX()'s
// image sniff gets those bytes written under a ".png" name, which the card
// states rather than converting the image.
const iconPath = "icon.png"

// iconAssetType is the OPC asset type a real vsce-built .vsix declares its
// marketplace icon under.
const iconAssetType = "Microsoft.VisualStudio.Services.Icons.Default"

const (
	contentTypesPath = "[Content_Types].xml"
	vsixManifestPath = "extension.vsixmanifest"
	extensionPrefix  = "extension/"
)

// Tree returns the extension's file tree as relative-path → bytes: exactly
// what plan 2's apply writes to disk, and what VSIX() packages under an
// extension/ prefix. An icon-free Options produces exactly two entries,
// "package.json" and the path named by the Main constant; an Options with a
// non-empty Icon adds a third, at iconPath. Tree does not validate Icon —
// that is VSIX()'s job (Ruling F3) — so a Tree() call on its own never
// refuses an icon regardless of its bytes.
func (o Options) Tree() (map[string][]byte, error) {
	manifest, err := o.Manifest()
	if err != nil {
		return nil, err
	}
	body, err := o.ActivationBody()
	if err != nil {
		return nil, err
	}
	tree := map[string][]byte{
		"package.json": manifest,
		Main:           body,
	}
	if len(o.Icon) > 0 {
		tree[iconPath] = o.Icon
	}
	return tree, nil
}

// LureURI returns the vscode:// URI that, when a victim opens it, asks the
// editor to install this extension by identifier. It derives from ID(), the
// same lower-cased call DirName() derives from (Ruling F4): a mixed-case
// Publisher like "MyCorp" folds to the one identifier both the installed
// directory and this URI name, so they can never disagree about which
// extension they mean.
func (o Options) LureURI() (string, error) {
	id, err := o.ID()
	if err != nil {
		return "", err
	}
	return "vscode://" + id, nil
}

// validateIcon refuses what VSIX() must not package: an icon over
// MaxIconBytes, or one whose sniffed content is not an image. The sniff
// reads icon's own leading bytes through http.DetectContentType rather than
// trusting name — a caller-supplied filename is not evidence of what the
// bytes actually are, the same reason handleInitAccessClickFix's own logo
// upload (pkg/webweapon/logo.go) never trusts a filename for type either.
func validateIcon(icon []byte, name string) error {
	if len(icon) > MaxIconBytes {
		return fmt.Errorf("vscodeext: icon is %d bytes, over the %d-byte cap", len(icon), MaxIconBytes)
	}
	contentType := http.DetectContentType(icon)
	if !strings.HasPrefix(contentType, "image/") {
		label := name
		if label == "" {
			label = "the icon"
		}
		return fmt.Errorf("vscodeext: %s is not a recognised image (sniffed as %q)", label, contentType)
	}
	return nil
}

// xmlEscape escapes the five characters an XML attribute or text node
// cannot carry literally. Hand-rolled rather than encoding/xml's own
// marshaller because vsixManifestXML builds a fixed, hand-written document
// shape rather than marshalling a Go struct.
var xmlEscapeReplacer = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
	"'", "&apos;",
)

func xmlEscape(s string) string {
	return xmlEscapeReplacer.Replace(s)
}

// vsixManifestXML renders extension.vsixmanifest: the OPC-package metadata a
// real .vsix carries alongside package.json. Identity's Id is the
// lower-cased name manifestName() returns — the same single source
// package.json's own "name" reads, because one .vsix carrying two
// disagreeing identity documents is what this file did before: Manifest()
// lower-cased and this function wrote the raw Options.Name, so a mixed-case
// input (which Ruling F4 deliberately legalises) produced name "helper"
// against Identity Id="Helper". Publisher is the operator's own casing in
// both documents, for the same Ruling F4 reason real marketplace manifests
// carry mixed-case publishers; Id and Publisher stay the two separate
// fields a real vsixmanifest uses rather than ID()'s joined form, which has
// no attribute of its own there.
//
// DisplayName falls back to Name when empty, which Manifest() deliberately
// does not do (it marks package.json's "displayName" omitempty instead).
// The two documents differ because their readers do: VS Code falls back to
// package.json's "name" itself when "displayName" is absent, so omitting
// the field there costs nothing and avoids writing a value the operator
// never supplied — whereas <DisplayName> is an element this hand-built OPC
// document always emits, and emitting it empty would render as a blank
// name rather than as an absent one.
//
// The Icons.Default asset is emitted only when there is an icon to point
// at: an asset naming a file the archive does not carry is a broken
// package, and the marketplace reads this list.
func (o Options) vsixManifestXML() ([]byte, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	displayName := o.DisplayName
	if displayName == "" {
		displayName = o.Name
	}

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	b.WriteString(`<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">` + "\n")
	b.WriteString("  <Metadata>\n")
	fmt.Fprintf(&b, "    <Identity Language=\"en-US\" Id=\"%s\" Version=\"%s\" Publisher=\"%s\"/>\n",
		xmlEscape(o.manifestName()), xmlEscape(o.Version), xmlEscape(o.Publisher))
	fmt.Fprintf(&b, "    <DisplayName>%s</DisplayName>\n", xmlEscape(displayName))
	fmt.Fprintf(&b, "    <Description xml:space=\"preserve\">%s</Description>\n", xmlEscape(o.Description))
	b.WriteString("  </Metadata>\n")
	b.WriteString("  <Installation>\n")
	b.WriteString("    <InstallationTarget Id=\"Microsoft.VisualStudio.Code\"/>\n")
	b.WriteString("  </Installation>\n")
	b.WriteString("  <Dependencies/>\n")
	b.WriteString("  <Assets>\n")
	fmt.Fprintf(&b, "    <Asset Type=\"Microsoft.VisualStudio.Code.Manifest\" Path=\"%spackage.json\" Addressable=\"true\"/>\n", extensionPrefix)
	if len(o.Icon) > 0 {
		fmt.Fprintf(&b, "    <Asset Type=\"%s\" Path=\"%s\" Addressable=\"true\"/>\n",
			iconAssetType, zipEntryName(iconPath))
	}
	b.WriteString("  </Assets>\n")
	b.WriteString("</PackageManifest>\n")
	return []byte(b.String()), nil
}

// contentTypesXML renders [Content_Types].xml, the OPC package's own
// extension-to-MIME-type default table. hasIcon controls whether the ".png"
// default is emitted; the tree's other two file extensions (.json for
// package.json, .js for the Main-named activation body) are always present.
func contentTypesXML(hasIcon bool) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	b.WriteString(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` + "\n")
	b.WriteString(`  <Default Extension="vsixmanifest" ContentType="text/xml"/>` + "\n")
	b.WriteString(`  <Default Extension="json" ContentType="application/json"/>` + "\n")
	b.WriteString(`  <Default Extension="js" ContentType="application/javascript"/>` + "\n")
	if hasIcon {
		b.WriteString(`  <Default Extension="png" ContentType="image/png"/>` + "\n")
	}
	b.WriteString(`</Types>` + "\n")
	return []byte(b.String())
}

// writeZipEntry creates name in zw and writes data to it, wrapping either
// failure with the entry name that caused it.
func writeZipEntry(zw *zip.Writer, name string, data []byte) error {
	w, err := zw.Create(name)
	if err != nil {
		return fmt.Errorf("vscodeext: creating %s in vsix archive: %w", name, err)
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("vscodeext: writing %s in vsix archive: %w", name, err)
	}
	return nil
}

// zipEntryName maps a Tree() key to the entry name it goes under inside the
// .vsix. It strips a leading "./" before prefixing: Main is "./extension.js"
// and must stay exactly that as a Tree() key, because plan 2's apply writes
// that tree to disk and package.json's "main" field has to keep naming the
// same file (Ruling F2) — but a zip entry name is a path, and
// "extension/./extension.js" is not the shape a real .vsix carries. The
// normalisation therefore lives here, at the archive boundary only, and
// never touches the map key itself.
func zipEntryName(name string) string {
	return extensionPrefix + strings.TrimPrefix(name, "./")
}

// VSIX renders the installable .vsix: a zip with [Content_Types].xml and
// extension.vsixmanifest at its root, and every Tree() entry underneath an
// extension/ prefix, normalised by zipEntryName — the layout a real VS Code
// .vsix uses, which is why `code --install-extension` and the marketplace's
// own installer both expect it. An Icon is validated here, not in Tree()
// (Ruling F3 / Review Focus 5): refused if it is over MaxIconBytes or does
// not sniff as an image. This is the only place that check can apply,
// because this is the only function that packages an icon into anything.
func (o Options) VSIX() ([]byte, error) {
	tree, err := o.Tree()
	if err != nil {
		return nil, err
	}
	if len(o.Icon) > 0 {
		if err := validateIcon(o.Icon, o.IconName); err != nil {
			return nil, err
		}
	}

	manifestXML, err := o.vsixManifestXML()
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	if err := writeZipEntry(zw, contentTypesPath, contentTypesXML(len(o.Icon) > 0)); err != nil {
		return nil, err
	}
	if err := writeZipEntry(zw, vsixManifestPath, manifestXML); err != nil {
		return nil, err
	}
	for name, data := range tree {
		if err := writeZipEntry(zw, zipEntryName(name), data); err != nil {
			return nil, err
		}
	}

	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("vscodeext: closing vsix archive: %w", err)
	}
	return buf.Bytes(), nil
}
