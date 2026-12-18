package bloodhound

// BloodHound Community Edition ingest JSON structs + file/zip writers.
//
// Shapes are taken from SharpHound CE (OutputTypes/*) and validated against the
// BloodHound server-side `ein` ingest parser: node keys are PascalCase, Property
// keys lowercase, every enum-ish value is a string, and each per-type file wraps
// a single homogeneous data array as {"data":[...],"meta":{...}} with
// version 6 (BHCE accepts 5–6; current SharpHound emits 6).

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
)

// CE DataType strings (= meta.type and the file stem).
const (
	dtUsers         = "users"
	dtGroups        = "groups"
	dtComputers     = "computers"
	dtDomains       = "domains"
	dtGPOs          = "gpos"
	dtOUs           = "ous"
	dtContainers    = "containers"
	dtEnterpriseCAs = "enterprisecas"
	dtCertTemplates = "certtemplates"
)

// ceDataVersion is the ingest schema version. Current SharpHound CE = 6.
const ceDataVersion = 6

// ceMethods is a plausible non-zero collection-methods bitmask (SharpHound "All").
const ceMethods = 521215

type typedPrincipal struct {
	ObjectIdentifier string `json:"ObjectIdentifier"`
	ObjectType       string `json:"ObjectType"`
}

type ceACE struct {
	PrincipalSID  string `json:"PrincipalSID"`
	PrincipalType string `json:"PrincipalType"`
	RightName     string `json:"RightName"`
	IsInherited   bool   `json:"IsInherited"`
}

type apiResult struct {
	Collected     bool          `json:"Collected"`
	FailureReason interface{}   `json:"FailureReason"`
	Results       []interface{} `json:"Results"`
}

func emptyAPIResult() apiResult { return apiResult{Results: []interface{}{}} }

// nodeBase is embedded (inlined) in every node type.
type nodeBase struct {
	ObjectIdentifier string                 `json:"ObjectIdentifier"`
	Properties       map[string]interface{} `json:"Properties"`
	Aces             []ceACE                `json:"Aces"`
	IsDeleted        bool                   `json:"IsDeleted"`
	IsACLProtected   bool                   `json:"IsACLProtected"`
	ContainedBy      *typedPrincipal        `json:"ContainedBy"`
}

type userNode struct {
	nodeBase
	AllowedToDelegate       []typedPrincipal `json:"AllowedToDelegate"`
	SPNTargets              []interface{}    `json:"SPNTargets"`
	HasSIDHistory           []typedPrincipal `json:"HasSIDHistory"`
	PrimaryGroupSID         string           `json:"PrimaryGroupSID"`
	DomainSID               string           `json:"DomainSID"`
	UnconstrainedDelegation bool             `json:"UnconstrainedDelegation"`
}

type groupNode struct {
	nodeBase
	Members       []typedPrincipal `json:"Members"`
	HasSIDHistory []typedPrincipal `json:"HasSIDHistory"`
}

type computerNode struct {
	nodeBase
	PrimaryGroupSID         string           `json:"PrimaryGroupSID"`
	AllowedToDelegate       []typedPrincipal `json:"AllowedToDelegate"`
	AllowedToAct            []typedPrincipal `json:"AllowedToAct"`
	HasSIDHistory           []typedPrincipal `json:"HasSIDHistory"`
	DumpSMSAPassword        []typedPrincipal `json:"DumpSMSAPassword"`
	Sessions                apiResult        `json:"Sessions"`
	PrivilegedSessions      apiResult        `json:"PrivilegedSessions"`
	RegistrySessions        apiResult        `json:"RegistrySessions"`
	LocalGroups             []interface{}    `json:"LocalGroups"`
	UserRights              []interface{}    `json:"UserRights"`
	IsDC                    bool             `json:"IsDC"`
	DomainSID               string           `json:"DomainSID"`
	UnconstrainedDelegation bool             `json:"UnconstrainedDelegation"`
}

type ceTrust struct {
	TargetDomainSid     string `json:"TargetDomainSid"`
	TargetDomainName    string `json:"TargetDomainName"`
	IsTransitive        bool   `json:"IsTransitive"`
	SidFilteringEnabled bool   `json:"SidFilteringEnabled"`
	TrustDirection      string `json:"TrustDirection"`
	TrustType           string `json:"TrustType"`
}

type ceGPLink struct {
	GUID       string `json:"GUID"`
	IsEnforced bool   `json:"IsEnforced"`
}

type domainNode struct {
	nodeBase
	ChildObjects []typedPrincipal `json:"ChildObjects"`
	Trusts       []ceTrust        `json:"Trusts"`
	Links        []ceGPLink       `json:"Links"`
}

type ouNode struct {
	nodeBase
	ChildObjects []typedPrincipal `json:"ChildObjects"`
	Links        []ceGPLink       `json:"Links"`
}

type containerNode struct {
	nodeBase
	ChildObjects []typedPrincipal `json:"ChildObjects"`
}

// gpoNode / caNode / certTemplateNode are just the base for now (their attack
// edges beyond ACEs are computed by BHCE post-ingest — see RestGaps).
type gpoNode struct{ nodeBase }
type caNode struct{ nodeBase }
type certTemplateNode struct{ nodeBase }

// ceFile is the on-disk wrapper.
type ceFile struct {
	Data []interface{} `json:"data"`
	Meta ceMeta        `json:"meta"`
}

type ceMeta struct {
	Methods int    `json:"methods"`
	Type    string `json:"type"`
	Count   int    `json:"count"`
	Version int    `json:"version"`
}

// marshalFile serializes one DataType's nodes into the CE file wrapper.
func marshalFile(dataType string, data []interface{}) ([]byte, error) {
	if data == nil {
		data = []interface{}{}
	}
	f := ceFile{
		Data: data,
		Meta: ceMeta{Methods: ceMethods, Type: dataType, Count: len(data), Version: ceDataVersion},
	}
	return json.MarshalIndent(f, "", "  ")
}

// zipFiles bundles the per-type JSON files into a single zip archive, matching
// SharpHound's <type>_<timestamp>.json naming. stamp is a caller-supplied
// timestamp token (Date.now is unavailable inside workflows/tests, so the caller
// provides it).
func zipFiles(files map[string][]byte, stamp string) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for dataType, content := range files {
		name := fmt.Sprintf("%s_%s.json", dataType, stamp)
		w, err := zw.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(content); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
