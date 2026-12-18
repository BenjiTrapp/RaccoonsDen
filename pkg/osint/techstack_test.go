package osint

import "testing"

func hasTech(hits []TechHit, name string) bool {
	for _, h := range hits {
		if h.Name == name {
			return true
		}
	}
	return false
}

func TestExtractTech(t *testing.T) {
	text := "We run a Kubernetes (k8s) platform on AWS with Terraform, PostgreSQL and Kafka. " +
		"Backend in Golang and Java/Spring Boot; frontend React + TypeScript. CI via GitHub Actions."
	hits := ExtractTech(text)
	for _, want := range []string{"Kubernetes", "AWS", "Terraform", "PostgreSQL", "Kafka",
		"Golang", "Java", "Spring Boot", "React", "TypeScript", "GitHub Actions"} {
		if !hasTech(hits, want) {
			t.Errorf("expected to find %q in %v", want, hits)
		}
	}
}

func TestExtractTechCategory(t *testing.T) {
	hits := ExtractTech("we use Kubernetes and Terraform")
	for _, h := range hits {
		if h.Name == "Kubernetes" && h.Category != "orchestration" {
			t.Errorf("Kubernetes category = %q, want orchestration", h.Category)
		}
		if h.Name == "Terraform" && h.Category != "iac" {
			t.Errorf("Terraform category = %q, want iac", h.Category)
		}
	}
}

func TestExtractTechNoFalsePositives(t *testing.T) {
	// Ordinary English that must NOT trip ambiguous tokens (go, c, r, swift…).
	text := "We want to go to the office. A swift response and a good rust-free car. " +
		"Please see the R&D team about the C-level report."
	hits := ExtractTech(text)
	for _, bad := range []string{"Golang", "Swift", "C++", "C#"} {
		if hasTech(hits, bad) {
			t.Errorf("false positive: found %q in ordinary English %q", bad, text)
		}
	}
	// "rust-free" is a boundary case; Rust may or may not match — assert only the
	// clearly-wrong ones above.
}

func TestExtractTechBoundaries(t *testing.T) {
	// "javascripty" must not match JavaScript; ".net" and "c#" must match.
	if hasTech(ExtractTech("javascripty framework"), "JavaScript") {
		t.Error("substring 'javascripty' should not match JavaScript")
	}
	if !hasTech(ExtractTech("built on .NET 8"), ".NET") {
		t.Error("'.NET 8' should match .NET")
	}
	if !hasTech(ExtractTech("strong C# skills"), "C#") {
		t.Error("'C#' should match C#")
	}
}

func TestClassifyToken(t *testing.T) {
	cases := map[string]string{
		"nginx":                 "Nginx",
		"Apache/2.4.1 (Ubuntu)": "Apache", // substring pass (Ubuntu also present but Apache wins first)
		"k8s":                   "Kubernetes",
		"gcp":                   "Google Cloud",
	}
	for in, want := range cases {
		h, ok := ClassifyToken(in)
		if !ok {
			t.Errorf("ClassifyToken(%q) not recognised", in)
			continue
		}
		if h.Name != want {
			t.Errorf("ClassifyToken(%q) = %q, want %q", in, h.Name, want)
		}
	}
	if _, ok := ClassifyToken("definitely-not-a-tech"); ok {
		t.Error("unknown token should not classify")
	}
}

func TestCPEProduct(t *testing.T) {
	cases := map[string]string{
		"cpe:/a:apache:http_server:2.4.1":        "Apache",
		"cpe:2.3:a:nginx:nginx:1.25.0:*:*:*:*:*": "Nginx",
		"cpe:/a:postgresql:postgresql:14":        "PostgreSQL",
	}
	for in, want := range cases {
		h, ok := cpeProduct(in)
		if !ok {
			t.Errorf("cpeProduct(%q) not recognised", in)
			continue
		}
		if h.Name != want {
			t.Errorf("cpeProduct(%q) = %q, want %q", in, h.Name, want)
		}
	}
}

func TestTechNodeType(t *testing.T) {
	if TechNodeType("iac") != "tool" {
		t.Error("iac should map to tool")
	}
	if TechNodeType("language") != "tech" {
		t.Error("language should map to tech")
	}
	if TechNodeType("cloud") != "tech" {
		t.Error("cloud should map to tech")
	}
}
