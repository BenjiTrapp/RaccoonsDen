package osint

// Tech-stack catalogue + text extractor. Turns free text (job-posting
// descriptions, HTTP fingerprints, Shodan CPE product names) into typed
// technology hits for the Asset Inventory.
//
// CLEAN-ROOM: the catalogue is our own curated list of technology *names* mapped
// to a category — uncopyrightable functional facts, not a port of Wappalyzer or
// any GPL fingerprint set. Matching is a conservative word-boundary scan
// (precision > recall, the same principle the username hunt settled on): we omit
// tokens that collide with ordinary English ("go", bare "c"/"r", "swift") unless
// they carry a distinctive form, so we under-report rather than false-positive.

import (
	"regexp"
	"sort"
	"strings"
	"sync"
)

// TechHit is one recognised technology and the category it belongs to.
type TechHit struct {
	Name     string `json:"name"`
	Category string `json:"category"`
}

// techNode categories that represent operational *tools* rather than parts of
// the running stack — the UI renders these as a `tool` entity, the rest as
// `tech`. Kept here so the classification is single-sourced.
var toolCategories = map[string]bool{
	"ci/cd": true, "iac": true, "container": true, "orchestration": true,
	"monitoring": true, "vcs": true, "security": true, "config-mgmt": true,
	"collaboration": true,
}

// TechNodeType maps a category to the OSINT-graph entity type used for it.
func TechNodeType(category string) string {
	if toolCategories[category] {
		return "tool"
	}
	return "tech"
}

// techCatalog maps a canonical technology name to its category.
var techCatalog = map[string]string{
	// languages
	"Golang": "language", "Java": "language", "Kotlin": "language",
	"Python": "language", "Ruby": "language", "PHP": "language",
	"C++": "language", "C#": "language", "Rust": "language",
	"Scala": "language", "Elixir": "language", "Erlang": "language",
	"Clojure": "language", "Haskell": "language", "TypeScript": "language",
	"JavaScript": "language", "Perl": "language", "Groovy": "language",
	// frameworks / backend
	"Spring": "framework", "Spring Boot": "framework", ".NET": "framework",
	"ASP.NET": "framework", "Django": "framework", "Flask": "framework",
	"FastAPI": "framework", "Rails": "framework", "Laravel": "framework",
	"Symfony": "framework", "Express": "framework", "NestJS": "framework",
	"Quarkus": "framework", "Micronaut": "framework", "Gin": "framework",
	// frontend
	"React": "frontend", "Angular": "frontend", "Vue.js": "frontend",
	"Svelte": "frontend", "Next.js": "frontend", "Nuxt": "frontend",
	"jQuery": "frontend", "Tailwind": "frontend", "Bootstrap": "frontend",
	"Webpack": "frontend", "Vite": "frontend",
	// datastores
	"PostgreSQL": "datastore", "MySQL": "datastore", "MariaDB": "datastore",
	"MongoDB": "datastore", "Redis": "datastore", "Elasticsearch": "datastore",
	"Cassandra": "datastore", "DynamoDB": "datastore", "Oracle Database": "datastore",
	"SQL Server": "datastore", "SQLite": "datastore", "CouchDB": "datastore",
	"Neo4j": "datastore", "InfluxDB": "datastore", "Snowflake": "datastore",
	"ClickHouse": "datastore",
	// messaging / streaming
	"Kafka": "messaging", "RabbitMQ": "messaging", "NATS": "messaging",
	"ActiveMQ": "messaging", "Pulsar": "messaging", "SQS": "messaging",
	// cloud
	"AWS": "cloud", "Azure": "cloud", "Google Cloud": "cloud",
	"DigitalOcean": "cloud", "Heroku": "cloud", "Oracle Cloud": "cloud",
	"Alibaba Cloud": "cloud", "IBM Cloud": "cloud", "Hetzner": "cloud",
	"OVH": "cloud", "Linode": "cloud", "Vultr": "cloud", "Scaleway": "cloud",
	"Cloudflare": "cdn", "Fastly": "cdn", "Akamai": "cdn",
	// container / orchestration / iac (tools)
	"Docker": "container", "Podman": "container", "Kubernetes": "orchestration",
	"OpenShift": "orchestration", "Nomad": "orchestration", "Rancher": "orchestration",
	"Helm": "orchestration", "Terraform": "iac", "Pulumi": "iac",
	"Ansible": "config-mgmt", "Puppet": "config-mgmt", "Chef": "config-mgmt",
	"CloudFormation": "iac",
	// ci/cd + vcs (tools)
	"Jenkins": "ci/cd", "GitLab CI": "ci/cd", "GitHub Actions": "ci/cd",
	"CircleCI": "ci/cd", "Travis CI": "ci/cd", "TeamCity": "ci/cd",
	"Bamboo": "ci/cd", "Argo CD": "ci/cd", "ArgoCD": "ci/cd", "Azure DevOps": "ci/cd",
	"Git": "vcs", "GitLab": "vcs", "GitHub": "vcs", "Bitbucket": "vcs",
	"Subversion": "vcs",
	// monitoring / observability (tools)
	"Prometheus": "monitoring", "Grafana": "monitoring", "Datadog": "monitoring",
	"Splunk": "monitoring", "New Relic": "monitoring", "Kibana": "monitoring",
	"Sentry": "monitoring", "Nagios": "monitoring", "Zabbix": "monitoring",
	"Dynatrace": "monitoring", "ELK": "monitoring", "OpenTelemetry": "monitoring",
	// security (tools)
	"Okta": "security", "Auth0": "security", "Keycloak": "security",
	"HashiCorp Vault": "security", "CrowdStrike": "security", "SentinelOne": "security",
	"Qualys": "security", "Tenable": "security", "Snyk": "security",
	// web servers / runtimes
	"Nginx": "webserver", "Apache": "webserver", "Apache HTTP Server": "webserver",
	"Tomcat": "webserver", "IIS": "webserver", "HAProxy": "webserver",
	"Node.js": "runtime", "Envoy": "webserver", "Caddy": "webserver",
	// OS
	"Linux": "os", "Ubuntu": "os", "Debian": "os", "CentOS": "os",
	"Red Hat": "os", "Windows Server": "os", "FreeBSD": "os",
	// SaaS / collaboration / vendors
	"Salesforce": "saas", "SAP": "saas", "Workday": "saas", "ServiceNow": "saas",
	"Atlassian": "collaboration", "Jira": "collaboration", "Confluence": "collaboration",
	"Slack": "collaboration", "Microsoft 365": "saas", "Office 365": "saas",
	"Google Workspace": "saas", "Zendesk": "saas", "HubSpot": "saas",
	"Shopify": "saas", "WordPress": "framework", "Drupal": "framework",
	"Magento": "framework", "TYPO3": "framework", "Joomla": "framework",
}

// techAliases maps a lowercased search token to its canonical catalogue name.
// Ambiguous bare tokens (go, c, r, swift, spark…) are intentionally absent — we
// only match distinctive forms.
var techAliases = map[string]string{
	"golang": "Golang", "typescript": "TypeScript", "javascript": "JavaScript",
	"java": "Java", "kotlin": "Kotlin", "python": "Python", "ruby on rails": "Rails",
	"php": "PHP", "c++": "C++", "c#": "C#", "csharp": "C#", "rust": "Rust",
	"scala": "Scala", "elixir": "Elixir", "erlang": "Erlang", "clojure": "Clojure",
	"haskell": "Haskell", "perl": "Perl", "groovy": "Groovy",
	"spring boot": "Spring Boot", "springboot": "Spring Boot", "spring framework": "Spring",
	".net": ".NET", "dotnet": ".NET", "asp.net": "ASP.NET", "django": "Django",
	"flask": "Flask", "fastapi": "FastAPI", "laravel": "Laravel", "symfony": "Symfony",
	"nestjs": "NestJS", "express.js": "Express", "expressjs": "Express",
	"quarkus": "Quarkus", "micronaut": "Micronaut",
	"react": "React", "reactjs": "React", "react.js": "React", "angular": "Angular",
	"vue.js": "Vue.js", "vuejs": "Vue.js", "svelte": "Svelte", "next.js": "Next.js",
	"nextjs": "Next.js", "nuxt": "Nuxt", "jquery": "jQuery", "tailwind": "Tailwind",
	"tailwindcss": "Tailwind", "bootstrap": "Bootstrap", "webpack": "Webpack", "vite": "Vite",
	"postgresql": "PostgreSQL", "postgres": "PostgreSQL", "mysql": "MySQL",
	"mariadb": "MariaDB", "mongodb": "MongoDB", "redis": "Redis",
	"elasticsearch": "Elasticsearch", "cassandra": "Cassandra", "dynamodb": "DynamoDB",
	"oracle database": "Oracle Database", "oracle db": "Oracle Database",
	"sql server": "SQL Server", "mssql": "SQL Server", "sqlite": "SQLite",
	"couchdb": "CouchDB", "neo4j": "Neo4j", "influxdb": "InfluxDB",
	"snowflake": "Snowflake", "clickhouse": "ClickHouse",
	"kafka": "Kafka", "rabbitmq": "RabbitMQ", "activemq": "ActiveMQ", "pulsar": "Pulsar",
	"aws": "AWS", "amazon web services": "AWS", "azure": "Azure",
	"microsoft azure": "Azure", "google cloud": "Google Cloud", "gcp": "Google Cloud",
	"digitalocean": "DigitalOcean", "digital ocean": "DigitalOcean", "heroku": "Heroku",
	"oracle cloud": "Oracle Cloud", "alibaba cloud": "Alibaba Cloud",
	"ibm cloud": "IBM Cloud", "hetzner": "Hetzner", "linode": "Linode",
	"vultr": "Vultr", "scaleway": "Scaleway", "cloudflare": "Cloudflare",
	"fastly": "Fastly", "akamai": "Akamai",
	"docker": "Docker", "podman": "Podman", "kubernetes": "Kubernetes", "k8s": "Kubernetes",
	"openshift": "OpenShift", "rancher": "Rancher", "helm": "Helm",
	"terraform": "Terraform", "pulumi": "Pulumi", "ansible": "Ansible",
	"puppet": "Puppet", "cloudformation": "CloudFormation",
	"jenkins": "Jenkins", "gitlab ci": "GitLab CI", "github actions": "GitHub Actions",
	"circleci": "CircleCI", "travis ci": "Travis CI", "teamcity": "TeamCity",
	"argocd": "ArgoCD", "argo cd": "Argo CD", "azure devops": "Azure DevOps",
	"gitlab": "GitLab", "github": "GitHub", "bitbucket": "Bitbucket", "subversion": "Subversion",
	"prometheus": "Prometheus", "grafana": "Grafana", "datadog": "Datadog",
	"splunk": "Splunk", "new relic": "New Relic", "kibana": "Kibana",
	"sentry": "Sentry", "nagios": "Nagios", "zabbix": "Zabbix",
	"dynatrace": "Dynatrace", "opentelemetry": "OpenTelemetry",
	"okta": "Okta", "auth0": "Auth0", "keycloak": "Keycloak",
	"hashicorp vault": "HashiCorp Vault", "crowdstrike": "CrowdStrike",
	"sentinelone": "SentinelOne", "qualys": "Qualys", "tenable": "Tenable", "snyk": "Snyk",
	"nginx": "Nginx", "apache http server": "Apache HTTP Server",
	"apache tomcat": "Tomcat", "tomcat": "Tomcat", "apache": "Apache",
	"iis": "IIS", "haproxy": "HAProxy", "node.js": "Node.js", "nodejs": "Node.js",
	"envoy": "Envoy", "caddy": "Caddy",
	"linux": "Linux", "ubuntu": "Ubuntu", "debian": "Debian", "centos": "CentOS",
	"red hat": "Red Hat", "redhat": "Red Hat", "windows server": "Windows Server",
	"freebsd": "FreeBSD",
	"spring":  "Spring", "sap": "SAP", "slack": "Slack", "chef": "Chef",
	"nomad": "Nomad", "ovh": "OVH", "elk stack": "ELK",
	"activemq queue": "ActiveMQ", "amazon sqs": "SQS",
	"salesforce": "Salesforce", "workday": "Workday", "servicenow": "ServiceNow",
	"atlassian": "Atlassian", "jira": "Jira", "confluence": "Confluence",
	"microsoft 365": "Microsoft 365", "office 365": "Office 365", "o365": "Office 365",
	"google workspace": "Google Workspace", "zendesk": "Zendesk", "hubspot": "HubSpot",
	"shopify": "Shopify", "wordpress": "WordPress", "drupal": "Drupal",
	"magento": "Magento", "typo3": "TYPO3", "joomla": "Joomla",
}

// compiledAlias is one alias with its word-boundary regex precompiled.
type compiledAlias struct {
	re       *regexp.Regexp
	name     string
	category string
}

var (
	aliasOnce  sync.Once
	aliasRegex []compiledAlias
)

// buildAliasRegex precompiles a boundary-aware regex per alias. RE2 has no
// lookaround, so we match an optional non-alphanumeric neighbour on each side
// (allowing +, #, . inside the token itself since they are escaped).
func buildAliasRegex() {
	for alias, canon := range techAliases {
		cat := techCatalog[canon]
		if cat == "" {
			continue
		}
		pat := `(?i)(^|[^a-z0-9])` + regexp.QuoteMeta(alias) + `([^a-z0-9]|$)`
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		aliasRegex = append(aliasRegex, compiledAlias{re: re, name: canon, category: cat})
	}
	// Deterministic order for stable output.
	sort.Slice(aliasRegex, func(i, j int) bool { return aliasRegex[i].name < aliasRegex[j].name })
}

const maxScanText = 64 << 10 // cap the text we scan per call (bounds cost)

// ExtractTech returns the unique technologies mentioned in text, sorted by name.
func ExtractTech(text string) []TechHit {
	aliasOnce.Do(buildAliasRegex)
	if len(text) > maxScanText {
		text = text[:maxScanText]
	}
	lower := strings.ToLower(text)
	seen := map[string]TechHit{}
	for _, a := range aliasRegex {
		if _, ok := seen[a.name]; ok {
			continue
		}
		if a.re.MatchString(lower) {
			seen[a.name] = TechHit{Name: a.name, Category: a.category}
		}
	}
	out := make([]TechHit, 0, len(seen))
	for _, h := range seen {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ClassifyToken resolves a single token (a CPE product, a Server header value,
// a tag) to a catalogue entry. Returns ok=false when it is not recognised.
func ClassifyToken(token string) (TechHit, bool) {
	aliasOnce.Do(buildAliasRegex)
	t := strings.ToLower(strings.TrimSpace(token))
	if t == "" {
		return TechHit{}, false
	}
	if canon, ok := techAliases[t]; ok {
		return TechHit{Name: canon, Category: techCatalog[canon]}, true
	}
	// Substring pass for compound header values (e.g. "Apache/2.4.1 (Ubuntu)").
	for _, a := range aliasRegex {
		if a.re.MatchString(t) {
			return TechHit{Name: a.name, Category: a.category}, true
		}
	}
	return TechHit{}, false
}

// cpeProduct extracts the vendor/product segment of a CPE and classifies it.
// Handles both cpe:/a:vendor:product:ver and cpe:2.3:a:vendor:product:ver.
func cpeProduct(cpe string) (TechHit, bool) {
	s := strings.TrimPrefix(strings.TrimPrefix(cpe, "cpe:2.3:"), "cpe:/")
	parts := strings.Split(s, ":")
	// After the part-type ("a"/"o"/"h") come vendor, product.
	cand := []string{}
	for i, p := range parts {
		if i == 0 && (p == "a" || p == "o" || p == "h") {
			continue
		}
		if p != "" && p != "*" {
			cand = append(cand, strings.ReplaceAll(p, "_", " "))
		}
		if len(cand) >= 2 {
			break
		}
	}
	for _, c := range cand {
		if h, ok := ClassifyToken(c); ok {
			return h, true
		}
	}
	return TechHit{}, false
}
