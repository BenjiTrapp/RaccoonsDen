package static

// THE DOMAIN GETS A NODE, AND THE NODE TELLS THE TRUTH ABOUT WHERE IT CAME FROM.
//
// A domain the mesh has seen is drawn on the graph beside the peers, in the hull
// of the peer that saw it. Four things are easy to get wrong and expensive when
// they are: placing the node in a hull where it was not observed, letting an
// edge to a departed peer crash d3.forceLink().id() (which blanks the console's
// main view), drawing a guess with the same weight as a proof, and re-animating
// the whole graph on every poll.
//
// These tests are of two kinds. The ones that read the page source prove the
// code is WIRED: the branch exists, the guard is in the handler. The ones that
// run adSightMerge and adSightTooltipHTML under node prove the BEHAVIOUR of
// those two pure functions. Neither kind proves the browser draws anything — a
// person has to look at the screen against a real domain for that.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// needNode returns the path of node. The tests that run the page's functions
// under it are the most valuable ones in this feature, so on a machine without
// node they skip locally (a developer's laptop) but FAIL when CI is set: a CI
// image that lost node must not turn them into a silent green.
func needNode(t *testing.T) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("node is not on PATH and CI is set: the AD page tests would be skipped silently (%v)", err)
		}
		t.Skip("node not on PATH")
	}
	return node
}

// adNodeHarness runs js after the AD helper functions from the page, under node.
// The functions are lifted from the page verbatim, so what is exercised is what
// ships. escHtml is stubbed: the real one needs a DOM.
func adNodeHarness(t *testing.T, js string) string {
	t.Helper()
	node := needNode(t)
	page := string(GraphHTML)
	var src strings.Builder
	src.WriteString(`function escHtml(s){ if (s == null) return ''; return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }` + "\n")
	for _, fn := range []string{"adSightLook", "adSightAlpha", "adSightMerge", "adSightTooltipHTML", "adSightSig"} {
		src.WriteString(extractJSFunc(t, page, fn))
		src.WriteString("\n")
	}
	src.WriteString(js)

	f := filepath.Join(t.TempDir(), "adnode.js")
	if err := os.WriteFile(f, []byte(src.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("harness threw: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestTheGraphDrawsAnADNodeWithItsOwnSymbolAndTierTreatment(t *testing.T) {
	page := string(GraphHTML)
	render := extractJSFunc(t, page, "renderTopology")

	if !strings.Contains(render, "kind === 'ad'") {
		t.Error("renderTopology must branch on kind === 'ad'")
	}
	if !strings.Contains(render, "AD_NODE_URI") {
		t.Error("an AD node must be drawn with AD_NODE_URI")
	}
	if !strings.Contains(render, "RACCOON_URI") {
		t.Error("peers must still be drawn with RACCOON_URI")
	}
	if !strings.Contains(render, "stroke-dasharray") {
		t.Error("an inferred domain must be drawn as a dashed ring (stroke-dasharray)")
	}
	if !strings.Contains(render, "\\u{1F5DD}") {
		t.Error("an AD node wears the key badge (U+1F5DD)")
	}

	// The tier treatment itself, run: absence of proof is drawn as absence.
	out := adNodeHarness(t, `
var l = {}; ['joined','srv','artifact','inferred','bogus'].forEach(function(t){ l[t] = adSightLook(t); });
console.log(JSON.stringify(l));
`)
	for _, want := range []string{
		`"joined":{"dash":null,"opacity":1}`,
		`"srv":{"dash":null,"opacity":1}`,
		`"artifact":{"dash":null,"opacity":0.55}`,
		`"inferred":{"dash":"3 3","opacity":0.55}`,
		// A tier nobody can interpret is drawn as the weakest claim, not as proof.
		`"bogus":{"dash":"3 3","opacity":0.55}`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("tier treatment missing %s\n got: %s", want, out)
		}
	}
	// Ageing dims; it never removes.
	out = adNodeHarness(t, `
var now = Date.parse('2026-10-28T12:00:00Z');
var a = function(tier, last){ return adSightAlpha({tier:tier, last_seen:last}, now); };
console.log(JSON.stringify({
  fresh: a('srv', '2026-10-28T12:00:00Z'),
  day:   a('srv', '2026-10-27T12:00:00Z'),
  year:  a('srv', '2025-10-28T12:00:00Z'),
  unknown: a('srv', undefined)
}));
`)
	for _, want := range []string{`"fresh":1`, `"day":0.5`, `"year":0.5`, `"unknown":1`} {
		if !strings.Contains(out, want) {
			t.Errorf("ageing: missing %s\n got: %s", want, out)
		}
	}
}

func TestASightingWhoseObserverIsGoneStillRendersAndCannotBreakTheGraph(t *testing.T) {
	page := string(GraphHTML)
	merge := extractJSFunc(t, page, "adSightMerge")
	if !strings.Contains(merge, "forceLink") {
		t.Error("adSightMerge must say, in a comment, why a dangling edge is filtered (d3.forceLink().id() throws)")
	}

	out := adNodeHarness(t, `
var data = {
  nodes: [{id:'peerA', cidr_range:'10.0.1.0/24'}],
  edges: [{source:'peerA', target:'peerB'}]
};
var sightings = {
  domains: [{domain:'corp.local', tier:'srv', observers:['gone'], first_seen:'2026-10-28T10:00:00Z', last_seen:'2026-10-28T10:00:00Z',
             sightings:[{domain:'corp.local', tier:'srv', source:'netintel', peer:'gone', seen:'2026-10-28T10:00:00Z'}]}],
  nodes: [{id:'ad:corp.local', label:'corp.local', kind:'ad', tier:'srv', observers:['gone']}],
  edges: [{from:'gone', to:'ad:corp.local'}]
};
adSightMerge(data, sightings);
var ids = {}; data.nodes.forEach(function(n){ ids[n.id] = true; });
var dangling = data.edges.filter(function(e){ return !ids[e.source] || !ids[e.target]; });
var ad = data.nodes.filter(function(n){ return n.kind === 'ad'; });
console.log(JSON.stringify({
  adCount: ad.length,
  cidr: ad[0] && ad[0].cidr_range === undefined ? 'none' : 'some',
  away: ad[0] && ad[0].away,
  // peerA-peerB was already dangling in the INPUT; only the merge's own edges are its business.
  adEdges: data.edges.filter(function(e){ return String(e.source).indexOf('ad:')===0 || String(e.target).indexOf('ad:')===0; }).length
}));
`)
	for _, want := range []string{`"adCount":1`, `"cidr":"none"`, `"away":true`, `"adEdges":0`} {
		if !strings.Contains(out, want) {
			t.Errorf("a domain whose observer left must stay, unplaced, with no edge: missing %s\n got: %s", want, out)
		}
	}

	// The same call with nothing to merge must hand the topology back untouched:
	// this is the path every operator without a sighting takes on every poll.
	out = adNodeHarness(t, `
var data = {nodes:[{id:'peerA'}], edges:[{source:'peerA', target:'peerA'}]};
var before = JSON.stringify(data);
adSightMerge(data, null);
adSightMerge(data, {});
adSightMerge(data, {domains:null, nodes:null, edges:null});
adSightMerge(data, {nodes:[null, {}, {id:'ad:x'}], edges:[null, {}]});
adSightMerge(null, {nodes:[]});
adSightMerge({}, {nodes:[]});
console.log(before === JSON.stringify(data) ? 'untouched' : 'CHANGED ' + JSON.stringify(data));
`)
	if out != "untouched" {
		t.Errorf("an empty or malformed answer must leave the topology alone, got %s", out)
	}
}

func TestOneDomainIsOneNodeEvenWithObserversInDifferentSegments(t *testing.T) {
	page := string(GraphHTML)
	merge := extractJSFunc(t, page, "adSightMerge")
	if !strings.Contains(merge, "'ad:'") {
		t.Error("adSightMerge must key domain nodes by 'ad:'+domain")
	}

	out := adNodeHarness(t, `
var data = {
  nodes: [
    {id:'old', cidr_range:'10.0.1.0/24'},
    {id:'new', cidr_range:'10.0.2.0/24'},
    {id:'bare'}
  ],
  edges: []
};
var sightings = {
  domains: [
    {domain:'corp.local', tier:'joined', observers:['absent','new','old'], dc_host:'dc01.corp.local', dc_port:389, vlan:20,
     sightings:[
       {domain:'corp.local', tier:'joined', source:'netintel', peer:'old',    seen:'2026-10-28T09:00:00Z'},
       {domain:'corp.local', tier:'joined', source:'netintel', peer:'new',    seen:'2026-10-28T10:00:00Z'},
       {domain:'corp.local', tier:'srv',    source:'netintel', peer:'absent', seen:'2026-10-28T11:00:00Z'}
     ]},
    {domain:'lab.local', tier:'inferred', observers:['bare'],
     sightings:[{domain:'lab.local', tier:'inferred', source:'netintel', peer:'bare', seen:'2026-10-28T08:00:00Z'}]}
  ],
  nodes: [
    {id:'ad:corp.local', label:'corp.local', kind:'ad', tier:'joined', sub:'dc01.corp.local:389', observers:['absent','new','old']},
    {id:'ad:corp.local', label:'corp.local', kind:'ad', tier:'joined', observers:['old']},
    {id:'ad:lab.local',  label:'lab.local',  kind:'ad', tier:'inferred', observers:['bare']}
  ],
  edges: [
    {from:'old', to:'ad:corp.local'}, {from:'new', to:'ad:corp.local'}, {from:'absent', to:'ad:corp.local'},
    {from:'bare', to:'ad:lab.local'}
  ]
};
adSightMerge(data, sightings);
var corp = data.nodes.filter(function(n){ return n.id === 'ad:corp.local'; });
var lab  = data.nodes.filter(function(n){ return n.id === 'ad:lab.local'; })[0];
var ids = {}; data.nodes.forEach(function(n){ ids[n.id] = true; });
console.log(JSON.stringify({
  corpNodes: corp.length,
  corpCidr: corp[0].cidr_range,
  corpAway: corp[0].away,
  corpObservers: corp[0].observers,
  corpName: corp[0].name,
  corpKind: corp[0].kind,
  labCidr: lab.cidr_range === undefined ? 'none' : lab.cidr_range,
  labAway: lab.away,
  edges: data.edges.length,
  allEndpointsExist: data.edges.every(function(e){ return ids[e.source] && ids[e.target]; })
}));
`)
	for _, want := range []string{
		`"corpNodes":1`,
		// 'absent' saw it last but is not in the mesh; 'new' is the newest PRESENT observer.
		`"corpCidr":"10.0.2.0/24"`,
		`"corpAway":false`,
		// the others are listed on the node, absent ones included: they did see it
		`"corpObservers":["absent","new","old"]`,
		`"corpName":"corp.local"`,
		`"corpKind":"ad"`,
		// a present observer with no cidr_range: the node goes where the peer goes, not elsewhere
		`"labCidr":"none"`,
		`"labAway":false`,
		// old->corp, new->corp, bare->lab; absent->corp is dropped
		`"edges":3`,
		`"allEndpointsExist":true`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s\n got: %s", want, out)
		}
	}

	// Placement is also the renderer's business: a node with no present observer
	// must be kept out of every hull, including the 'default' one.
	render := extractJSFunc(t, page, "renderTopology")
	if !strings.Contains(render, ".away") {
		t.Error("renderTopology must keep an unplaced (away) AD node out of the cluster hulls")
	}
}

func TestTheADNodeTooltipShowsEvidenceAndSaysNothingWasSent(t *testing.T) {
	page := string(GraphHTML)
	show := extractJSFunc(t, page, "showNodeTooltip")
	if !strings.Contains(show, "adSightTooltipHTML") {
		t.Error("showNodeTooltip must route AD nodes through adSightTooltipHTML")
	}
	// An AD node must not start the peer-details fetch the tooltip normally arms.
	if i := strings.Index(show, "adSightTooltipHTML"); i < 0 || i > strings.Index(show, "fetchNodeTooltipDetails") {
		t.Error("the AD branch must come before the peer-details fetch is armed")
	}

	out := adNodeHarness(t, `
var node = {
  id:'ad:corp.local', name:'corp.local', kind:'ad', tier:'srv',
  dc_host:'dc01.corp.local', dc_port:389, vlan:20,
  sighting:{source:'netintel', peer:'peer-ws01', seen:'2026-10-28T10:00:00Z', evidence:'_ldap._tcp.dc._msdcs.corp.local <script>'}
};
var h = adSightTooltipHTML(node);
var bare = adSightTooltipHTML({id:'ad:x.local', name:'x.local', kind:'ad', tier:'inferred', sighting:{source:'netintel', peer:'p', seen:'not a date'}});
console.log(JSON.stringify({h:h, bare:bare}));
`)
	for _, want := range []string{
		"passively observed; nothing was sent to the domain or its controllers to find this",
		"netintel",
		"srv",
		"peer-ws01",
		"dc01.corp.local:389",
		"VLAN",
		"20",
		"corp.local",
		// evidence is page-controlled text from a network: it must be escaped
		"&lt;script&gt;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("tooltip is missing %q\n got: %s", want, out)
		}
	}
	if strings.Contains(out, "<script>") {
		t.Error("the tooltip must escape the evidence: it came off a network")
	}
	// Unknown is left out, not guessed: the second tooltip has no DC and no VLAN.
	var bare string
	if i := strings.Index(out, `"bare":"`); i >= 0 {
		bare = out[i:]
	}
	if strings.Contains(bare, "VLAN") || strings.Contains(bare, "undefined") || strings.Contains(bare, "NaN") {
		t.Errorf("an unknown DC/VLAN/time must be omitted, not printed as a guess\n got: %s", bare)
	}
}

func TestANewSightingRerendersTheGraphButAnUnchangedOneDoesNot(t *testing.T) {
	page := string(GraphHTML)
	fetch := extractJSFunc(t, page, "fetchTopology")

	if !strings.Contains(fetch, "/api/ad/sightings") {
		t.Fatal("fetchTopology must fetch /api/ad/sightings beside /api/topology")
	}
	if !strings.Contains(fetch, "adSightMerge") {
		t.Error("fetchTopology must merge the sightings with adSightMerge")
	}
	// Tolerated like /api/chat: a failure here must not take the peers down.
	// Checked as "the sightings fetch chain ends in a catch" rather than as one
	// exact spelling. It used to look for `fetch('/api/ad/sightings').catch`
	// and broke when the call grew a .then() — the chain is now
	// fetch(...).then(...).catch(...), which tolerates failure just the same.
	si := strings.Index(fetch, "'/api/ad/sightings'")
	if si < 0 {
		t.Fatal("the sightings fetch is gone")
	}
	chain := fetch[si:]
	if nl := strings.IndexByte(chain, '\n'); nl > 0 {
		chain = chain[:nl]
	}
	if !strings.Contains(chain, ".catch") {
		t.Errorf("the sightings fetch does not tolerate failure; its chain is %q", chain)
	}
	// Merge after hysteresis: the store's edges are not flaky, and must not be
	// held in the sticky-edge table.
	//
	// Measured on the MAIN path's call. There are two adSightMerge calls now —
	// the second runs when a late /api/chat lands, and it sits earlier in the
	// source — so a plain strings.Index found the wrong one and failed on an
	// ordering that was still correct.
	hyst := strings.Index(fetch, "applyEdgeHysteresis")
	if hyst < 0 {
		t.Fatal("applyEdgeHysteresis is gone")
	}
	if !strings.Contains(fetch[hyst:], "adSightMerge") {
		t.Error("the main path does not merge the sightings after applyEdgeHysteresis, " +
			"so store edges would enter the sticky-edge table")
	}
	// The merge is wrapped: a bug in it must never blank the main view.
	if !strings.Contains(fetch, "try { adSightMerge") && !strings.Contains(fetch, "try {\n            adSightMerge") {
		t.Error("the merge call must sit in its own try so a failure there cannot blank the peers")
	}

	// The change hash folds in the AD node ids and tiers.
	i := strings.Index(fetch, "const hash")
	if i < 0 {
		t.Fatal("fetchTopology lost its change hash")
	}
	hashLine := fetch[i : i+strings.Index(fetch[i:], ";")]
	if !strings.Contains(hashLine, "adSig") {
		t.Errorf("the change hash must include the AD signature, got: %s", hashLine)
	}
	if !strings.Contains(fetch, "const adSig = adSightSig(data.nodes)") {
		t.Error("fetchTopology must build adSig with adSightSig(data.nodes)")
	}
	sig := extractJSFunc(t, page, "adSightSig")
	if !strings.Contains(sig, "kind === 'ad'") {
		t.Errorf("the AD signature must select the AD nodes, got: %s", sig)
	}
}

// THE HASH COVERS THE ENRICHMENT, NOT ONLY IDS AND TIERS.
//
// The store keeps the strongest tier, so enriching a joined domain with an SRV
// host changes neither tier nor placement, and when the observer is already
// present there is no new edge either. If the hash ignored the enrichment the
// graph would keep the datum with the old DC, observer and evidence.
func TestAnEnrichmentAtTheSameTierChangesTheHashAndNothingElseDoes(t *testing.T) {
	out := adNodeHarness(t, `
var base = {id:'ad:corp.local', kind:'ad', tier:'joined', cidr_range:'10.0.1.0/24', observer:'peerA', last_seen:'2026-10-28T10:00:00Z'};
var mod = function (patch) { var n = JSON.parse(JSON.stringify(base)); for (var k in patch) n[k] = patch[k]; return [n, {id:'peerA'}]; };
var h = function (patch) { return adSightSig(mod(patch || {})); };
console.log(JSON.stringify({
  same:      h() === h(),
  unrelated: adSightSig([{id:'peerA'}, {id:'peerB', tier:'x'}]) === '',
  dcHost:    h() !== h({dc_host:'dc01.corp.local'}),
  dcPort:    h({dc_host:'dc01.corp.local'}) !== h({dc_host:'dc01.corp.local', dc_port:389}),
  vlan:      h() !== h({vlan:20}),
  observer:  h() !== h({observer:'peerB'}),
  away:      h() !== h({away:true, observer:''}),
  lastSeen:  h() !== h({last_seen:'2026-10-28T11:00:00Z'}),
  cidr:      h() !== h({cidr_range:'10.0.2.0/24'}),
  tier:      h() !== h({tier:'srv'})
}));
`)
	for _, want := range []string{
		`"same":true`, `"unrelated":true`, `"dcHost":true`, `"dcPort":true`, `"vlan":true`,
		`"observer":true`, `"away":true`, `"lastSeen":true`, `"cidr":true`, `"tier":true`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("hash behaviour: missing %s\n got: %s", want, out)
		}
	}
}

// THE EVIDENCE MUST SUPPORT THE TIER THE TOOLTIP CLAIMS.
func TestTheTooltipShowsEvidenceOfTheTierItClaims(t *testing.T) {
	out := adNodeHarness(t, `
var data = { nodes: [{id:'peerA', cidr_range:'10.0.1.0/24'}], edges: [] };
adSightMerge(data, {
  domains: [{domain:'corp.local', tier:'joined', observers:['peerA','peerB','peerC'], dc_host:'dc01.corp.local', dc_port:389,
    sightings:[
      {domain:'corp.local', tier:'joined',   source:'info:netapi32', peer:'peerA', seen:'2026-10-28T09:00:00Z', evidence:'Domain:    corp.local (netapi32)'},
      {domain:'corp.local', tier:'srv',      source:'netintel:srv',  peer:'peerC', seen:'2026-10-28T10:00:00Z', evidence:'SRV _ldap._tcp.corp.local -> dc01.corp.local:389', dc_host:'dc01.corp.local', dc_port:389},
      {domain:'corp.local', tier:'inferred', source:'netintel:dns',  peer:'peerB', seen:'2026-10-28T11:00:00Z', evidence:'INFERRED-LINE'}
    ]}],
  nodes: [{id:'ad:corp.local', label:'corp.local', kind:'ad', tier:'joined', observers:['peerA','peerB','peerC']}],
  edges: []
});
var n = data.nodes.filter(function (x) { return x.kind === 'ad'; })[0];
// A domain whose tier no sighting carries must fall back to the newest overall.
var d2 = { nodes: [{id:'peerA'}], edges: [] };
adSightMerge(d2, {
  domains: [{domain:'odd.local', tier:'srv', observers:['peerA'], sightings:[{domain:'odd.local', tier:'inferred', source:'netintel:dns', peer:'peerA', seen:'2026-10-28T11:00:00Z'}]}],
  nodes: [{id:'ad:odd.local', label:'odd.local', kind:'ad', tier:'srv', observers:['peerA']}], edges: []
});
console.log(JSON.stringify({
  source: n.sighting.source, tier: n.sighting.tier, dcSource: n.dc_sighting.source,
  html: adSightTooltipHTML(n),
  fallback: d2.nodes[1].sighting.source
}));
`)
	for _, want := range []string{
		`"source":"info:netapi32"`, `"tier":"joined"`, `"dcSource":"netintel:srv"`, `"fallback":"netintel:dns"`,
		// the DC row says whose it is, since it is not the headline sighting's
		`DC from`, `netintel:srv via peerC`, `dc01.corp.local:389`,
		`Domain:    corp.local (netapi32)`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the tooltip pairs the tier with someone else's evidence: missing %s\n got: %s", want, out)
		}
	}
	if strings.Contains(out, "INFERRED-LINE") {
		t.Errorf("a joined domain's tooltip shows an inferred sighting's evidence\n got: %s", out)
	}
}

// "NOTHING WAS SENT" MUST BE TRUE OF BOTH SOURCES. An info:* finding came from an
// info command the console dispatched to that PEER.
func TestTheTooltipOnlyClaimsNothingWasSentToTheDomain(t *testing.T) {
	out := adNodeHarness(t, `console.log(adSightTooltipHTML({id:'ad:c.local', name:'c.local', kind:'ad', tier:'joined', sighting:{source:'info:netapi32', peer:'p'}}));`)
	if !strings.Contains(out, "nothing was sent to the domain or its controllers to find this") {
		t.Errorf("the sentence must say who was not contacted\n got: %s", out)
	}
	if strings.Contains(out, "nothing was sent to find this") {
		t.Errorf("the unqualified claim is untrue for an info finding\n got: %s", out)
	}
}

// The endpoint's honesty list is not discarded: it reaches the AD card's own
// honesty block when a domain node is opened, from both the click and the probe.
func TestTheEndpointsHonestyReachesTheADCard(t *testing.T) {
	page := string(GraphHTML)
	fetch := extractJSFunc(t, page, "fetchTopology")
	if !strings.Contains(fetch, "sightings.honesty") || !strings.Contains(fetch, "adSightHonesty") {
		t.Error("fetchTopology must keep the endpoint's honesty array")
	}
	out := adBridgeHarness(t, `
mk('ad-peer'); mk('ad-host'); mk('ad-port'); mk('ad-domain'); mk('ad-secret'); mk('ad-target-msg'); mk('ad-transport', 'ldaps');
mk('ad-honesty'); mk('ad-sight-probe');
adSightHonesty = ['Passive means X', 'macOS peers cannot answer <b>'];
adFromSighting({id:'ad:corp.local', kind:'ad', observer:'p1'});
var fromClick = els['ad-honesty'].innerHTML;
els['ad-honesty'].innerHTML = '';
(async function () {
  await adSightProbe({id:'ad:corp.local', kind:'ad', away:true, observer:''});
  console.log(JSON.stringify({fromClick:fromClick, fromProbe: els['ad-honesty'].innerHTML}));
})();
`)
	for _, want := range []string{`Passive means X`, `macOS peers cannot answer &lt;b&gt;`} {
		if strings.Count(out, want) != 2 {
			t.Errorf("%q should be shown by both the click and the probe\n got: %s", want, out)
		}
	}
}

// A LEFTOVER ADDRESS MUST NOT BE PROBED UNDER ANOTHER DOMAIN'S NAME.
func TestTheProbeRefusesAnAddressTypedForAnotherDomainAndNamesTheDomainInThePlan(t *testing.T) {
	out := adBridgeHarness(t, `
mk('ad-peer'); mk('ad-host', '10.0.0.9'); mk('ad-domain', 'a.local'); mk('ad-target-msg'); mk('ad-sight-probe');
var sent = [];
fetch = function (u, o) { sent.push(JSON.parse(o.body)); return Promise.resolve({ json: function () { return Promise.resolve({plan:{hosts:1, ports:'88', loud:'x', command:'scan 10.0.0.9/32'}}); } }); };
(async function () {
  // the form holds domain A's DC; the operator right-clicks domain B
  await adSightProbe({id:'ad:b.local', kind:'ad', observer:'peerA', dc_host:'dc01.b.local'});
  var refused = els['ad-sight-probe'].innerHTML, sentAfterRefusal = sent.length;
  // the same address for the SAME domain is used, and the plan names the domain
  els['ad-domain'].value = 'B.Local ';
  await adSightProbe({id:'ad:b.local', kind:'ad', observer:'peerA', dc_host:'dc01.b.local'});
  console.log(JSON.stringify({refused:refused, sentAfterRefusal:sentAfterRefusal, plan: els['ad-sight-probe'].innerHTML, cidr: sent[0] && sent[0].cidr}));
})();
`)
	for _, want := range []string{
		`"sentAfterRefusal":0`, `is for a.local, not b.local, so it was not used`,
		`probing a controller of b.local at 10.0.0.9`, `"cidr":"10.0.0.9/32"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s\n got: %s", want, out)
		}
	}
}

// An AD node is not a peer. Until the click-through lands, every path that
// treats a node as something to talk to must pass it by.
func TestAnADNodeIsNeverTreatedAsAPeer(t *testing.T) {
	page := string(GraphHTML)
	render := extractJSFunc(t, page, "renderTopology")

	for _, ev := range []string{"nodes.on('click'", "nodes.on('contextmenu'"} {
		i := strings.Index(render, ev)
		if i < 0 {
			t.Fatalf("renderTopology lost %s", ev)
		}
		body := render[i:]
		body = body[:strings.Index(body, "});")]
		g := strings.Index(body, "kind === 'ad'")
		if g < 0 {
			t.Errorf("%s handler must guard on kind === 'ad'", ev)
			continue
		}
		for _, peerPath := range []string{"createTab", "fetchPeerDetails", "showCtxMenu", "selectNode"} {
			if p := strings.Index(body, peerPath); p >= 0 && p < g {
				t.Errorf("%s handler reaches %s before the kind === 'ad' guard", ev, peerPath)
			}
		}
	}

	badges := extractJSFunc(t, page, "fetchAllNodeBadges")
	if !strings.Contains(badges, "kind === 'ad'") {
		t.Error("fetchAllNodeBadges must skip AD nodes: /api/node-details on 'ad:corp.local' is a probe of nothing")
	}
	agents := extractJSFunc(t, page, "rmAgentNodes")
	if !strings.Contains(agents, "'ad'") {
		t.Error("rmAgentNodes must not offer a domain as a beacon target")
	}
}

// ── THE BRIDGE: FROM A PASSIVE SIGHTING TO A PREFILLED BREAKER ──────────────
//
// The whole feature exists for this: an operator sees a domain that was found
// without sending anything, clicks it, and lands in the AD Breaker with the
// target filled in. What they do next is their choice — and going active (a
// scan from a watched host) is a SECOND decision, with its cost shown first.
//
// The tests that run adFromSighting / adSightProbe / adProbe under node prove
// the wiring and the behaviour of those functions against a stubbed page. They
// do not prove a browser opens the card, shows the message or lays the menu
// out; a person has to click through against a real domain for that.

// adBridgeHarness runs js against the real bridge functions, lifted from the
// page, with a fake document and every network and card function stubbed so the
// test can count what was called. fetch() is counted and refuses.
func adBridgeHarness(t *testing.T, js string) string {
	t.Helper()
	node := needNode(t)
	page := string(GraphHTML)
	var src strings.Builder
	src.WriteString(`
var calls = [];
var els = {};
function mk(id, v) { els[id] = {id:id, value:v||'', checked:false, style:{}, innerHTML:'', textContent:'', placeholder:'', focus:function(){}}; return els[id]; }
var document = { getElementById: function (id) { return els[id] || null; } };
var AD = { peer:'', host:'', port:'', user:'', secret:'', domain:'', base:'', rootDN:'' };
var adSightHonesty = [];
function escHtml(s){ if (s == null) return ''; return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
function openADCard() { calls.push('openADCard'); }
function adTab(n) { calls.push('adTab:' + n); }
function adConnect() { calls.push('adConnect'); }
function adDiscover() { calls.push('adDiscover'); }
function fetch() { calls.push('fetch'); return Promise.reject(new Error('the test has no network')); }
`)
	for _, fn := range []string{"adTarget", "adRequire", "adMsg", "adTransportChanged", "adHonesty", "adSightDomain", "adFromSighting", "adSightProbe", "adJSArg", "adProbe"} {
		src.WriteString(extractJSFunc(t, page, fn))
		src.WriteString("\n")
	}
	src.WriteString(js)

	f := filepath.Join(t.TempDir(), "adbridge.js")
	if err := os.WriteFile(f, []byte(src.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("harness threw: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestClickingTheADNodeOpensTheBreakerPrefilledAndDialsNothing(t *testing.T) {
	page := string(GraphHTML)

	// Wired: the click on a domain goes to adFromSighting, and still never
	// reaches the peer path.
	render := extractJSFunc(t, page, "renderTopology")
	i := strings.Index(render, "nodes.on('click'")
	if i < 0 {
		t.Fatal("renderTopology lost the node click handler")
	}
	click := render[i:]
	click = click[:strings.Index(click, "});")]
	g := strings.Index(click, "kind === 'ad'")
	f := strings.Index(click, "adFromSighting(d)")
	if g < 0 || f < g {
		t.Error("the click handler must hand a domain to adFromSighting(d), inside the kind === 'ad' guard")
	}

	// Nothing is dialled: not by the function, and not by anything it names.
	body := extractJSFunc(t, page, "adFromSighting")
	for _, dial := range []string{"adConnect", "adDiscover", "adQuery", "adHunt", "fetch(", "adProbe", "/api/"} {
		if strings.Contains(body, dial) {
			t.Errorf("adFromSighting mentions %q; a click on a passive sighting must send nothing", dial)
		}
	}
	for _, want := range []string{"'ad-peer'", "'ad-host'", "'ad-domain'", "adTransportChanged()", "openADCard()", "adTab('target')"} {
		if !strings.Contains(body, want) {
			t.Errorf("adFromSighting does not %s", want)
		}
	}
	if strings.Contains(body, "'389'") || strings.Contains(body, "'636'") {
		t.Error("the port must follow the chosen transport through adTransportChanged(), not be hardcoded")
	}

	// And run: a sighting with a DC host, and one with only a domain.
	out := adBridgeHarness(t, `
mk('ad-peer'); mk('ad-host'); mk('ad-port'); mk('ad-domain'); mk('ad-secret', 'hunter2'); mk('ad-target-msg');
var tr = mk('ad-transport', 'starttls');
adFromSighting({id:'ad:corp.local', name:'corp.local', kind:'ad', observer:'12D3KooWpeerA', observers:['12D3KooWpeerA'], dc_host:'dc01.corp.local'});
var one = {peer: els['ad-peer'].value, host: els['ad-host'].value, domain: els['ad-domain'].value, port: els['ad-port'].value};

// An empty field reads the same as a missing one: fall back to the domain.
adFromSighting({id:'ad:other.local', name:'other.local', kind:'ad', observer:'12D3KooWpeerB', observers:['12D3KooWpeerB']});
var two = {peer: els['ad-peer'].value, host: els['ad-host'].value, domain: els['ad-domain'].value};

tr.value = 'ldaps';
adFromSighting({id:'ad:corp.local', name:'corp.local', kind:'ad', observer:'12D3KooWpeerA', dc_host:'dc01.corp.local'});
var ldaps = els['ad-port'].value;

console.log(JSON.stringify({one:one, two:two, ldaps:ldaps, calls:calls.slice(0,3)}));
`)
	for _, want := range []string{
		`"peer":"12D3KooWpeerA","host":"dc01.corp.local","domain":"corp.local","port":"389"`,
		`"two":{"peer":"12D3KooWpeerB","host":"other.local","domain":"other.local"}`,
		`"ldaps":"636"`,
		`"calls":["openADCard","adTab:target"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the prefill is wrong: missing %s\n got: %s", want, out)
		}
	}
	for _, bad := range []string{"adConnect", "adDiscover", "fetch"} {
		if strings.Contains(out, bad) {
			t.Errorf("the prefill called %s; nothing may be dialled", bad)
		}
	}
}

func TestTheProbeFromAnADNodeAsksBeforeItScans(t *testing.T) {
	page := string(GraphHTML)

	// Wired: the menu has the entry, the right-click reaches it, and the entry
	// hands over to adSightProbe.
	render := extractJSFunc(t, page, "renderTopology")
	i := strings.Index(render, "nodes.on('contextmenu'")
	if i < 0 {
		t.Fatal("renderTopology lost the node contextmenu handler")
	}
	ctx := render[i:]
	ctx = ctx[:strings.Index(ctx, "});")]
	g := strings.Index(ctx, "kind === 'ad'")
	m := strings.Index(ctx, "showADCtxMenu(")
	if g < 0 || m < g {
		t.Error("the contextmenu handler must open the domain's own menu inside the kind === 'ad' guard")
	}
	menu := extractJSFunc(t, page, "showADCtxMenu")
	if !strings.Contains(menu, "probe DC ports from") {
		t.Error("the domain menu has no 'probe DC ports from <peer>' entry")
	}
	if !strings.Contains(menu, "adSightProbe(") {
		t.Error("the menu entry does not run adSightProbe")
	}

	// The call itself: the DC as a /32, the five directory ports, the observer,
	// the box in the Target pane — and NO fifth argument. That absence is what
	// makes the cost come first.
	probe := extractJSFunc(t, page, "adSightProbe")
	call := regexpFind(t, probe, `adProbe\([^;]*\);`)
	for _, want := range []string{"88,389,445,636,3268", "/32", "'ad-sight-probe'"} {
		if !strings.Contains(probe, want) {
			t.Errorf("adSightProbe does not use %s", want)
		}
	}
	if strings.Count(strings.Replace(call, "88,389,445,636,3268", "", 1), ",") != 3 {
		t.Errorf("adSightProbe must call adProbe(cidr, ports, peer, box) with confirmed left out, got %s", call)
	}
	if !strings.Contains(page, `id="ad-sight-probe"`) {
		t.Error("there is no box in the AD card for the two-step to render into")
	}

	// Run: with an address the cost step is rendered and nothing is run.
	out := adBridgeHarness(t, `
mk('ad-peer'); mk('ad-host'); mk('ad-target-msg'); mk('ad-sight-probe');
var bodies = [];
fetch = function (url, o) {
  calls.push('fetch ' + url);
  bodies.push(JSON.parse(o.body));
  return Promise.resolve({ json: function () { return Promise.resolve({plan:{hosts:1, ports:'88,389,445,636,3268', loud:'a scan is LOUD', command:'scan 10.0.0.5/32 88,389,445,636,3268'}}); } });
};
(async function () {
  await adSightProbe({id:'ad:corp.local', kind:'ad', observer:'12D3KooWpeerA', dc_host:'10.0.0.5'});
  console.log(JSON.stringify({bodies:bodies, html: els['ad-sight-probe'].innerHTML, calls:calls}));
})();
`)
	for _, want := range []string{
		`"peer":"12D3KooWpeerA"`, `"cidr":"10.0.0.5/32"`, `"ports":"88,389,445,636,3268"`,
		`"plan_only":true`, // THE COST FIRST: the request that went out asked for a plan, not a scan
		`run it from 12D3KooWpeer`, `a scan is LOUD`,
		`"openADCard"`, `"adTab:target"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the first click must plan, not scan: missing %s\n got: %s", want, out)
		}
	}
	if strings.Contains(out, `"plan_only":false`) {
		t.Errorf("the first click ran the scan\n got: %s", out)
	}
	if n := strings.Count(out, "fetch /api/ad/probe"); n != 1 {
		t.Errorf("expected exactly one request (the plan), got %d\n got: %s", n, out)
	}
	// The second click's button carries everything the first one used, plus 1.
	if !strings.Contains(out, `&quot;12D3KooWpeerA&quot;`) || !strings.Contains(out, `&quot;ad-sight-probe&quot;`) || !strings.Contains(out, `,1)`) {
		t.Errorf("the confirm button does not carry the peer, the box and the confirmation\n got: %s", out)
	}
}

func TestTheProbeFromAnADNodeSaysWhyInsteadOfRunningBlind(t *testing.T) {
	// No present observer: nothing to scan FROM. Say so; do not send an empty peer.
	// A sighting carries a name, never an address (adsight.Sighting has no IP
	// field on purpose), and a name is not a CIDR: say so; do not resolve it
	// from the console.
	out := adBridgeHarness(t, `
mk('ad-peer'); mk('ad-host'); mk('ad-target-msg'); mk('ad-sight-probe');
(async function () {
  await adSightProbe({id:'ad:corp.local', kind:'ad', away:true, observer:'', observers:['gone'], dc_host:'10.0.0.5'});
  var away = els['ad-sight-probe'].innerHTML;
  var afterAway = calls.filter(function (c) { return c === 'fetch'; }).length;

  els['ad-sight-probe'].innerHTML = '';
  await adSightProbe({id:'ad:corp.local', kind:'ad', observer:'12D3KooWpeerA', dc_host:'dc01.corp.local'});
  var named = els['ad-sight-probe'].innerHTML;

  // The operator can supply the address in the form, for THIS domain.
  els['ad-host'].value = '10.0.0.9'; mk('ad-domain', 'corp.local');
  var sent = null;
  fetch = function (u, o) { sent = JSON.parse(o.body); return Promise.resolve({ json: function () { return Promise.resolve({plan:{hosts:1, ports:'88', loud:'x', command:'c'}}); } }); };
  await adSightProbe({id:'ad:corp.local', kind:'ad', observer:'12D3KooWpeerA', dc_host:'dc01.corp.local'});
  console.log(JSON.stringify({away:away, fetchesAfterAway:afterAway, named:named, fetchesAfterNamed:calls.filter(function (c) { return c === 'fetch'; }).length, sent:sent}));
})();
`)
	for _, want := range []string{
		`no peer that saw this domain is on the mesh`, `"fetchesAfterAway":0`,
		`carries a DNS name`, `needs an address`, `put the DC's IP in the DC host field and probe again`, `"fetchesAfterNamed":0`,
		`"cidr":"10.0.0.9/32"`, `"peer":"12D3KooWpeerA"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s\n got: %s", want, out)
		}
	}
}

func TestTheExistingProbeCallSitesKeepTheirBehaviour(t *testing.T) {
	page := string(GraphHTML)

	// The two Segments-pane callers are untouched: one argument, the CIDR. The
	// parameterisation is in the DEFAULTS, so they cannot have drifted.
	var sites []string
	for _, line := range strings.Split(page, "\n") {
		if strings.Contains(line, `adProbe(\'`) {
			sites = append(sites, strings.TrimSpace(line))
		}
	}
	// the two callers + the confirm button inside adProbe itself
	if len(sites) != 3 {
		t.Fatalf("expected the two Segments callers and adProbe's own confirm button, found %d:\n%s", len(sites), strings.Join(sites, "\n"))
	}
	wants := []string{
		`onclick="adProbe(\'' +`, // the dark subnet in the segment graph: its encoded label follows
		`onclick="adProbe(\'' + encodeURIComponent(sg.cidr || '') + '\')">probe from peer</button>'`,
	}
	for _, w := range wants {
		found := false
		for _, s := range sites {
			if strings.Contains(s, w) {
				found = true
			}
		}
		if !found {
			t.Errorf("a Segments caller changed: no line with %s", w)
		}
	}
	if !strings.Contains(page, "encodeURIComponent(n.label) + '\\')\"'") {
		t.Error("the segment graph's dark-subnet caller changed")
	}

	// And run: one argument means the AD-card peer, empty ports, and the
	// probe-<cidr> box, exactly as before.
	out := adBridgeHarness(t, `
mk('ad-peer', 'formPeer'); mk('ad-target-msg');
mk('probe-10_9_0_0_24');
var sent = null;
fetch = function (u, o) { sent = JSON.parse(o.body); return Promise.resolve({ json: function () { return Promise.resolve({plan:{hosts:256, ports:'445,3389,22,80', loud:'LOUD', command:'scan 10.9.0.0/24 445,3389,22,80'}}); } }); };
(async function () {
  await adProbe(encodeURIComponent('10.9.0.0/24'));
  console.log(JSON.stringify({sent:sent, box: els['probe-10_9_0_0_24'].innerHTML}));
})();
`)
	for _, want := range []string{
		`"peer":"formPeer"`, `"cidr":"10.9.0.0/24"`, `"ports":""`, `"plan_only":true`,
		`run it from formPeer`,
		// The confirm button re-renders the SAME call: no pinned peer, no box.
		`adProbe('10.9.0.0%2F24',&quot;&quot;,&quot;&quot;,&quot;&quot;,1)`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the Segments probe changed: missing %s\n got: %s", want, out)
		}
	}

	// With no peer in the form it still refuses, and says so in ITS box.
	out = adBridgeHarness(t, `
mk('ad-peer', ''); mk('ad-target-msg'); mk('probe-10_9_0_0_24');
(async function () {
  await adProbe(encodeURIComponent('10.9.0.0/24'));
  console.log(JSON.stringify({fetches: calls.length, box: els['probe-10_9_0_0_24'].innerHTML}));
})();
`)
	if !strings.Contains(out, `"fetches":0`) || !strings.Contains(out, "no peer chosen") {
		t.Errorf("a probe with no peer must refuse before any request\n got: %s", out)
	}
}

// regexpFind returns the first match of pattern in s or fails the test.
func regexpFind(t *testing.T, s, pattern string) string {
	t.Helper()
	m := regexp.MustCompile(pattern).FindString(s)
	if m == "" {
		t.Fatalf("no match for %s", pattern)
	}
	return m
}

// The bridge pivots through the peer that placed the node. A departed observer
// is never offered: with none present the field is empty, and the probe says so.
func TestAMergedDomainNodeNamesThePresentObserverAndNeverADepartedOne(t *testing.T) {
	out := adNodeHarness(t, `
var data = { nodes: [{id:'peerA', cidr_range:'10.0.1.0/24'}], edges: [] };
var mk = function (peer, seen) { return {domain:'corp.local', tier:'srv', source:'netintel', peer:peer, seen:seen}; };
adSightMerge(data, {
  domains: [{domain:'corp.local', tier:'srv', observers:['gone','peerA'], sightings:[mk('gone','2026-10-28T11:00:00Z'), mk('peerA','2026-10-28T10:00:00Z')]},
            {domain:'lost.local', tier:'srv', observers:['gone'], sightings:[mk('gone','2026-10-28T11:00:00Z')]}],
  nodes: [{id:'ad:corp.local', label:'corp.local', kind:'ad', tier:'srv', observers:['gone','peerA']},
          {id:'ad:lost.local', label:'lost.local', kind:'ad', tier:'srv', observers:['gone']}],
  edges: []
});
var by = {}; data.nodes.forEach(function (n) { by[n.id] = n; });
console.log(JSON.stringify({corp: by['ad:corp.local'].observer, lost: by['ad:lost.local'].observer}));
`)
	if out != `{"corp":"peerA","lost":""}` {
		t.Errorf("the newest sighting is from a peer that left; the pivot must be the newest PRESENT one, and empty when none is. got %s", out)
	}
}

// A PREFILL REPLACES THE OLD TARGET; IT DOES NOT ANNEX IT.
//
// Same class of bug adProfileLoad guards against for the secret: a field
// silently carried over from a different target and aimed at a new one. A base
// DN belongs to one domain (a query against a container that does not exist
// there), and a stale peer means the bind is dialled from a host the operator
// did not choose. The bind user is the exception: one account is usually reused
// and the field is visible.
func TestThePrefillClearsWhatBelongedToTheOldTarget(t *testing.T) {
	out := adBridgeHarness(t, `
mk('ad-peer', 'stalePeer'); mk('ad-host', 'old.host'); mk('ad-port'); mk('ad-domain', 'old.local');
mk('ad-base', 'DC=old,DC=local'); mk('ad-user', 'alice@old.local'); mk('ad-secret', 'hunter2');
mk('ad-target-msg'); mk('ad-transport', 'ldaps');
mk('ad-insecure').checked = true; mk('ad-simple').checked = true;
var snap = function () { return {peer: els['ad-peer'].value, base: els['ad-base'].value, user: els['ad-user'].value, secret: els['ad-secret'].value, domain: els['ad-domain'].value, insecure: els['ad-insecure'].checked, simple: els['ad-simple'].checked, transport: els['ad-transport'].value}; };

adFromSighting({id:'ad:new.local', kind:'ad', away:true, observer:'', observers:['gone']});
var away = snap();

els['ad-peer'].value = 'stalePeer'; els['ad-base'].value = 'DC=old,DC=local'; els['ad-secret'].value = 'hunter2';
els['ad-insecure'].checked = true; els['ad-simple'].checked = true;
adFromSighting({id:'ad:new.local', kind:'ad', observer:'12D3KooWpeerA', observers:['12D3KooWpeerA']});
console.log(JSON.stringify({away:away, observed:snap()}));
`)
	for _, want := range []string{
		// no present observer: the pivot is cleared, not left as it was
		`"away":{"peer":"","base":"","user":"alice@old.local","secret":"","domain":"new.local","insecure":false,"simple":false,"transport":"ldaps"}`,
		`"observed":{"peer":"12D3KooWpeerA","base":"","user":"alice@old.local","secret":"","domain":"new.local","insecure":false,"simple":false,"transport":"ldaps"}`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the prefill carried the old target over: missing %s\n got: %s", want, out)
		}
	}
}

// The reason the console never resolves the DC's name is written where someone
// would be tempted to add a resolver, and names both options and what each breaks.
func TestTheProbeEntryExplainsWhyTheConsoleDoesNotResolveTheName(t *testing.T) {
	menu := extractJSFunc(t, string(GraphHTML), "showADCtxMenu")
	menu = strings.Join(strings.Fields(strings.ReplaceAll(menu, "//", " ")), " ")
	for _, want := range []string{"DOES NOT RESOLVE", "egress from the operator's IP", "DNS traffic from a monitored host", "finding the domain cost nothing"} {
		if !strings.Contains(menu, want) {
			t.Errorf("the comment above the probe entry lacks %q", want)
		}
	}
}
