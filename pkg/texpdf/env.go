package texpdf

// Environments (lists, tables, figures), the native figure drawing, and the
// template's own composite macros (\finding, \rdEvidence, \rdTitlePage).

import (
	"fmt"
	"math"
	"strings"
)

// environment handles \begin{name} … \end{name}. It returns the index of the
// matching \end so the caller can continue after it.
func (r *renderer) environment(n node, nodes []node, i int) int {
	// Same reason as macro(): the body is walked, and a nested sub-source
	// would otherwise leave the position pointing inside a string.
	at := r.curPos
	defer func() { r.curPos = at }()

	body, end := collectEnv(nodes, i, n.text)

	switch n.text {
	case "document":
		r.inDoc = true
		r.walk(body)
		r.flushPara()
		r.inDoc = false

	case "itemize", "enumerate", "description":
		r.list(n.text, body)

	case "longtable", "tabular", "tabularx", "array":
		r.table(n, body)

	case "figure", "figure*", "table", "table*":
		r.flushPara()
		r.advance(r.opt.BaseSize * 0.5)
		r.push()
		r.para.align = alignCenter
		r.walk(body)
		r.flushPara()
		r.pop()
		r.para.align = alignLeft
		r.advance(r.opt.BaseSize * 0.5)

	case "center", "flushleft", "flushright":
		r.flushPara()
		r.push()
		switch n.text {
		case "center":
			r.para.align = alignCenter
		case "flushright":
			r.para.align = alignRight
		default:
			r.para.align = alignLeft
		}
		r.walk(body)
		r.flushPara()
		r.pop()
		r.para.align = alignLeft

	case "minipage":
		// Rendered as plain flow at the current width. A true minipage is a
		// box of a declared width; honouring that would need a nested layout
		// context, and the only places the template uses one are the callouts,
		// which \colorbox already handles.
		r.walk(body)

	case "titlepage":
		r.walk(body)
		r.flushPara()
		if r.cur > 0 {
			r.newPage()
		}

	case "tikzpicture", "pgfpicture":
		// The TikZ fallback of a figure whose data sidecar we already drew (or
		// could not find). Never interpreted — see figure().
		if !r.drewFigure {
			r.unsup.Note("a tikzpicture with no figure data — drawn as a placeholder")
			r.placeholder("figure")
		}
		r.drewFigure = false

	case "equation", "equation*", "displaymath", "align", "align*",
		"eqnarray", "eqnarray*", "gather", "gather*", "multline", "multline*":
		// A display-math environment is set as a centred plain-text line, the
		// same as \[ … \]. Walking the body as ordinary content inlined the
		// formula into the preceding paragraph, so "E = mc^2" arrived in the
		// middle of a sentence about something else.
		r.noteMath(flatten(body))
		r.displayMath(mathToText(flatten(body)))

	case "quote", "quotation":
		// Indented on both sides, which is what a block quotation IS. The
		// previous behaviour — walk the body as a plain paragraph — lost the
		// only thing that distinguishes a quotation from the prose around it.
		r.flushPara()
		r.advance(r.opt.BaseSize * 0.3)
		savedX1 := r.x1
		r.x1 -= r.opt.BaseSize * 1.6
		r.push()
		r.para.indent = r.opt.BaseSize * 1.6
		r.st.size = r.opt.BaseSize * 0.95
		r.walk(body)
		r.flushPara()
		r.pop()
		r.x1 = savedX1
		r.para.indent = 0
		r.advance(r.opt.BaseSize * 0.3)

	case "verbatim", "lstlisting", "Verbatim":
		r.unsup.Note("\\begin{" + n.text + "} — rendered as monospaced text")
		r.push()
		r.st.font = r.st.font.Mono()
		r.st.size = r.opt.BaseSize * 0.82
		r.walk(body)
		r.flushPara()
		r.pop()

	default:
		r.unsup.Note("\\begin{" + n.text + "}")
		r.walk(body)
	}
	return end
}

// collectEnv gathers the nodes up to the matching \end{name}, respecting
// nesting of the same environment.
func collectEnv(nodes []node, i int, name string) ([]node, int) {
	depth := 0
	var body []node
	for j := i + 1; j < len(nodes); j++ {
		n := nodes[j]
		if n.kind == nEnvBegin && n.text == name {
			depth++
		}
		if n.kind == nEnvEnd && n.text == name {
			if depth == 0 {
				return body, j
			}
			depth--
		}
		body = append(body, n)
	}
	return body, len(nodes) - 1
}

// ── lists ──

func (r *renderer) list(kind string, body []node) {
	r.flushPara()
	r.advance(r.opt.BaseSize * 0.25)

	// Split on \item.
	var items [][]node
	var cur []node
	started := false
	for _, n := range body {
		if n.kind == nMacro && (n.text == "item" || n.text == "item*") {
			if started {
				items = append(items, cur)
			}
			cur = nil
			started = true
			// \item[label] in a description carries its label as the optional
			// argument; \item{...} would have swallowed the text, so the
			// scanner's arity for item is 1 and we put it back.
			if n.opt != "" {
				cur = append(cur, node{kind: nMacro, text: "textbf", args: []string{n.opt}},
					node{kind: nText, text: " "})
			}
			if len(n.args) > 0 {
				cur = append(cur, scan(n.args[0])...)
			}
			continue
		}
		if started {
			cur = append(cur, n)
		}
	}
	if started {
		items = append(items, cur)
	}

	indent := r.opt.BaseSize * 1.25
	for idx, it := range items {
		marker := "•  "
		if kind == "enumerate" {
			marker = fmt.Sprintf("%d.  ", idx+1)
		}
		if kind == "description" {
			marker = ""
		}
		r.para.indent = indent
		r.para.hanging = TextWidth(r.st.font, r.st.size, marker)
		r.para.bullet = marker
		r.walk(it)
		r.flushPara()
		r.para.indent, r.para.hanging = 0, 0
	}
	r.advance(r.opt.BaseSize * 0.25)
}

// ── tables ──

// table renders longtable/tabular. Column widths come from the p{…} specs when
// present (which the generator always emits); otherwise the available width is
// divided evenly.
func (r *renderer) table(env node, body []node) {
	r.flushPara()
	spec := env.opt
	for _, a := range env.args {
		if strings.ContainsAny(a, "plcrX|@") {
			spec = a
			break
		}
	}
	widths := r.columnWidths(spec)

	// Split the body into rows on \\ and cells on &, tracking the row tint
	// macros the generator emits.
	var rows []tblRow
	curRow := tblRow{}
	curCell := tblCell{}

	flushCell := func() {
		curRow.cells = append(curRow.cells, curCell)
		curCell = tblCell{}
	}
	flushRow := func() {
		flushCell()
		// A trailing empty cell from "… \\\n" is not a column.
		if len(curRow.cells) > 0 {
			last := curRow.cells[len(curRow.cells)-1]
			if len(last.nodes) == 0 && len(curRow.cells) > len(widths) {
				curRow.cells = curRow.cells[:len(curRow.cells)-1]
			}
		}
		if !rowEmpty(curRow.cells) {
			rows = append(rows, curRow)
		}
		curRow = tblRow{}
	}

	for _, n := range body {
		switch {
		case n.kind == nRowEnd:
			flushRow()
		case n.kind == nAmp:
			flushCell()
		case n.kind == nMacro && n.text == "rdHeadRow":
			curRow.header = true
		case n.kind == nMacro && n.text == "rdTintRow":
			curRow.tint = true
		case n.kind == nMacro && n.text == "rowcolor":
			curRow.tint = true
		case n.kind == nMacro && (n.text == "endhead" || n.text == "endfirsthead" ||
			n.text == "endfoot" || n.text == "endlastfoot" || n.text == "hline" ||
			n.text == "toprule" || n.text == "midrule" || n.text == "bottomrule"):
			// longtable bookkeeping: the renderer repeats no header across
			// pages (a rest-gap, recorded once).
			if n.text == "endhead" {
				r.unsup.Note("longtable \\endhead — a header is not repeated on later pages")
			}
		case n.kind == nPar:
			// A blank line inside a table is layout noise.
		default:
			curCell.nodes = append(curCell.nodes, n)
		}
	}
	flushRow()
	if len(rows) == 0 {
		return
	}

	if len(widths) == 0 {
		widths = evenWidths(maxCells(rows), r.x1-r.x0)
	}

	pad := Pt(4)
	r.advance(r.opt.BaseSize * 0.3)

	// KEEP A SHORT TABLE TOGETHER. Without this a six-row severity table landed
	// with its header and one row at the foot of a page and the rest overleaf,
	// which reads as a mistake rather than as a page break. If the whole table
	// would fit on a fresh page but not in the room left here, break first.
	//
	// The estimate is deliberately coarse — one line per row plus padding — and
	// only ever triggers a break, never suppresses one, so being wrong costs at
	// most an unnecessary page break on a table that was about to break anyway.
	if est := estimateTableHeight(rows, r.leading()*0.92, pad); est > r.room() &&
		est < r.height && r.cur > 0 {
		r.newPage()
	}

	for _, rw := range rows {
		// Measure: lay every cell out at its column width and take the tallest.
		lineSets := make([][][]span, len(rw.cells))
		maxLines := 1
		for ci, c := range rw.cells {
			w := colWidth(widths, ci) - 2*pad
			spans := r.cellSpans(c.nodes, rw.header)
			ls := breakLinesHard(spans, w)
			lineSets[ci] = ls
			if len(ls) > maxLines {
				maxLines = len(ls)
			}
		}
		lead := r.leading() * 0.92
		h := Pt(maxLines)*lead + pad
		r.need(h)

		top := r.cur
		// Row background.
		switch {
		case rw.header:
			r.doc.SetFill(r.colors["rdprimary"])
			r.doc.Rect(r.x0, r.y(top+h), r.x1-r.x0, h, true)
		case rw.tint:
			r.doc.SetFill(r.colors["rdrowtint"])
			r.doc.Rect(r.x0, r.y(top+h), r.x1-r.x0, h, true)
		}

		x := r.x0
		for ci := range rw.cells {
			cw := colWidth(widths, ci)
			for li, ln := range lineSets[ci] {
				baseline := r.y(top + pad*0.5 + Pt(li+1)*lead*0.86)
				cx := x + pad
				for _, sp := range ln {
					r.doc.Text(cx, baseline, sp.font, sp.size, sp.color, sp.text)
					if sp.link != "" {
						w := TextWidth(sp.font, sp.size, sp.text)
						r.doc.LinkURI(cx, baseline-2, w, sp.size*1.1, sp.link)
					}
					cx += TextWidth(sp.font, sp.size, sp.text)
				}
			}
			x += cw
		}
		// Rule under every row but the header (whose fill is its separator).
		if !rw.header {
			r.doc.SetStroke(r.colors["rdrule"])
			r.doc.SetLineWidth(0.4)
			r.doc.Line(r.x0, r.y(top+h), r.x1, r.y(top+h))
		}
		r.advance(h)
	}
	r.advance(r.opt.BaseSize * 0.5)
}

// cellSpans renders a cell's nodes into spans without touching the page, by
// borrowing the paragraph accumulator.
func (r *renderer) cellSpans(nodes []node, header bool) []span {
	saved := r.para
	savedCell := r.inCell
	r.para = paraState{}
	r.inCell = true
	r.push()
	r.st.size = r.opt.BaseSize * 0.88
	if header {
		r.st.font = r.st.font.Bold()
		r.st.color = White
	}
	r.walk(nodes)
	spans := r.para.spans
	r.pop()
	r.para = saved
	r.inCell = savedCell
	return spans
}

// estimateTableHeight is a lower bound on a table's height: one line per row.
// A row whose cell wraps is taller, which is why this may only be used to
// decide whether to break EARLY — never to decide that a table fits.
func estimateTableHeight(rows []tblRow, lead, pad Pt) Pt {
	return Pt(len(rows))*(lead+pad*0.5) + pad
}

// tblCell / tblRow are one parsed table cell and row.
type tblCell struct{ nodes []node }

type tblRow struct {
	cells  []tblCell
	header bool
	tint   bool
}

// rowEmpty reports whether a row carries no content at all — the generator
// emits a trailing newline after the last \\, which would otherwise draw an
// empty striped row at the foot of every table.
func rowEmpty(cells []tblCell) bool {
	for _, c := range cells {
		for _, n := range c.nodes {
			if n.kind == nText && strings.TrimSpace(n.text) == "" {
				continue
			}
			return false
		}
	}
	return true
}

// maxCells is the widest row, used when the column spec gave no widths.
func maxCells(rows []tblRow) int {
	m := 0
	for _, r := range rows {
		if len(r.cells) > m {
			m = len(r.cells)
		}
	}
	return m
}

// columnWidths parses a column spec into absolute widths. p{0.26\linewidth}
// is the form the generator emits; l/c/r/X get an equal share of what is left.
func (r *renderer) columnWidths(spec string) []Pt {
	if strings.TrimSpace(spec) == "" {
		return nil
	}
	avail := r.x1 - r.x0
	var out []Pt
	flexible := 0
	i := 0
	for i < len(spec) {
		switch spec[i] {
		case 'p', 'm', 'b':
			// p{...}
			j := strings.IndexByte(spec[i:], '{')
			if j < 0 {
				i++
				continue
			}
			start := i + j + 1
			depth := 1
			k := start
			for k < len(spec) && depth > 0 {
				if spec[k] == '{' {
					depth++
				}
				if spec[k] == '}' {
					depth--
				}
				k++
			}
			out = append(out, r.lenToPt(spec[start:k-1]))
			i = k
		case 'l', 'c', 'r', 'X':
			out = append(out, -1)
			flexible++
			i++
		case '@', '!':
			// @{...} inter-column material: skip its group.
			j := strings.IndexByte(spec[i:], '{')
			if j < 0 {
				i++
				continue
			}
			k := i + j + 1
			depth := 1
			for k < len(spec) && depth > 0 {
				if spec[k] == '{' {
					depth++
				}
				if spec[k] == '}' {
					depth--
				}
				k++
			}
			i = k
		default:
			i++
		}
	}
	if flexible > 0 {
		used := Pt(0)
		for _, w := range out {
			if w > 0 {
				used += w
			}
		}
		share := (avail - used) / Pt(flexible)
		if share < 20 {
			share = 20
		}
		for i := range out {
			if out[i] < 0 {
				out[i] = share
			}
		}
	}
	return out
}

func evenWidths(n int, avail Pt) []Pt {
	if n <= 0 {
		return nil
	}
	out := make([]Pt, n)
	for i := range out {
		out[i] = avail / Pt(n)
	}
	return out
}

func colWidth(widths []Pt, i int) Pt {
	if i < len(widths) {
		return widths[i]
	}
	if len(widths) > 0 {
		return widths[len(widths)-1]
	}
	return 100
}

// ── callouts, evidence, severity ──

// callout renders \colorbox{c}{…} as a full-width tinted panel, which is what
// the template uses it for (the impact and recommendation blocks).
func (r *renderer) callout(bg RGB, raw string) {
	if r.inCell {
		// Inside a table cell there is no page position to fill behind; the
		// content still belongs in the cell.
		r.walk(scanArg(raw))
		return
	}
	r.flushPara()
	inner := scan(raw)

	// Measure by laying the content out on a scratch cursor, then draw the
	// panel and replay. Two passes, because a panel must know its height
	// before it can be filled behind its text.
	// The text is inset on BOTH sides. Only the left inset was there at first,
	// so a long recommendation ran to the panel's right edge and read as if it
	// had been clipped. x1 is the renderer's right text boundary, so shrinking
	// it is how a block narrows — there is no per-paragraph right margin, and
	// adding one for this single case would be a second mechanism.
	const calloutPad = Pt(9)
	savedX1 := r.x1
	r.x1 -= calloutPad

	savedCur := r.cur
	savedPage := r.doc.cur
	probe := &Page{}
	r.doc.cur = probe
	r.cur = 0
	r.push()
	r.para.indent = calloutPad
	r.walk(inner)
	r.flushPara()
	r.pop()
	h := r.cur + 10
	r.doc.cur = savedPage
	r.cur = savedCur

	r.x1 = savedX1
	r.need(h + 6)
	top := r.cur
	r.doc.SetFill(bg)
	r.doc.Rect(r.x0, r.y(top+h), r.x1-r.x0, h, true)
	r.advance(5)
	r.x1 -= calloutPad
	r.push()
	r.para.indent = calloutPad
	r.walk(inner)
	r.flushPara()
	r.pop()
	r.x1 = savedX1
	// Keep the cursor consistent with the panel we actually drew.
	if r.cur < top+h {
		r.cur = top + h
	}
	r.advance(r.opt.BaseSize * 0.5)
}

// evidence renders \rdEvidence{caption}{body} as a dark monospaced block.
func (r *renderer) evidence(caption, body string) {
	if r.inCell {
		r.push()
		r.st.font = r.st.font.Mono()
		r.walk(scanArg(strings.ReplaceAll(body, `\\`, " ")))
		r.pop()
		return
	}
	r.flushPara()
	lines := strings.Split(body, `\\`)
	size := r.opt.BaseSize * 0.78
	lead := size * 1.4
	h := Pt(len(lines))*lead + 10
	r.need(h + 8)

	top := r.cur
	r.doc.SetFill(r.colors["rdcover"])
	r.doc.Rect(r.x0, r.y(top+h), r.x1-r.x0, h, true)

	for i, ln := range lines {
		baseline := r.y(top + 6 + Pt(i+1)*lead*0.85)
		// Render each line through the normal pipeline so \hspace and escapes
		// behave, but force the mono face and the light-on-dark colour.
		saved := r.para
		r.para = paraState{}
		r.push()
		r.st.font = FontMono
		r.st.size = size
		r.st.color = White
		r.walk(scanArg(ln))
		spans := r.para.spans
		r.pop()
		r.para = saved
		x := r.x0 + 8
		for _, sp := range spans {
			sp.font, sp.color, sp.size = FontMono, White, size
			r.doc.Text(x, baseline, sp.font, sp.size, sp.color, sp.text)
			x += TextWidth(sp.font, sp.size, sp.text)
		}
	}
	r.advance(h)
	if strings.TrimSpace(stripMacros(caption)) != "" {
		r.caption(caption)
	}
	r.advance(r.opt.BaseSize * 0.4)
}

var severityColorName = map[string]string{
	"critical": "rdsevcritical", "high": "rdsevhigh", "medium": "rdsevmedium",
	"low": "rdsevlow", "info": "rdsevinfo",
}

// severityBadge draws the coloured label \rdSeverity produces.
//
// It takes two forms deliberately. In normal flow it is a filled badge on its
// own line — drawn, not a span, because a span cannot carry a background. In a
// TABLE CELL it is a bold coloured word instead: a cell's spans are measured
// before the row's position is known, so a badge drawn at the paragraph cursor
// would land on whatever the page was doing at the time. That was not a
// hypothetical — it printed every severity on top of the row above it.
func (r *renderer) severityBadge(sev string) {
	sev = strings.ToLower(strings.TrimSpace(sev))
	name, ok := severityColorName[sev]
	if !ok {
		name, sev = "rdsevinfo", "info"
	}
	if r.inCell {
		r.push()
		r.st.font = r.st.font.Bold()
		r.st.size = r.st.size * 0.92
		r.st.color = r.color(name)
		r.addText(strings.ToUpper(sev))
		r.pop()
		return
	}

	r.flushPara()
	label := " " + strings.ToUpper(sev) + " "
	size := r.opt.BaseSize * 0.8
	w := TextWidth(FontBold, size, label)
	h := size * 1.45
	r.need(h + 3)
	top := r.cur
	r.doc.SetFill(r.color(name))
	r.doc.Rect(r.x0, r.y(top+h), w, h, true)
	r.doc.Text(r.x0, r.y(top+h*0.72), FontBold, size, White, label)
	r.advance(h + 3)
}

// caption renders a figure/table caption, centred and small.
func (r *renderer) caption(raw string) {
	r.flushPara()
	r.push()
	r.st.size = r.opt.BaseSize * 0.82
	r.st.color = r.colors["rdsevinfo"]
	r.para.align = alignCenter
	r.walk(scanArg(raw))
	r.flushPara()
	r.pop()
	r.para.align = alignLeft
}

// ── \finding ──

// finding renders the template's seven-argument macro:
// {id}{severity}{title}{description}{impact}{attack}{remediation}
func (r *renderer) finding(args []string) {
	get := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	r.flushPara()
	r.advance(r.opt.BaseSize * 0.5)

	id := strings.TrimSpace(unescapeTeX(r.expandDefs(get(0))))
	sev := strings.ToLower(strings.TrimSpace(get(1)))
	title := get(2)

	head := id
	if head != "" {
		head += ": "
	}
	r.heading("subsubsection", head+title)

	r.severityBadge(sev)
	r.flushPara()

	r.walk(scanArg(get(3)))
	r.flushPara()

	r.findingBlock("Measurable event or impact", get(4), r.colors["rdimpact"])
	r.findingList("MITRE ATT&CK", get(5))
	r.findingBlock("Mitigation / recommendation", get(6), r.colors["rdadvice"])
	r.advance(r.opt.BaseSize * 0.6)
}

func (r *renderer) findingBlock(label, items string, bg RGB) {
	if strings.TrimSpace(items) == "" {
		return
	}
	r.flushPara()
	r.push()
	r.st.font = r.st.font.Bold()
	r.addText(label)
	r.flushPara()
	r.pop()
	r.callout(bg, `\begin{itemize}`+items+`\end{itemize}`)
}

func (r *renderer) findingList(label, items string) {
	if strings.TrimSpace(items) == "" {
		return
	}
	r.flushPara()
	r.push()
	r.st.font = r.st.font.Bold()
	r.addText(label)
	r.flushPara()
	r.pop()
	r.walk(scanArg(`\begin{itemize}` + items + `\end{itemize}`))
}

// ── images ──

func (r *renderer) image(path, opts string) {
	path = strings.TrimSpace(unescapeTeX(r.expandDefs(path)))
	if path == "" {
		return
	}
	if r.inCell {
		r.unsup.Note("\\includegraphics inside a table cell")
		r.addText("[" + path + "]")
		return
	}
	data, ok := r.opt.Assets[path]
	if !ok {
		r.warnAt(fmt.Sprintf("\\includegraphics{%s}: asset not in the project", path))
		r.placeholder(path)
		return
	}
	idx, pw, ph, err := r.doc.AddImage(data)
	if err != nil {
		r.warnAt(fmt.Sprintf("\\includegraphics{%s}: %v", path, err))
		r.placeholder(path)
		return
	}
	avail := r.x1 - r.x0
	w := avail
	// width=0.85\linewidth and width=3cm are both used by the template.
	for _, part := range strings.Split(opts, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) == "width" {
			if got := r.lenToPt(v); got > 0 {
				w = got
			}
		}
	}
	if w > avail {
		w = avail
	}
	h := w
	if pw > 0 {
		h = w * Pt(ph) / Pt(pw)
	}
	// An image taller than the text area must be scaled to fit, or it is
	// clipped by the page with no indication that anything is missing.
	if h > r.height-10 {
		scale := (r.height - 10) / h
		w, h = w*scale, h*scale
	}
	r.flushPara()
	r.need(h + 4)
	x := r.x0 + (avail-w)/2
	r.doc.DrawImage(idx, x, r.y(r.cur+h), w, h)
	r.advance(h + 2)
}

// placeholder draws a labelled empty frame where a figure or image should be,
// so a reader sees that something is missing instead of a silent gap.
func (r *renderer) placeholder(label string) {
	r.flushPara()
	h := Pt(60)
	r.need(h + 6)
	r.doc.RectFillStroke(r.x0, r.y(r.cur+h), r.x1-r.x0, h,
		r.colors["rdrowtint"], r.colors["rdrule"], 0.5)
	r.doc.TextCentered((r.x0+r.x1)/2, r.y(r.cur+h/2),
		FontItalic, r.opt.BaseSize*0.85, r.colors["rdsevinfo"],
		"[ figure not rendered: "+label+" ]")
	r.advance(h + 4)
}

// ── native figures ──

// figure draws a \rdFigure. The kind selects a native drawing routine fed by
// the sidecar the generator emitted; the TikZ fallback in the second argument
// is NEVER interpreted, which is the whole point of the sidecar.
func (r *renderer) figure(kind, fallback string) {
	kind = strings.TrimSpace(kind)
	if r.inCell {
		// A figure in a table cell is not something the template emits, and
		// drawing one while a row is being measured would land it on the
		// previous page. Name it instead of drawing it.
		r.unsup.Note("\\rdFigure{" + kind + "} inside a table cell")
		r.addText("[" + kind + "]")
		return
	}
	fd := r.figures[kind]
	r.drewFigure = true
	switch kind {
	case "severitypie", "tacticpie":
		if fd == nil || len(fd.Slices) == 0 {
			r.drewFigure = false
			r.unsup.Note("\\rdFigure{" + kind + "} with no figure data")
			r.placeholder(kind)
			return
		}
		r.drawPie(fd)
	case "threatbox":
		if fd == nil || len(fd.Actors) == 0 {
			r.drewFigure = false
			r.unsup.Note("\\rdFigure{threatbox} with no figure data")
			r.placeholder(kind)
			return
		}
		r.drawThreatBox(fd)
	case "attackflow":
		if fd == nil || len(fd.Nodes) == 0 {
			r.drewFigure = false
			r.unsup.Note("\\rdFigure{attackflow} with no figure data")
			r.placeholder(kind)
			return
		}
		r.drawFlow(fd)
	case "tiberphases":
		r.drawTiber()
	case "cover":
		r.drawCover()
	default:
		r.drewFigure = false
		r.unsup.Note("\\rdFigure{" + kind + "} — unknown figure kind")
		r.placeholder(kind)
	}
}

// drawPie draws wedges plus a legend, from the same numbers the TikZ fallback
// carries.
func (r *renderer) drawPie(fd *figureData) {
	radius := fd.Radius * Cm
	if radius <= 0 {
		radius = 2.6 * Cm
	}
	legendW := Pt(0)
	legendSize := r.opt.BaseSize * 0.85
	for _, s := range fd.Slices {
		if w := TextWidth(FontRegular, legendSize, s.Label) + 26; w > legendW {
			legendW = w
		}
	}
	h := math.Max(radius*2+10, Pt(len(fd.Slices))*legendSize*1.6+10)
	r.flushPara()
	r.need(h + 8)

	cx := r.x0 + radius + (r.x1-r.x0-radius*2-legendW)/2
	if cx-radius < r.x0 {
		cx = r.x0 + radius
	}
	cy := r.y(r.cur + h/2)

	var total float64
	for _, s := range fd.Slices {
		total += s.Value
	}
	if total <= 0 {
		r.advance(h)
		return
	}
	if len(fd.Slices) == 1 {
		r.doc.SetFill(r.color(fd.Slices[0].Color))
		r.doc.Circle(cx, cy, radius, true)
	} else {
		angle := 90.0
		for _, s := range fd.Slices {
			sweep := s.Value / total * 360
			r.doc.SetFill(r.color(s.Color))
			r.doc.Wedge(cx, cy, radius, angle, angle-sweep)
			angle -= sweep
		}
	}

	lx := cx + radius + 18
	ly := cy + radius - legendSize
	for _, s := range fd.Slices {
		r.doc.SetFill(r.color(s.Color))
		r.doc.Rect(lx, ly, 9, 9, true)
		r.doc.Text(lx+14, ly+1, FontRegular, legendSize, Black, s.Label)
		ly -= legendSize * 1.6
	}
	r.advance(h + 4)
}

// drawThreatBox plots capability (y) against intent (x), 0..100 on both axes.
func (r *renderer) drawThreatBox(fd *figureData) {
	w := math.Min(fd.Width*Cm, r.x1-r.x0-30)
	if w <= 0 {
		w = r.x1 - r.x0 - 30
	}
	h := fd.Height * Cm
	if h <= 0 {
		h = 7 * Cm
	}
	r.flushPara()
	r.need(h + 42)

	left := r.x0 + 24
	// 20pt below the plot, not 14: the "Intent →" label lives in that gap and
	// at 14 it sat on top of the figure's caption.
	bottom := r.y(r.cur + h + 20)

	r.doc.RectFillStroke(left, bottom, w, h, White, r.colors["rdrule"], 0.6)
	r.doc.SetStroke(r.colors["rdrule"])
	r.doc.SetLineWidth(0.4)
	r.doc.SetDash(3, 3)
	r.doc.Line(left+w/2, bottom, left+w/2, bottom+h)
	r.doc.Line(left, bottom+h/2, left+w, bottom+h/2)
	r.doc.SetDash(0, 0)

	small := r.opt.BaseSize * 0.78
	r.doc.TextCentered(left+w/2, bottom-13, FontRegular, small,
		r.colors["rdsevinfo"], "Intent →")
	r.doc.TextRotated(left-12, bottom+h/2-24, 90, FontRegular, small,
		r.colors["rdsevinfo"], "Capability →")

	for _, a := range fd.Actors {
		x := left + Pt(a.Intent)/100*w
		y := bottom + Pt(a.Capability)/100*h
		r.doc.SetFill(r.color(a.Color))
		r.doc.Circle(x, y, 3.6, true)
		r.doc.Text(x+6, y-2.5, FontRegular, r.opt.BaseSize*0.72, Black, a.Name)
	}
	r.advance(h + 30)
}

// drawFlow draws the attack-flow graph. The sidecar's coordinates are in
// figure centimetres with y already pointing UP, so only the origin moves.
func (r *renderer) drawFlow(fd *figureData) {
	w := fd.Width * Cm
	h := fd.Height * Cm
	if h <= 0 {
		h = 5 * Cm
	}
	avail := r.x1 - r.x0
	scale := 1.0
	if w > avail {
		scale = float64(avail / w)
	}
	r.flushPara()
	r.need(h*Pt(scale) + 14)

	originX := r.x0
	originY := r.y(r.cur + h*Pt(scale))

	px := func(cm float64) Pt { return originX + Pt(cm)*Cm*Pt(scale) }
	py := func(cm float64) Pt { return originY + Pt(cm)*Cm*Pt(scale) }

	r.doc.SetStroke(r.colors["rdrule"])
	r.doc.SetFill(r.colors["rdrule"])
	r.doc.SetLineWidth(1.1)
	for _, e := range fd.Edges {
		r.doc.Arrow(px(e.X1), py(e.Y1), px(e.X2), py(e.Y2), 5)
	}
	// THREE LAYERS, IN THIS ORDER: edges, then the label halos, then the nodes
	// and the text. Drawing a node's halo right after its own circle painted
	// over the bottom of that circle, and drawing the halos before the circles
	// is what keeps both the lines out of the text and the text out of the
	// rings.
	size := r.opt.BaseSize * 0.72
	tsize := r.opt.BaseSize * 0.62
	for _, n := range fd.Nodes {
		cx, cy := px(n.X), py(n.Y)
		for i, ln := range wrapPlain(n.Label, 18) {
			r.labelHalo(cx, cy-11-Pt(i)*size*1.2, TextWidth(FontRegular, size, ln), size)
		}
		if n.Technique != "" {
			r.labelHalo(cx, cy+9, TextWidth(FontRegular, tsize, n.Technique), tsize)
		}
	}
	for _, n := range fd.Nodes {
		cx, cy := px(n.X), py(n.Y)
		r.doc.CircleFillStroke(cx, cy, 6.5, White, r.color(n.Color), 1.6)
		// Wrap a long step label rather than letting it collide with its
		// neighbour.
		for i, ln := range wrapPlain(n.Label, 18) {
			r.doc.TextCentered(cx, cy-11-Pt(i)*size*1.2, FontRegular, size, Black, ln)
		}
		if n.Technique != "" {
			r.doc.TextCentered(cx, cy+9, FontRegular, tsize,
				r.colors["rdsevinfo"], n.Technique)
		}
	}
	r.advance(h*Pt(scale) + 10)
}

// labelHalo paints the page colour behind a centred label so whatever was
// drawn under it does not read through the text.
func (r *renderer) labelHalo(cx, baseline, w, size Pt) {
	if w <= 0 {
		return
	}
	r.doc.SetFill(White)
	r.doc.Rect(cx-w/2-1.5, baseline-size*0.26, w+3, size*1.12, true)
}

// drawTiber draws the phase strip. The phase NAMES are the public framework's;
// the drawing is this renderer's.
func (r *renderer) drawTiber() {
	phases := []string{"Threat\nlandscape", "Engagement\n& scoping",
		"Intelligence\nprocurement", "Threat\nintelligence", "Red\nteaming",
		"Remediation\nplanning", "Result\nsharing"}
	groups := []struct {
		label    string
		from, to int
	}{
		{"Preparation phase", 1, 2}, {"Testing phase", 3, 4}, {"Closure phase", 5, 6},
	}
	r.flushPara()
	h := Pt(74)
	r.need(h + 10)

	avail := r.x1 - r.x0
	cw := avail / Pt(len(phases))
	notch := cw * 0.18
	top := r.cur + 26
	boxH := Pt(34)
	bottom := r.y(top + boxH)

	for i, name := range phases {
		x := r.x0 + Pt(i)*cw
		r.doc.SetFill(r.colors["rdchev"])
		// A chevron: the right point and the left notch make the direction of
		// the process visible without an arrow between every pair.
		p := &r.doc.Page().buf
		fmt.Fprintf(p, "%.3f %.3f m %.3f %.3f l %.3f %.3f l %.3f %.3f l %.3f %.3f l %.3f %.3f l h f\n",
			x, bottom+boxH,
			x+cw-notch, bottom+boxH,
			x+cw, bottom+boxH/2,
			x+cw-notch, bottom,
			x, bottom,
			x+notch, bottom+boxH/2)
		size := r.opt.BaseSize * 0.62
		for li, ln := range strings.Split(name, "\n") {
			r.doc.TextCentered(x+cw/2+notch/2, bottom+boxH*0.62-Pt(li)*size*1.25,
				FontRegular, size, Black, ln)
		}
	}
	for _, g := range groups {
		x1 := r.x0 + Pt(g.from)*cw + notch
		x2 := r.x0 + Pt(g.to+1)*cw - notch
		y := bottom + boxH + 7
		r.doc.SetStroke(r.colors["rdprimary"])
		r.doc.SetLineWidth(0.8)
		r.doc.Line(x1, y, x1, y+5)
		r.doc.Line(x1, y+5, x2, y+5)
		r.doc.Line(x2, y+5, x2, y)
		r.doc.TextCentered((x1+x2)/2, y+9, FontBold, r.opt.BaseSize*0.7,
			r.colors["rdprimary"], g.label)
	}
	r.advance(h)
}

// drawCover draws the title page from the \def'd identity, replacing the
// template's TikZ cover.
//
// THE TWO RENDERERS MUST AGREE. The TikZ in skel/preamble.tex and this function
// draw the same page: full-bleed ground, grid, breach wedge at the head, the
// rule at 62mm, a white badge at 100mm with a 23.5mm accent ring, the title at
// 128mm, the separator at 178mm, the meta block below it and a 34mm footer
// band. Every offset below is the millimetre figure from the template, because
// a cover that changes shape depending on which engine compiled it is the one
// difference a client would notice first.
func (r *renderer) drawCover() {
	r.hasCover = true
	pw, ph := r.opt.Paper[0], r.opt.Paper[1]
	cx := pw / 2

	// fromTop converts the template's "mm below the page top" into a baseline.
	fromTop := func(mm float64) Pt { return ph - Pt(mm)*Mm }

	cover := r.colors["rdcover"]
	accent := r.colors["rdcoveraccent"]
	if accent == (RGB{}) {
		// An older config.tex has no cover accent. Falling back to the document
		// accent keeps the page drawable instead of painting the wedge black.
		accent = r.colors["rdaccent"]
	}
	dark := r.colors["rdcoverdark"]
	if dark == (RGB{}) {
		dark = mixRGB(cover, RGB{}, 0.45)
	}
	silver := r.colors["rdcoversilver"]
	if silver == (RGB{}) {
		silver = mixRGB(cover, White, 0.75)
	}
	gray := r.colors["rdcovergray"]
	if gray == (RGB{}) {
		gray = mixRGB(cover, White, 0.5)
	}

	// Ground. The TikZ shades cover→dark top to bottom; a single fill plus the
	// dark footer band is the closest this renderer gets without a gradient,
	// and the difference is invisible behind the grid.
	r.doc.SetFill(cover)
	r.doc.Rect(0, 0, pw, ph, true)

	if r.def("rdCoverGrid") != "0" {
		r.drawCoverGrid(0, 0, pw, ph, cover)
	}

	// The two accent rules, 2mm→6mm at the head and 2mm thick under the badge
	// zone. BOTH LEVEL: the head rule was a slanted wedge and did not read as a
	// design on a real cover — it read as a printing error, beside a second rule
	// 60mm below it that was straight.
	r.doc.SetFill(accent)
	r.doc.Rect(0, fromTop(6), pw, 4*Mm, true)
	r.doc.Rect(0, fromTop(32), pw, 2*Mm, true)

	// COVER TEXT GETS THE SAME LIGATURE PASS AS THE BODY. Without it "TLP:RED --
	// VERTRAULICH" printed two hyphens on the cover while the identical string in
	// the prose became an en dash — the same input set two ways in one document.
	// The C2 line is excluded below for the reason addText excludes mono text: a
	// tool name or a flag has to keep both hyphens.
	cover_ := func(name string) string {
		v := ligatures(unescapeTeX(r.def(name)))
		// The cover does not go through addText, so the fold that happens when
		// WinAnsi cannot hold a character would otherwise be silent here —
		// "Plzeň" draws as "Plzen" while a TeX engine draws it in full.
		r.noteFolded(v)
		return v
	}

	// The marking: the TLP label in its own standard colour, then a separator,
	// then the handling caveat in white. Drawn as runs rather than one string
	// because the label has to carry its colour — and because drawCover writes
	// positioned strings, it cannot lean on \textcolor the way the template does.
	if cls, tlp := cover_("rdClassification"), cover_("rdTLP"); strings.TrimSpace(cls+tlp) != "" {
		size := r.opt.BaseSize * 0.82
		y := fromTop(14) - size
		r.drawMarking(cx, y, size, strings.TrimSpace(tlp), strings.TrimSpace(cls))
	}

	// Badge: a white disc so a dark mark reads on a dark ground, with the
	// accent ring at the template's 23.5mm.
	badgeY := fromTop(78)
	r.doc.SetFill(White)
	r.doc.Circle(cx, badgeY, 23*Mm, true)
	if logo := strings.TrimSpace(unescapeTeX(r.def("rdLogo"))); logo != "" {
		if data, ok := r.opt.Assets[logo]; ok {
			if idx, iw, ih, err := r.doc.AddImage(data); err == nil && iw > 0 {
				w := 34 * Mm
				h := w * Pt(ih) / Pt(iw)
				if h > 34*Mm {
					h = 34 * Mm
					w = h * Pt(iw) / Pt(ih)
				}
				r.doc.DrawImage(idx, cx-w/2, badgeY-h/2, w, h)
			}
		} else {
			// Said once, in the warnings, rather than drawn as a hole: a cover
			// with an empty badge looks like an unfinished document and an
			// operator should know which asset is missing.
			r.warnAt("cover logo " + logo + ": asset not in the project")
		}
	}
	r.doc.SetStroke(accent)
	r.doc.SetLineWidth(1)
	r.doc.Circle(cx, badgeY, 23.5*Mm, false)

	// Title block. The template centres a \Huge bold title at 140mm; wrapping is
	// done here because this renderer has no \parbox.
	title := cover_("rdTitle")
	size := r.opt.BaseSize * 2.4
	y := fromTop(128) - size
	for _, ln := range wrapToWidth(title, FontBold, size, pw*0.84) {
		r.doc.TextCentered(cx, y, FontBold, size, White, ln)
		y -= size * 1.18
	}
	if sub := strings.TrimSpace(cover_("rdSubtitle")); sub != "" {
		s := r.opt.BaseSize * 1.25
		yy := fromTop(156) - s
		for _, ln := range wrapToWidth(sub, FontItalic, s, pw*0.78) {
			r.doc.TextCentered(cx, yy, FontItalic, s, accent, ln)
			yy -= s * 1.2
		}
	}
	if op := strings.TrimSpace(cover_("rdOperation")); op != "" {
		r.doc.TextCentered(cx, fromTop(166)-r.opt.BaseSize, FontItalic,
			r.opt.BaseSize, silver, op)
	}

	// Separator, then the meta block: who the report is about, which engagement
	// it is, when it was written, and which C2 produced the traffic.
	r.doc.SetStroke(gray)
	r.doc.SetLineWidth(0.6)
	r.doc.Line(cx-55*Mm, fromTop(178), cx+55*Mm, fromTop(178))

	meta := []struct {
		mm   float64
		font Font
		size float64
		col  RGB
		text string
	}{
		{186, FontRegular, r.opt.BaseSize, silver, prefixIfSet("Client / Target: ", cover_("rdCompany"))},
		{196, FontRegular, r.opt.BaseSize, silver, prefixIfSet("Engagement ID: ", cover_("rdAssessment"))},
		{206, FontItalic, r.opt.BaseSize * 0.9, gray, cover_("rdReportDate")},
		{216, FontMono, r.opt.BaseSize * 0.82, accent, prefixIfSet("C2: ", unescapeTeX(r.def("rdCommandControl")))},
	}
	for _, m := range meta {
		if strings.TrimSpace(m.text) == "" {
			continue
		}
		r.doc.TextCentered(cx, fromTop(m.mm)-m.size, m.font, m.size, m.col, m.text)
	}

	// Footer band, 34mm, with a hairline on top: author and team at the left,
	// the vendor's address at the right.
	r.doc.SetFill(dark)
	r.doc.Rect(0, 0, pw, 34*Mm, true)
	r.doc.SetStroke(accent)
	r.doc.SetLineWidth(0.8)
	r.doc.Line(0, 34*Mm, pw, 34*Mm)
	if a := strings.TrimSpace(cover_("rdAuthor")); a != "" {
		r.doc.Text(16*Mm, 18*Mm, FontBold, r.opt.BaseSize, White, a)
	}
	if t := strings.TrimSpace(cover_("rdTeam")); t != "" {
		r.doc.Text(16*Mm, 11*Mm, FontRegular, r.opt.BaseSize*0.9, gray, t)
	}
	if w := strings.TrimSpace(cover_("rdWebsite")); w != "" {
		r.doc.TextRight(pw-16*Mm, 14*Mm, FontRegular, r.opt.BaseSize*0.82, gray, w)
	}

	r.newPage()
}

// wrapToWidth breaks a line to a measured width, which the cover needs because
// a title is operator text and "RED TEAM ASSESSMENT REPORT" does not fit one
// line at 2.4x the base size. wrapPlain counts CHARACTERS, which is wrong for a
// proportional font at display size — the measured version is the difference
// between a title that fills the page and one that runs off it.
func wrapToWidth(s string, f Font, size float64, width Pt) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return nil
	}
	var out []string
	cur := words[0]
	for _, w := range words[1:] {
		if Pt(TextWidth(f, size, cur+" "+w)) > width {
			out = append(out, cur)
			cur = w
			continue
		}
		cur += " " + w
	}
	return append(out, cur)
}

// drawMarking centres "TLP:RED | Confidential" on cx, with the label in the
// colour the TLP standard gives that level and the caveat in white.
//
// It is shared by the cover and the running foot so the marking cannot end up
// styled two ways in one document — and the foot carries it because a TLP label
// belongs on every page, not only the first.
func (r *renderer) drawMarking(cx, y Pt, size float64, tlp, caveat string) {
	tlpCol := r.colors["rdtlp"]
	if tlpCol == (RGB{}) {
		tlpCol = White
	}
	sep := "  |  "
	wTLP := Pt(TextWidth(FontBold, size, tlp))
	wSep := Pt(TextWidth(FontBold, size, sep))
	wCav := Pt(TextWidth(FontBold, size, caveat))
	total := wCav
	if tlp != "" {
		total = wTLP + wSep + wCav
	}
	x := cx - total/2
	if tlp != "" {
		r.doc.Text(x, y, FontBold, size, tlpCol, tlp)
		x += wTLP
		r.doc.Text(x, y, FontBold, size, mixRGB(r.colors["rdcover"], White, 0.5), sep)
		x += wSep
	}
	r.doc.Text(x, y, FontBold, size, White, caveat)
}

// prefixIfSet labels a meta value, or returns "" so the caller skips the line.
// A cover that printed "Client / Target:" with nothing after it would be worse
// than one line shorter.
func prefixIfSet(label, v string) string {
	if strings.TrimSpace(v) == "" {
		return ""
	}
	return label + v
}

// drawCoverGrid paints the measuring grid across the cover.
//
// TWO PITCHES, both derived from the panel colour rather than from white with
// transparency: PDF transparency needs an ExtGState and a soft mask, and a
// blended opaque colour is indistinguishable here over a flat fill while
// keeping the content stream readable. The fine pitch gives texture, the coarse
// one gives the eye a structure to find — one pitch alone reads as noise.
//
// The lines stop at the panel edge by construction rather than by clipping, so
// there is no graphics-state stack to leak.
func (r *renderer) drawCoverGrid(bx, by, w, h Pt, cover RGB) {
	const fine = 0.6 * Cm
	const coarse = 1.8 * Cm

	draw := func(pitch Pt, c RGB, lw Pt) {
		r.doc.SetStroke(c)
		r.doc.SetLineWidth(lw)
		// Anchor the grid on the panel's CENTRE, not its corner, so the coarse
		// lines stay symmetrical whatever the paper size — on Letter a
		// corner-anchored grid puts a heavy line 3 mm from one edge and 14 mm
		// from the other.
		cx, cy := bx+w/2, by+h/2
		for x := cx; x <= bx+w; x += pitch {
			r.doc.Line(x, by, x, by+h)
			if m := cx - (x - cx); m >= bx && x != cx {
				r.doc.Line(m, by, m, by+h)
			}
		}
		for y := cy; y <= by+h; y += pitch {
			r.doc.Line(bx, y, bx+w, y)
			if m := cy - (y - cy); m >= by && y != cy {
				r.doc.Line(bx, m, bx+w, m)
			}
		}
	}
	// FAINTER THAN THEY USED TO BE, and for a measurable reason: these factors
	// were tuned when the cover was a panel on a lighter ground (#22262B) with
	// cleared strips behind the type. The cover is now full-bleed on a dark navy
	// and nothing is cleared, so the same mix drew visible hairlines straight
	// through the meta block — the submitted design has this texture at about 8%
	// and that is what these match.
	draw(fine, mixRGB(cover, White, 0.07), 0.2)
	draw(coarse, mixRGB(cover, White, 0.14), 0.35)
}

// mixRGB blends a toward b by f (0..1).
func mixRGB(a, b RGB, f float64) RGB {
	if f <= 0 {
		return a
	}
	if f >= 1 {
		return b
	}
	return RGB{
		R: a.R + (b.R-a.R)*f,
		G: a.G + (b.G-a.G)*f,
		B: a.B + (b.B-a.B)*f,
	}
}

// wrapPlain wraps a plain string to at most n characters per line, on word
// boundaries — used where there is no span machinery (cover, node labels).
func wrapPlain(s string, n int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return nil
	}
	var out []string
	cur := words[0]
	for _, w := range words[1:] {
		if len(cur)+1+len(w) > n {
			out = append(out, cur)
			cur = w
			continue
		}
		cur += " " + w
	}
	return append(out, cur)
}
