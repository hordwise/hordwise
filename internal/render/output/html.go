package output

// This file lays a scan report out as one self-contained web page, for a
// browser, an email attachment or a file share. It has the same content, in
// the same order, as the text report: the writeXxx functions in text.go are
// shared, and the layout helpers there (heading, table, bullet and so on)
// call the functions here when the document is set to html.
//
// The page is a single file. Its few styles are in the page itself, and it
// has one small script (html_script.go), no images and no links to anywhere else (the host
// report's table of contents and a combined page's overview only link
// within the page), so it opens
// anywhere, with no server and no internet connection. It also says so to the browser: the
// Content-Security-Policy line forbids everything but those styles and that
// one script (named by its hash), so even a mistake in the escaping below
// could not run another script or load anything.
//
// The page stays short by folding things away, without script:
// each section is a <details> element, and the sections of a report share
// a name, so the browser opens only one at a time (an accordion); and a
// long list (popup.go) is behind a button that opens a popover. The script
// adds the same button to any table cell that wraps to more than four lines. Both are
// built into current browsers (Chrome and Edge 120, Safari 17.2, Firefox
// 130; the popover needs Chrome 114, Safari 17, Firefox 125). An older
// browser shows every section and list, as a plain page.
//
// Everything that comes from the machine scanned goes through
// html.EscapeString. Verdicts (verdict.go) are coloured, but never by colour
// alone: the word is still there for anyone who cannot see the colour.

import (
	"fmt"
	"html"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// WriteHTML writes the report as a web page.
func WriteHTML(subjects subject.Set, w io.Writer, report *netreport.Service) error {
	text := document{subjects: subjects, html: true}
	writeReport(&text, report)
	return writeOut(w, &text)
}

// pageStart and pageEnd go around the report. The two %s in pageStart are
// the script's hash for the policy (html_script.go) and the page's title,
// already escaped.
//
// On screen a long path or hash in a table wraps (see breakable). On
// the narrower printed page "overflow-wrap: anywhere" also lets any long
// value wrap inside its column, so a wide table fits the paper.
const pageStart = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-%s'">
<title>%s</title>
<style>
body { font-family: system-ui, sans-serif; line-height: 1.4; max-width: 70rem; margin: 1.5rem auto; padding: 0 1rem; color: #1b1f24; background: #fff; }
h1 { font-size: 1.6rem; margin-top: 2rem; }
h2 { font-size: 1.15rem; margin-top: 1.8rem; padding-bottom: 0.2rem; border-bottom: 1px solid #c8ccd0; }
h3 { font-size: 1rem; margin-top: 1.2rem; }
table { border-collapse: collapse; margin: 0.5rem 0 1rem; font-size: 0.9rem; }
th, td { text-align: left; vertical-align: top; padding: 0.25rem 0.8rem 0.25rem 0; border-bottom: 1px solid #e3e5e8; overflow-wrap: break-word; }
thead th { border-bottom: 2px solid #c8ccd0; }
/* The headings that sort a table (sort.js). */
thead th button { font: inherit; font-weight: 600; color: inherit; text-align: left; background: none; border: 0; padding: 0; cursor: pointer; }
thead th[aria-sort=ascending] button::after { content: " ▲"; }
thead th[aria-sort=descending] button::after { content: " ▼"; }
table.details th { font-weight: 600; white-space: nowrap; }
p.note, ul.note { color: #57606a; }
li { margin: 0.15rem 0; overflow-wrap: break-word; }
table.list { width: 100%%; }
table.list td { overflow-wrap: anywhere; }
.date { white-space: nowrap; }
td > ul { margin: 0.15rem 0 0; padding-left: 1.2rem; }
code, .path, .name { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.92em; }
td.path .path, td.path .name { font-size: 1em; }
.fix { display: block; margin-top: 0.4em; }
td.path .prose, td.path .help, td.path .popup { font-family: system-ui, sans-serif; font-size: 1.087em; }
code { background: #eff1f3; padding: 0 0.2em; border-radius: 3px; }
td.path { background: none; }
td.ref, th.ref { width: 1%%; white-space: nowrap; color: #57606a; font-variant-numeric: tabular-nums; }
.good { color: #1a7f37; font-weight: 600; }
.fair { color: #9a6700; font-weight: 600; }
.bad { color: #cf222e; font-weight: 600; }
.unknown { color: #57606a; font-weight: 600; }
td.mark-good, td.mark-fair, td.mark-bad { font-weight: 600; }
td.mark-good { color: #1a7f37; }
td.mark-fair { color: #9a6700; }
td.mark-bad { color: #cf222e; }
section.part { margin: 1.4rem 0; }
section.part:not(:has(> details.section:not([hidden]))) { display: none; }
section.part > p.part { margin: 0 0 0.2rem; font-size: 1.3rem; font-weight: 700; }
section.outcome { padding: 0.7rem 1rem 0.4rem; background: #f3f6fa; border-radius: 0.6rem; }
section.outcome > details.section:last-child { border-bottom: 0; }
details.section { border-bottom: 1px solid #c8ccd0; }
details.section > summary { cursor: pointer; padding: 0.55rem 0; }
details.section > summary h2 { display: inline; margin: 0; padding: 0; border: 0; font-size: 1.15rem; }
div.cell.clamped { display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 4; line-clamp: 4; overflow: hidden; }
[popover].popup div.cell { margin: 0 0 1rem; font-size: 0.9rem; }
tr[id] { scroll-margin-top: 6rem; }
tr:target { outline: 2px solid #8c959f; outline-offset: -2px; }
div.section-body { padding: 0 0 0.8rem 1.3rem; }
div.section-body > :first-child { margin-top: 0; }
details.inner { border-top: 1px solid #e3e5e8; }
details.inner > summary { cursor: pointer; padding: 0.45rem 0; }
details.inner > summary h3 { display: inline; margin: 0; }
div.inner-body { padding: 0 0 0.8rem 1.2rem; }
div.inner-body > :first-child { margin-top: 0; }
body:has(#showall:checked) details.section::details-content, body:has(#showall:checked) details.inner::details-content { content-visibility: visible; }
body:has(#showall:checked) div.cell.clamped { display: block; overflow: visible; }
body:has(#showall:checked) td > button.more, body:has(#showall:checked) [popover].popup:not(.tip):not(.lines) > h3, body:has(#showall:checked) [popover].popup:not(.tip):not(.lines) > button.close, body:has(#showall:checked) [popover].fromcell { display: none; }
body:has(#showall:checked) [popover].popup:not(.fromcell):not(.tip):not(.lines) { display: block; position: static; inset: auto; width: auto; max-height: none; margin: 0.3rem 0 0; padding: 0; border: 0; overflow: visible; background: none; }
body:has(#showall:checked) [popover].popup:not(.fromcell) ul { display: inline; margin: 0; padding: 0; columns: auto; }
body:has(#showall:checked) [popover].popup:not(.fromcell) li { display: inline; margin: 0; }
body:has(#showall:checked) [popover].popup:not(.fromcell) li + li::before { content: ", "; }
body:has(#showall:checked) [popover].popup:not(.fromcell) h4 { display: inline; margin: 0; font-size: inherit; }
body:has(#showall:checked) [popover].popup:not(.fromcell) h4::after { content: " "; }
body:has(#showall:checked) [popover].popup:not(.fromcell) ul + h4::before { content: "; "; }
button.more { font: inherit; font-size: 0.8rem; margin-left: 0.3rem; padding: 0 0.55rem; border: 1px solid #c8ccd0; border-radius: 1rem; background: transparent; color: inherit; cursor: pointer; white-space: nowrap; }
button.more:hover, button.close:hover { background: #eef0f2; }
[popover].popup { width: min(60rem, 90vw); max-height: 75vh; overflow: auto; padding: 1rem 1.2rem; border: 1px solid #8c959f; border-radius: 0.5rem; color: #1b1f24; background: #fff; }
[popover].popup::backdrop { background: rgba(0, 0, 0, 0.35); }
[popover].popup h3 { margin: 0 0 0.5rem; }
[popover].popup h4 { margin: 0.8rem 0 0.3rem; font-size: 0.95rem; }
[popover].popup ul { margin: 0 0 1rem; padding-left: 1.2rem; font-size: 0.9rem; columns: 3 14rem; }
button.help { font: inherit; font-size: 0.75rem; width: 1.3rem; height: 1.3rem; margin-left: 0.35rem; padding: 0; border: 1px solid #8c959f; border-radius: 50%%; background: transparent; color: inherit; cursor: help; vertical-align: baseline; }
button.help:hover { background: #eef0f2; }
[popover].tip { width: min(30rem, 90vw); font-weight: normal; white-space: normal; }
[popover].tip p { margin: 0 0 1rem; }
button.close { font: inherit; padding: 0.15rem 0.9rem; border: 1px solid #8c959f; border-radius: 0.3rem; background: transparent; color: inherit; cursor: pointer; }
div.boxes { display: flex; flex-wrap: wrap; gap: 0.75rem; margin: 1rem 0; }
div.box { flex: 1 1 14rem; border: 1px solid #c8ccd0; border-radius: 0.5rem; padding: 0.6rem 1rem; }
div.box .what { font-size: 0.85rem; color: #57606a; }
div.warning { text-align: center; margin: 0.6rem 0; padding: 0.5rem 1rem; background: #fff8c5; border: 1px solid #d4a72c; border-radius: 0.5rem; }
div.warning .icon { font-size: 1.2em; }
div.box .says { font-weight: 600; font-size: 1.05rem; }
div.box .why { font-size: 0.85rem; margin-top: 0.2rem; }
p.meta { color: #57606a; margin: 0 0 0.6rem; }
p.policy { margin: 0 0 0.6rem; }
details.guide { max-width: 52rem; }
details.guide[open] { padding-bottom: 0.4rem; }
details.guide p { margin: 0.2rem 0 0.4rem; }
details.guide p.label { margin-top: 1rem; }
details.guide p.whose { margin: 0.8rem 0 0.2rem; color: #57606a; font-style: italic; }
details.guide table { width: 100%%; margin: 0.3rem 0 0.6rem; }
details.guide th { white-space: nowrap; width: 13rem; }
p.not-trusted { margin: 0 0 0.8rem; padding-left: 0.7rem; border-left: 4px solid #d4a72c; }
details.facts { margin: 0 0 0.8rem; font-size: 0.9rem; }
details.facts > summary { cursor: pointer; color: #57606a; }
div.toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 0.6rem 0.8rem; padding: 0.6rem 0; margin: 0.6rem 0; border-top: 1px solid #c8ccd0; border-bottom: 1px solid #c8ccd0; background: #fff; position: sticky; top: 0; z-index: 2; }
div.toolbar input[type=search], div.toolbar select { font: inherit; padding: 0.3rem 0.5rem; border: 1px solid #8c959f; border-radius: 0.3rem; color: inherit; background: transparent; }
div.toolbar input[type=search] { width: min(22rem, 100%%); }
div.toolbar label { font-size: 0.9rem; white-space: nowrap; }
div.toolbar .count { margin-left: auto; color: #57606a; font-size: 0.85rem; }
div.card { border: 1px solid #8c959f; border-left: 6px solid #57606a; border-radius: 0.6rem; padding: 0.2rem 1.2rem 0.8rem; margin: 1.6rem 0; }
div.card.no { border-left-color: #cf222e; } div.card.partly { border-left-color: #9a6700; } div.card.yes { border-left-color: #1a7f37; }
div.card > div.band { display: flex; align-items: baseline; justify-content: space-between; gap: 1rem; border-bottom: 1px solid #c8ccd0; margin-bottom: 0.6rem; }
div.card > div.band h1 { margin: 0.5rem 0; font-size: 1.3rem; }
div.card > div.band a { font-size: 0.85rem; color: inherit; white-space: nowrap; }
/* overview */
nav.contents { margin: 1rem 0 1.5rem; }
nav.contents ul { columns: 3 14rem; margin: 0.3rem 0; padding-left: 1.2rem; }
nav.contents li { margin: 0 0 0.15rem; break-inside: avoid; }
nav.contents a { color: inherit; }
@media screen and (prefers-color-scheme: dark) {
  body { color: #e6edf3; background: #0d1117; }
  h2, th, td, thead th, div.box, div.toolbar, div.card, div.card > div.band { border-color: #30363d; }
  div.toolbar { background: #0d1117; } div.card { border-left-color: #8b949e; }
  div.card.no { border-left-color: #f85149; } div.card.partly { border-left-color: #d29922; } div.card.yes { border-left-color: #3fb950; }
  p.meta, details.facts > summary, div.toolbar .count { color: #8b949e; }
  section.outcome { background: #161b22; }
  div.warning { background: #3a2f0b; border-color: #8a6d1b; }
  div.box .what { color: #8b949e; }
  p.note, ul.note, details.guide p.whose { color: #8b949e; }
  .good { color: #3fb950; }
  .fair { color: #d29922; }
  .bad { color: #f85149; }
  .unknown { color: #8b949e; }
  td.ref, th.ref { color: #8b949e; }
  code { background: #262c36; }
  td.mark-good { color: #3fb950; }
  td.mark-fair { color: #d29922; }
  td.mark-bad { color: #f85149; }
  details.section, details.inner, button.more, button.help, [popover].popup, button.close { border-color: #30363d; }
  [popover].popup { color: #e6edf3; background: #161b22; }
  button.more:hover, button.close:hover, button.help:hover { background: #21262d; }
}
@media print {
  @page { size: landscape; margin: 12mm; }
  body { max-width: none; margin: 0; padding: 0; font-size: 10pt; color: #000; }
  h1 { margin-top: 0; }
  h2, h3, p.label { break-after: avoid; }
  tr, li { break-inside: avoid; }
  table { font-size: 8.5pt; }
  td { overflow-wrap: anywhere; }
  p.note, ul.note { color: #333; }
  nav.contents a { text-decoration: none; }
  p.showall,   button.more { border: 0; padding: 0; }
  * { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
}
</style>
</head>
<body>
`

var pageEnd = "<script>" + pageScript + "</script>\n</body>\n</html>\n"

// writeHTMLPage writes the finished report between the start and end of
// the page.
func writeHTMLPage(w io.Writer, text *document) error {
	closePart(text)
	title := text.pageTitle
	if title == "" {
		title = "Hordwise report"
	}
	body := text.String()
	// Each report's contents goes in, last first so the places stay right.
	for i := len(text.blocks) - 1; i >= 0; i-- {
		if block := text.blocks[i]; len(block.entries) > minContents {
			body = body[:block.at] + contentsList(block.entries) + body[block.at:]
		}
	}
	start := strings.Replace(fmt.Sprintf(pageStart, scriptHash, html.EscapeString(title)), "/* overview */", overviewCSS, 1)
	page := start + numberPopups(linkFindings(text, body)) + pageEnd
	_, err := io.WriteString(w, printable(page))
	return err
}

// htmlText makes a value from the scan safe to put in the page: control
// characters and line breaks become spaces, and < > & and quotes are
// escaped. A verdict (verdict.go) is coloured.
func htmlText(value string) string { return htmlTextIn(value, false) }

// htmlTextIn is htmlText; monospace says that the whole value is drawn so already, and that the
// paths in it need no mark.
func htmlTextIn(value string, monospace bool) string {
	// oneLine is applied to the pieces, not the whole value, as it would
	// remove the marks.
	return drawPopups(addHelp(value), func(value string) string {
		return drawHelp(value, func(value string) string {
			return drawVerdicts(value,
				func(text string, _ bool) string {
					return codeSpans(text, func(piece string) string {
						if monospace {
							return html.EscapeString(oneLine(piece))
						}
						return markExact(oneLine(piece), html.EscapeString)
					})
				},
				func(level, word string) string {
					return `<span class="` + htmlClasses[level] + `">` + html.EscapeString(oneLine(word)) + `</span>`
				})
		})
	})
}

// htmlItems draws a value that has items (cellItems) as a list, each item drawn by
// draw. listed is false for any other value, which it does not draw.
func htmlItems(value string, draw func(string) string) (list string, listed bool) {
	above, items, listed := cellItems(value)
	if !listed {
		return "", false
	}
	if above != "" {
		list = draw(above)
	}
	list += "<ul>"
	for _, item := range items {
		list += "<li>" + draw(item) + "</li>"
	}
	return list + "</ul>", true
}

// htmlValue is a value beside its label, in a table of details.
func htmlValue(value string, monospace bool) string {
	draw := func(item string) string { return htmlTextIn(item, monospace) }
	if list, listed := htmlItems(value, draw); listed {
		return list
	}
	return draw(value)
}

// htmlCell is htmlText for a table cell, with one addition: it marks the
// places where a long value may wrap (see breakable), so a wide table
// still fits the window instead of running off the right edge.
func htmlCell(value string) string { return htmlCellIn(value, false) }

// htmlCellIn is htmlCell; in a column of paths (monospace) prose is true, and
// the messages Hordwise adds beside a path are drawn in the ordinary font.
func htmlCellIn(value string, prose bool) string {
	if before, mark, found := cutSeeFinding(value); found {
		return htmlCellIn(before, prose) + mark
	}
	if list, listed := htmlItems(value, func(item string) string { return htmlCellIn(item, prose) }); listed {
		return list
	}
	// A reason's advice (wording.Advice) is a paragraph of its own, with a
	// small gap above it.
	if before, fix, found := strings.Cut(value, wording.Advice); found {
		return htmlCellIn(before+".", prose) + `<span class="fix">` + htmlCellIn(adviceLabel+fix, prose) + `</span>`
	}
	return drawPopups(addHelp(value), func(value string) string {
		return drawHelpIn(value, func(value string) string {
			return drawVerdicts(value,
				func(text string, _ bool) string {
					return codeSpans(text, func(piece string) string {
						if prose { // the whole column is in monospace already
							return breakable(oneLine(piece))
						}
						return markExact(oneLine(piece), breakable)
					})
				},
				func(level, word string) string {
					return `<span class="` + htmlClasses[level] + `">` + html.EscapeString(oneLine(word)) + `</span>`
				})
		}, prose)
	})
}

// longestUnbroken is how many characters in a row may go without a place
// to wrap. Ordinary words and names such as X25519MLKEM768 are shorter, so
// they are never split; a hash or long file name is.
const longestUnbroken = 20

// escapedInNames are the characters that a backslash comes before in a
// certificate's name ("O=VeriSign\, Inc."), where it ends no folder.
const escapedInNames = ` ,+"\<>;=#`

// breakable escapes text for the page and puts a <wbr> ("a line may break
// here") after every "/" and "\", so a file path wraps at its folders, and
// inside any run of more than longestUnbroken characters that has no space,
// hyphen or slash in it. The browser already wraps at spaces and hyphens.
//
// A date is kept on one line, as it would otherwise wrap after a hyphen.
func breakable(text string) string {
	var out strings.Builder
	from := 0
	for _, at := range dates.FindAllStringIndex(text, -1) {
		// A date that is part of a longer name ("backup-2026-12-20.tar") may wrap.
		if at[0] > 0 && !strings.ContainsRune(" (", rune(text[at[0]-1])) || at[1] < len(text) && !strings.ContainsRune(" ),;", rune(text[at[1]])) {
			continue
		}
		out.WriteString(breakableRun(text[from:at[0]]))
		out.WriteString(`<span class="date">` + text[at[0]:at[1]] + "</span>")
		from = at[1]
	}
	return out.String() + breakableRun(text[from:])
}

// dates finds the dates in a cell, as every report writes them.
var dates = regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}`)

// breakableRun is breakable for text with no date to keep whole.
func breakableRun(text string) string {
	var out, piece strings.Builder
	run := 0 // characters since the last place the line could wrap
	letters := []rune(text)
	for i, r := range letters {
		piece.WriteRune(r)
		run++
		if r == ' ' || r == '-' {
			run = 0
		}
		folder := r == '/' || r == '\\' && i+1 < len(letters) && !strings.ContainsRune(escapedInNames, letters[i+1])
		if folder || run >= longestUnbroken {
			whole := []rune(piece.String())
			at := len(whole)
			if !folder {
				at -= lastWord(whole[len(whole)-run:])
			}
			out.WriteString(html.EscapeString(string(whole[:at])))
			out.WriteString("<wbr>")
			piece.Reset()
			piece.WriteString(string(whole[at:]))
			run = len(whole) - at
		}
	}
	out.WriteString(html.EscapeString(piece.String()))
	return out.String()
}

// lastWord is how many letters the last word has in a name of several words, which wraps
// before that word and not inside it. The words are joined by underscores, as in
// application_layer_protocol_negotiation, or by capitals, as in PubkeyAcceptedAlgorithms.
// It is 0 for anything that is not such a name.
func lastWord(name []rune) int {
	afterUnderscore, afterCapital, onlyLetters := 0, 0, true
	for i, r := range name {
		switch {
		case r == '_':
			afterUnderscore = i + 1
		case unicode.IsDigit(r):
			onlyLetters = false
		case !unicode.IsLetter(r):
			return 0
		case i > 0 && unicode.IsUpper(r) && unicode.IsLower(name[i-1]):
			afterCapital = i
		}
	}
	switch {
	case afterUnderscore > 0:
		return len(name) - afterUnderscore
	case afterCapital > 0 && onlyLetters: // a hash or key has capitals and digits, but no words
		return len(name) - afterCapital
	}
	return 0
}

// breakableName escapes text for the page and puts a <wbr> after each dot inside
// a name or address, so that in a narrow column "web01.example.com" wraps after
// "example." and not in the middle of a word.
func breakableName(text string) string {
	var out strings.Builder
	for {
		dot := strings.IndexByte(text, '.')
		if dot < 0 || dot == len(text)-1 {
			break
		}
		out.WriteString(html.EscapeString(text[:dot+1]))
		if text[dot+1] != ' ' { // it can wrap at a space already
			out.WriteString("<wbr>")
		}
		text = text[dot+1:]
	}
	out.WriteString(html.EscapeString(text))
	return out.String()
}

// closeList ends the bullet list, if one is open. Every other helper calls
// it first, so that consecutive bullets are one list.
func closeList(text *document) {
	if text.inList {
		fmt.Fprintln(text, "</tbody>\n</table>")
		text.inList = false
	}
}

// nextRef gives the reference of the next row of a list or table: its
// number in the section, with the section's number before it, and the
// report's too in a combined page ("2.4.7"). The reference does not change
// with the row's place on the page, so people can use it to talk about
// the row.
func nextRef(text *document) string {
	text.refItem++
	ref := strconv.Itoa(text.refItem)
	if section := sectionRef(text); section != "" {
		ref = section + "." + ref
	}
	return ref
}

// sectionRef gives the number of the current section, which starts the
// reference of its rows, and which its heading shows ("4", or "2.4" in the
// second report of a combined page). "" before the first section.
func sectionRef(text *document) string {
	ref := ""
	if text.refSection > 0 {
		ref = strconv.Itoa(text.refSection)
	}
	if text.refPart > 0 && ref != "" {
		ref = strconv.Itoa(text.refPart) + "." + ref
	}
	return ref
}

// htmlHeading writes a heading of the given level (1 is the largest).
// A section's title is given in capitals, as plain text writes it, and shown in
// sentence case, as every heading of a web page is.
// Each section heading (level 2) gets an id for the contents of its report
// to link to: "section-1", "section-2" and so on, counted over the page,
// numbers rather than words, so nothing from the scan goes into one.
func htmlHeading(text *document, level int, title string) {
	closeList(text)
	numbered := oneLine(title) // a section's heading starts with its number
	if level == 1 {            // a new report: its sections are a group of their own
		startGroup(text)
	}
	if level == 2 { // a new section: its rows are numbered afresh
		closeSection(text)
		part := partOf(text, title)
		if text.inPart != part {
			closePart(text)
		}
		title = sentenceCase(title)
		text.refSection++
		text.refItem = 0
		ref := sectionRef(text)
		numbered = ref + ". " + oneLine(title)
		if text.block == nil { // the first section of a report: its toolbar and contents come before it
			writeToolbar(text)
			text.block = &contentsBlock{at: text.Len()}
			text.blocks = append(text.blocks, text.block)
		}
		text.sectionIDs++
		text.block.entries = append(text.block.entries, contentsEntry{ref: ref, title: title, id: text.sectionIDs})
		openPart(text, part)
		openSection(text, html.EscapeString(numbered), text.sectionIDs)
		return
	}
	fmt.Fprintf(text, "<h%d>%s</h%d>\n", level, markExact(numbered, html.EscapeString), level)
}

// The parts of a web report. The sections of a report are of two kinds: some
// are the outcome (what follows the policy, what does not, what to know about
// the scan) and the rest are the details behind it. Each run of one kind is a
// part with a name over it, so that a reader sees which is which. The other
// formats have no parts: they have no way to set one apart that is not one more
// heading.
const (
	partFindings = "Findings"
	partDetails  = "Details"
	partNotes    = "Problems and notes"
)

// partOf is the part that the section with this title (in capitals) is in. A
// machine's report shows its findings with what they are about, and lists after
// the details only those that have no such place, so they go with the notes.
func partOf(text *document, title string) string {
	switch title {
	case "COMPLIANT FINDINGS", "NON-COMPLIANT FINDINGS", "OTHER NON-COMPLIANT FINDINGS", "COULD NOT BE JUDGED", "NOT COVERED BY POLICY":
		if text.machine {
			return partNotes
		}
		return partFindings
	case "NOTES", "PROBLEMS":
		return partNotes
	}
	return partDetails
}

// openPart starts a part, unless it is open already.
func openPart(text *document, part string) {
	if text.inPart == part {
		return
	}
	class := "part"
	if part != partDetails {
		class += " outcome"
	}
	fmt.Fprintf(text, "<section class=\"%s\">\n<p class=\"part\">%s</p>\n", class, part)
	text.inPart = part
}

// closePart ends the open part, if there is one, with its last section.
func closePart(text *document) {
	closeSection(text)
	if text.inPart != "" {
		fmt.Fprintln(text, "</section>")
		text.inPart = ""
	}
}

// startGroup ends the sections of the report before, so that the next
// sections are a group of their own: the browser keeps one open at a time
// per group.
func startGroup(text *document) {
	closePart(text)
	text.block = nil // the next section is the first of a new report
	text.sectionGroup++
	text.sectionsInGroup = 0
}

// openSection starts a section: a <details> element whose summary is the
// heading. The first section of a report starts open, except on a page
// with a table of contents (the host report), where the contents is the
// way in and every section starts closed. The sections of a group have one name, so opening one closes the others.
//
// The body is a <div>, which carries the id the table of contents links to
// (when the page has one: number is then the section's place in it, else
// 0). The id is not on the heading: a link to something in a closed
// <details> opens it, but a link to its summary does not. The first
// section also brings the "Expand all sections and lists" box (the CSS does
// the work, when the box is ticked): it opens every section, shows every cut
// cell in full and writes every popup list out in place, to read, copy or print.
func openSection(text *document, numbered string, number int) {
	if text.sectionGroup == 0 {
		text.sectionGroup = 1
	}
	open := ""
	if text.sectionsInGroup == 0 && !text.allClosed {
		open = " open"
	}
	text.sectionsInGroup++
	id := ""
	if number > 0 {
		id = fmt.Sprintf(" id=\"section-%d\"", number)
	}
	fmt.Fprintf(text, "<details class=\"section\" name=\"sections-%d\"%s>\n<summary><h2>%s</h2></summary>\n<div class=\"section-body\"%s>\n", text.sectionGroup, open, numbered, id)
	text.inSection = true
}

// closeSection ends the open section, if there is one.
func closeSection(text *document) {
	closeFacts(text)
	closeInner(text)
	closeList(text)
	if text.inSection {
		fmt.Fprintln(text, "</div>\n</details>")
		text.inSection = false
	}
}

// openInner starts a sub-section of a topic of the machine report: an accordion inside the
// section's own. A section can have a hundred rows, so its sub-sections start closed, and the
// reader sees their headings first. They have no name in common, so that a reader can have
// several open and compare them. The headings inside one stay plain, as a third
// level to open would hide too much.
func openInner(text *document, title string) {
	closeInner(text)
	closeList(text)
	fmt.Fprint(text, `<details class="inner"`)
	text.innerSections++
	if text.innerSections == 1 {
		text.innerAt = text.Len()
	}
	fmt.Fprintf(text, ">\n<summary><h3>%s</h3></summary>\n<div class=\"inner-body\">\n", markExact(oneLine(title), html.EscapeString))
	text.inInner = true
}

// closeInner ends the open sub-section, if there is one.
func closeInner(text *document) {
	if !text.inInner {
		return
	}
	closeList(text)
	fmt.Fprintln(text, "</div>\n</details>")
	text.inInner = false
}

// endInner ends the sub-sections of a topic. If there was only one, it starts open: there
// is nothing to choose from, and the reader has opened the section already.
func endInner(text *document) {
	closeInner(text)
	if text.innerSections == 1 {
		rest := slices.Clone(text.Bytes()[text.innerAt:])
		text.Truncate(text.innerAt)
		text.WriteString(" open")
		text.Write(rest)
	}
	text.innerSections = 0
}

// htmlParagraph writes a paragraph. The class is "label" (bold: it
// introduces the table below), "note" (a short explanation) or none.
func htmlParagraph(text *document, class, words string) {
	closeList(text)
	switch class {
	case "label":
		fmt.Fprintf(text, "<p class=\"label\"><strong>%s</strong></p>\n", markExact(oneLine(words), html.EscapeString))
	case "note":
		inline, popups := hoistPopups(htmlText(words))
		fmt.Fprintf(text, "<p class=\"note\">%s</p>\n%s", inline, popups)
	default:
		inline, popups := hoistPopups(htmlText(words))
		fmt.Fprintf(text, "<p>%s</p>\n%s", inline, popups)
	}
}

// popoverBlock is a popover (a help message or a list behind a button)
// as drawHelp and drawPopups write it.
var popoverBlock = regexp.MustCompile(`<div popover .*?</div>`)

// hoistPopups takes the popovers out of a line of text, to be written after
// the paragraph. A popover is a <div>, which a browser does not allow inside
// a <p>: it ends the paragraph there, and the rest of the sentence starts a
// new block. A button finds its popover by id, wherever it is, so nothing
// changes for the reader. (A table cell can hold a <div>, so its popovers
// stay where they are.)
func hoistPopups(line string) (inline, popups string) {
	found := popoverBlock.FindAllString(line, -1)
	if len(found) == 0 {
		return line, ""
	}
	return popoverBlock.ReplaceAllString(line, ""), strings.Join(found, "\n") + "\n"
}

// openList starts the table a list is written as, if it is not open.
func openList(text *document) {
	if !text.inList {
		fmt.Fprintln(text, "<table class=\"list\">\n<tbody>")
		text.inList = true
	}
}

// htmlBullet writes one item of a list as a row of a table, after its
// reference, opening the table if needed. Consecutive items are one table.
func htmlBullet(text *document, line string) {
	openList(text)
	line = addSectionHelp(text, line)
	shown := htmlText(line)
	if before, fix, found := strings.Cut(line, wording.Advice); found { // the advice has a line of its own
		shown = htmlText(before+".") + `<span class="fix">` + htmlText(adviceLabel+fix) + `</span>`
	}
	fmt.Fprintf(text, "<tr><td class=\"ref\">%s</td><td>%s</td></tr>\n", nextRef(text), shown)
}

// htmlPlaces is htmlBullet for a finding in several places, each on a line of its own.
func htmlPlaces(text *document, line string, places []string) {
	openList(text)
	under := ""
	for _, place := range places {
		under += "<li>" + htmlText(place) + "</li>"
	}
	fmt.Fprintf(text, "<tr><td class=\"ref\">%s</td><td>%s<ul>%s</ul></td></tr>\n", nextRef(text), htmlText(addSectionHelp(text, line)), under)
}

// htmlFindingBullet is htmlBullet for a finding, whose reference is
// coloured by its level (green, amber or red; see findingBullet), and whose
// reasons are a list under it.
func htmlFindingBullet(text *document, level, line string, reasons []string) {
	openList(text)
	under := ""
	for _, reason := range reasons {
		under += "<li>" + htmlText(addSectionHelp(text, reason)) + "</li>"
	}
	if under != "" {
		under = "<ul>" + under + "</ul>"
	}
	ref := nextRef(text)
	fmt.Fprintf(text, "<tr%s><td class=\"ref mark-%s\">%s</td><td>%s%s</td></tr>\n", findingID(text, ref), htmlClasses[level], ref, htmlText(line), under)
}

// codeColumns are the columns of a table whose cells are paths, files or
// settings, and codeLabels the labels of a list of facts whose values are:
// they are drawn in monospace, which is easier to read than a path in the
// proportional type of the words around it.
var codeColumns = map[string]bool{"PATH": true, "READ FROM": true, "FILE": true, "STORE": true, "LIBRARY": true, "WHERE": true, "IMAGE": true, "SETTING": true, "SET IN": true, "SET BY": true, "NAMED IN": true, "LIST": true, "KEYRING": true, "KEYRINGS": true, "WINDOWS NAME": true, "TRUST STORE": true}
var codeLabels = map[string]bool{"Path:": true, "File:": true, "Store:": true, "Set in:": true, "Read from:": true, "Used by:": true, "Read by these libraries:": true, "Trust store:": true}

// htmlTable writes rows as a table. A list of "label: value" rows becomes a
// two-column table with the labels as row headings. Anything else is a
// table whose heading row is the first row, if headed is true, and has no
// heading row otherwise.
func htmlTable(text *document, rows [][]string, headed bool) {
	closeList(text)
	if len(rows) == 0 {
		htmlParagraph(text, "note", "None were found.")
		return
	}

	if !headed && isLabelled(rows) {
		fmt.Fprintln(text, `<table class="details">`)
		for _, row := range rows {
			start := "<td>"
			if codeLabels[row[0]] {
				start = `<td class="path">`
			}
			fmt.Fprintf(text, "<tr><th scope=\"row\">%s%s</th>%s%s</td></tr>\n", markExact(oneLine(row[0]), html.EscapeString), helpForLabel(row[0]), start, htmlValue(addSectionHelp(text, row[1]), codeLabels[row[0]]))
		}
		fmt.Fprintln(text, "</table>")
		return
	}

	// The columns of paths and settings are in monospace, as are the
	// values of the same kind in a table of labels.
	var codeColumn []bool
	if headed {
		for _, name := range rows[0] {
			codeColumn = append(codeColumn, codeColumns[name])
		}
	}
	cellStart := func(column int) string {
		if column < len(codeColumn) && codeColumn[column] {
			return `<td class="path">`
		}
		return "<td>"
	}
	fmt.Fprintln(text, "<table>")
	if headed {
		fmt.Fprint(text, "<thead><tr><th scope=\"col\" class=\"ref\">Ref</th>")
		for _, cell := range columnNames(rows[0]) {
			fmt.Fprintf(text, "<th scope=\"col\">%s</th>", html.EscapeString(oneLine(cell)))
		}
		fmt.Fprintln(text, "</tr></thead>")
		rows = rows[1:]
	}
	fmt.Fprintln(text, "<tbody>")
	for _, row := range rows {
		fmt.Fprintf(text, "<tr><td class=\"ref\">%s</td>", nextRef(text))
		for column, cell := range row {
			fmt.Fprintf(text, "%s%s</td>", cellStart(column), htmlCellIn(addSectionHelp(text, cell), column < len(codeColumn) && codeColumn[column]))
		}
		fmt.Fprintln(text, "</tr>")
	}
	fmt.Fprintln(text, "</tbody>")
	fmt.Fprintln(text, "</table>")
}
