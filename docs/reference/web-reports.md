# Web pages and Markdown reports

What the colours and buttons of a report do, and how to search, sort and print it.

## Contents

- [Colours and symbols](#colours-and-symbols)
- [How a web page is laid out](#how-a-web-page-is-laid-out)
- [Open and close sections](#open-and-close-sections)
- [Search, filter and sort](#search-filter-and-sort)
- [Long lists and explanations](#long-lists-and-explanations)
- [Print or copy a report](#print-or-copy-a-report)
- [Older browsers](#older-browsers)
- [Markdown](#markdown)
- [Next](#next)

## Colours and symbols

Both kinds of report mark each verdict, and keep the word beside the mark:

| Verdict | Web page | Markdown |
| --- | --- | --- |
| Compliant, *PQ only*, *PQ with fallback* or *Ready* | Green | ✅ |
| Compliant with a reason, *Classical preferred*, *PQ in some software* or *Classical* | Amber | ⚠️ |
| **Non-compliant**, *No PQ*, *Encryption optional* or *Authentication not ready* | Red | ❌ |
| Not covered, or *Unknown* | Grey | ❓ |

*Key establishment not ready* is amber if some post-quantum is there, and red if not.

*Classical*, and *PQ in some* for a machine, are red if the policy refuses classical certificates
and SSH keys, as the strict policy does.

## How a web page is laid out

A page made with `--format html` is a single file. It opens without a server or an internet connection,
and has no links elsewhere. It has one small script, and lets the browser run no other.

At the top are the title, what the report is of and when it was made, and the policy that judged it. Other
facts fold away under **Machine details**, **Scan details** or **Client details**. The three answers are
boxes side by side, and **How to read this report** says what each means.

| Report | Its parts |
| --- | --- |
| A service or client | **Findings** says what follows the policy and what does not, **Details** has everything behind those findings, and **Problems and notes** says what else to know about the scan. |
| A machine | There is no **Findings** part, as each finding is beside the software or key it is about. |
| Several results | An overview with one toolbar, then a card for each report. The stripe on a card's left edge gives its PQ readiness, and a link leads back to the overview. |

A report with more than four sections has a contents list under the toolbar.

The exact name of an algorithm, as you would type it in a settings file (`aes256-gcm@openssh.com`,
`X25519MLKEM768`), is in a monospace font, as are paths, files, commands and settings. A general name,
such as AES-256, is in the ordinary font.

### The warning at the top

A yellow warning says to share the report with care. Its words change each time you open the page ("In the
right hands, a fix list. In the wrong hands, a way in. Share with care.").

| Option | The warning |
| --- | --- |
| `--warning fixed` | Always the usual words |
| `--warning off` | Left out |
| `--warning "Internal use only."` | Your own words, shown as plain text |

Text and Markdown reports have it too, always in the usual or your own words.

### References

Every section has a number, and every row has a reference that starts with it: row 7 of section 4 is 4.7.
With several targets, the target's number comes first: 2.4.7. Use them to tell a colleague where to look.

The readiness page has [references of its own](reports.md#finding-your-way-around).

## Open and close sections

- **Every section folds away.** Opening one closes the others.
- **A service's or client's report** starts with its first section open.
- **A machine's report** starts with all of them closed. The links in its contents list open the section
  they point to. The parts of a long section fold away too, and you can have several open at once.
- **The readiness report's** services, machines, container images and clients fold away as well, with the
  number of each in the heading.
- **Expand all sections and lists** opens every section, shows every cut cell in full and writes every list
  out in place.

## Search, filter and sort

A toolbar stays at the top of the window as you scroll.

| Use | What it does |
| --- | --- |
| The search box | Hides every row, heading and section without the words you type, and opens those that have them. A heading that matches keeps its whole table. The explanations behind **?** buttons are not searched. |
| The **Show** menu | Keeps the rows that need attention (any verdict that is not green), or those that are ready. |
| A column heading | Sorts a table of five or more rows by that column. Click again to reverse the order. |
| The **Policy compliance** heading | Puts what is non-compliant first. |
| The **Ref** heading | Goes back to the first order. |

Clear the box and the menu to put the page back as it was.

## Long lists and explanations

- **A button with a number** holds a long list, such as the other copies of a file or the programs that use
  a library. Click it to read the list in a window. Click outside the window, press Esc or choose **Close** to
  put it away.
- **≡ more** opens the whole text of a cell that wraps to more than four lines. The button appears and goes as
  you resize the window or open a section.
- **?** explains the message before it. Hover over it for a tooltip, or click it for a window. Text, Markdown
  and JSON reports give the short message alone.

## Print or copy a report

Printing and copying give what is on screen. To print everything, tick **Expand all sections and lists**
first. Without it, a long list or cut cell prints as it appears, with its button.

The page prints landscape, in colour, with column names repeated on each page.

The lists of reasons and certificates in the readiness table always stay behind their buttons. To print those
details, use `hordwise report --full`.

## Older browsers

Folding needs Chrome or Edge 120, Safari 17.2 or Firefox 130, or a newer one. An older browser shows every
section and list at once, which is longer but complete. With scripts turned off, long cells show in full.

## Markdown

A Markdown report has the same sections, and does not fold. Everything taken from a server is escaped, and
cannot add links, images or HTML. Commands, settings and files that Hordwise names are in code spans.

With several targets or clients, it is one document: an overview, then each report. A machine report starts
with a table of contents.

Headings and column names are in sentence case in both formats. Plain text has them in capitals, as it has no
other way to mark a heading.

## Next

- [Share a report](../guides/share-reports.md): choose a format, and send it safely.
- [Reports and results](reports.md): the other formats, and the results file.
