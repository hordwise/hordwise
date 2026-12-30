// Sorting: click a column heading to sort its table, and again to reverse.
//
// The overview's headings are buttons already. A report's tables have plain
// headings, which are made into buttons here, so that a page whose scripts are
// blocked has no buttons that do nothing. A table with fewer than FEWEST rows
// is left alone, as it is quicker to read than to sort.
//
// A report's rows start in the order of their references (4.1, 4.2 ...), which
// often means something, such as an order of preference. The Ref heading
// therefore starts as the sorted one, and a click on it brings that order back.
(function () {
  var FEWEST = 5;
  var collator = new Intl.Collator(undefined, { numeric: true });

  // textOf is a cell's text as a reader sees it: without the explanations
  // behind its buttons, and without the "more" button of a shortened cell.
  function textOf(node) {
    var text = "";
    node.childNodes.forEach(function (child) {
      if (child.nodeType === 3) { text += child.nodeValue; }
      else if (child.nodeType === 1 && !child.matches(".tip, .more, [popover]")) { text += textOf(child) + " "; }
    });
    return text;
  }

  // rankOf orders the answers in a Policy compliance column by how serious
  // they are: non-compliant, unknown, compliant with a reservation, compliant,
  // then what was not assessed.
  function rankOf(cell) {
    var at = [".bad", ".unknown", ".fair", ".good"].findIndex(function (mark) { return cell.querySelector(mark); });
    return at < 0 ? 4 : at;
  }

  function sort(heading) {
    var table = heading.closest("table"), body = table.tBodies[0], column = heading.cellIndex;
    var down = heading.getAttribute("aria-sort") === "ascending";
    var ranked = heading.textContent.trim() === "Policy compliance";
    table.tHead.querySelectorAll("th").forEach(function (th) { th.removeAttribute("aria-sort"); });
    heading.setAttribute("aria-sort", down ? "descending" : "ascending");
    var rows = Array.from(body.rows).map(function (row, i) {
      if (row.firstPlace === undefined) { row.firstPlace = i; }
      var cell = row.cells[column], value = "";
      if (heading.classList.contains("ref")) { value = row.firstPlace; }
      else if (cell && ranked) { value = rankOf(cell); }
      else if (cell) { value = cell.dataset.sort || textOf(cell).trim(); }
      return { row: row, value: value };
    });
    // Rows with the same value stay in their first order, whichever way.
    rows.sort(function (a, b) {
      var order = typeof a.value === "number" ? a.value - b.value : collator.compare(a.value, b.value);
      return (down ? -order : order) || a.row.firstPlace - b.row.firstPlace;
    });
    rows.forEach(function (entry) { body.appendChild(entry.row); });
  }

  document.querySelectorAll("table:not(.overview table)").forEach(function (table) {
    if (!table.tHead || table.tBodies[0].rows.length < FEWEST) { return; }
    table.tHead.querySelectorAll("th").forEach(function (heading) {
      var button = document.createElement("button");
      button.type = "button";
      while (heading.firstChild) { button.appendChild(heading.firstChild); }
      heading.appendChild(button);
      if (heading.classList.contains("ref")) { heading.setAttribute("aria-sort", "ascending"); }
    });
  });
  document.querySelectorAll("thead th > button").forEach(function (button) {
    button.addEventListener("click", function () { sort(button.parentNode); });
  });
})();
