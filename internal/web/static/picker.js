// Pickers: a long list of rows (li[data-picker-search]), each with a — /
// Allow / Deny radio set, and a toolbar over it
// (search.picker-search[data-picker-list]).
//
// The toolbar is hidden in the page and shown here, so without this script
// every row shows and nothing is offered that would do nothing. With it:
//
//   - Chosen shows the rows set to Allow or Deny; All shows every row.
//     Search words narrow either. Typing into an empty box switches to All
//     so the search covers everything; clearing it goes back, unless a
//     view was picked meanwhile.
//   - A row cleared while Chosen is shown stays until the next search or
//     switch, so rows don't vanish under the pointer.
//   - Allow all, Deny all and Clear all set every row shown, then fire one
//     change, so whatever listens (the Reaches now refresh) runs once.

import { ready, within } from "./ui.js";

const stuck = new WeakMap(); // toolbar → rows kept in view though cleared

function chosen(row) {
  const on = row.querySelector("input[type=radio]:checked");
  return on !== null && on.value !== "";
}

function parts(box) {
  return {
    list: document.querySelector(box.dataset.pickerList),
    input: box.querySelector("input[type=search]"),
    all: box.dataset.pickerAll ? document.querySelector(box.dataset.pickerAll) : null,
  };
}

function words(input) {
  return input.value.toLowerCase().split(/\s+/).filter(Boolean);
}

function update(box) {
  const { list, input, all } = parts(box);
  if (!list || !input) {
    return;
  }
  const view = box.dataset.pickerShowing;
  const want = words(input);
  const keep = stuck.get(box) ?? new Set();
  let shown = 0;
  let picked = 0;
  let total = 0;
  for (const part of list.querySelectorAll(".picker-part")) {
    let here = 0;
    for (const row of part.querySelectorAll("li[data-picker-search]")) {
      const on = chosen(row);
      const text = row.dataset.pickerSearch.toLowerCase();
      const match = want.every((w) => text.includes(w)) && (view === "all" || on || keep.has(row));
      row.hidden = !match;
      total++;
      if (on) {
        picked++;
      }
      if (match) {
        here++;
      }
    }
    shown += here;
    part.hidden = here === 0 && (want.length > 0 || view === "chosen");
  }

  for (const button of box.querySelectorAll("[data-picker-view]")) {
    button.setAttribute("aria-pressed", String(button.dataset.pickerView === view));
  }
  for (const n of box.querySelectorAll("[data-picker-chosen]")) {
    n.textContent = String(picked);
  }
  const status = box.querySelector("[data-picker-shown]");
  if (status) {
    status.textContent = shown === total ? `All ${total} shown` : `${shown} of ${total} shown`;
  }
  const bulk = box.querySelector("[data-picker-bulk]");
  if (bulk) {
    bulk.hidden = want.length === 0 || shown === 0;
    for (const n of bulk.querySelectorAll("[data-picker-n]")) {
      n.textContent = String(shown);
    }
  }

  const empty = shown === 0 && want.length === 0 && view === "chosen";
  const none = list.querySelector("[data-picker-none]");
  if (none) {
    none.hidden = !(shown === 0 && want.length > 0);
  }
  const allOn = all?.checked ?? false;
  for (const p of list.querySelectorAll("[data-picker-empty]")) {
    p.hidden = !empty || (p.dataset.pickerEmpty === "all") !== allOn;
  }
}

function show(box, view) {
  box.dataset.pickerShowing = view;
  stuck.set(box, new Set());
  update(box);
}

function bulk(box, value) {
  const { list } = parts(box);
  if (!list) {
    return;
  }
  const keep = stuck.get(box) ?? new Set();
  let changed = false;
  for (const row of list.querySelectorAll("li[data-picker-search]:not([hidden])")) {
    const radio = row.querySelector(`input[type=radio][value="${value}"]`);
    if (radio && !radio.checked) {
      radio.checked = true;
      changed = true;
    }
    keep.add(row);
  }
  stuck.set(box, keep);
  if (changed) {
    list.dispatchEvent(new Event("change", { bubbles: true }));
  }
  update(box);
}

function setup(root) {
  for (const box of within(root, "search.picker-search[data-picker-list]")) {
    if (box.dataset.pickerShowing) {
      continue;
    }
    const { list, all } = parts(box);
    if (!list) {
      continue;
    }
    const any = [...list.querySelectorAll("li[data-picker-search]")].some(chosen);
    box.dataset.pickerShowing = any || all?.checked ? "chosen" : "all";
    box.removeAttribute("hidden");
    update(box);
  }
}

function boxOf(el) {
  if (!(el instanceof Element)) {
    return null;
  }
  const box = el.closest("search.picker-search[data-picker-list]");
  if (box) {
    return box;
  }
  const list = el.closest(".picker[id]");
  if (list) {
    return document.querySelector(`search.picker-search[data-picker-list="#${list.id}"]`);
  }
  for (const b of document.querySelectorAll("search.picker-search[data-picker-all]")) {
    if (el.matches(b.dataset.pickerAll)) {
      return b;
    }
  }
  return null;
}

document.addEventListener("input", ({ target }) => {
  const box = boxOf(target);
  if (!box || !(target instanceof HTMLInputElement) || target.type !== "search") {
    return;
  }
  const typing = target.value.trim() !== "";
  if (typing && !box.dataset.pickerSearching) {
    box.dataset.pickerSearching = "1";
    box.dataset.pickerBefore = box.dataset.pickerShowing;
    box.dataset.pickerShowing = "all";
  } else if (!typing && box.dataset.pickerSearching) {
    delete box.dataset.pickerSearching;
    if (box.dataset.pickerBefore) {
      box.dataset.pickerShowing = box.dataset.pickerBefore;
    }
    delete box.dataset.pickerBefore;
  }
  stuck.set(box, new Set());
  update(box);
});

document.addEventListener("change", ({ target }) => {
  const box = boxOf(target);
  if (!box || !(target instanceof HTMLInputElement)) {
    return;
  }
  const row = target.closest("li[data-picker-search]");
  if (row && box.dataset.pickerShowing === "chosen" && !chosen(row)) {
    const keep = stuck.get(box) ?? new Set();
    keep.add(row);
    stuck.set(box, keep);
  }
  update(box);
});

document.addEventListener("click", ({ target }) => {
  const button = target instanceof Element ? target.closest("button[data-picker-view], button[data-picker-set]") : null;
  const box = button ? boxOf(button) : null;
  if (!box) {
    return;
  }
  if (button.dataset.pickerView) {
    delete box.dataset.pickerBefore;
    show(box, button.dataset.pickerView);
  } else {
    bulk(box, button.dataset.pickerSet);
  }
});

ready(setup);
