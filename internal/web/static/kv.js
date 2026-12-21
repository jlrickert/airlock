import { ready, within } from "./ui.js";

// kvfield: a NAME=value list edited as rows or as text. The page is sent
// with the text showing and the tabs hidden; this shows the tabs, and
// switching carries the content across and tells the server, in NAME_mode,
// which of the two to read. Arrow keys, Home and End move between the two
// tabs, and selection follows focus.

const lines = (text) =>
  text
    .replaceAll("\r\n", "\n")
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line) => {
      const at = line.indexOf("=");
      return at < 0 ? [line.trim(), ""] : [line.slice(0, at).trim(), line.slice(at + 1).trim()];
    });

function setup(field) {
  if (field.dataset.kvReady) {
    return;
  }
  field.dataset.kvReady = "1";
  const tabs = [...field.querySelectorAll("[data-kv-tab]")];
  const panel = (mode) => field.querySelector(`[data-kv-panel="${mode}"]`);
  const rows = field.querySelector("[data-kv-rows]");
  const template = field.querySelector("[data-kv-template]");
  const text = panel("text").querySelector("textarea");
  const mode = field.querySelector("[data-kv-mode]");

  const addRow = (key = "", val = "") => {
    const row = template.content.firstElementChild.cloneNode(true);
    const [k, v] = row.querySelectorAll("input");
    k.value = key;
    v.value = val;
    rows.append(row);
    return row;
  };
  const toText = () =>
    [...rows.querySelectorAll("[data-kv-row]")]
      .map((row) => [...row.querySelectorAll("input")].map((i) => i.value.trim()))
      .filter(([k, v]) => k !== "" || v !== "")
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
  const toRows = () => {
    rows.replaceChildren();
    for (const [k, v] of lines(text.value)) {
      addRow(k, v);
    }
    if (!rows.children.length) {
      addRow();
    }
  };

  const select = (want, focus) => {
    const current = mode.value;
    if (want !== current) {
      if (want === "rows") {
        toRows();
      } else {
        text.value = toText() + (rows.children.length ? "\n" : "");
      }
      mode.value = want;
    }
    for (const tab of tabs) {
      const on = tab.dataset.kvTab === want;
      tab.ariaSelected = String(on);
      tab.tabIndex = on ? 0 : -1;
      panel(tab.dataset.kvTab).hidden = !on;
      if (on && focus) {
        tab.focus();
      }
    }
  };

  field.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    const tab = target?.closest("[data-kv-tab]");
    if (tab) {
      select(tab.dataset.kvTab, true);
    } else if (target?.closest("[data-kv-add]")) {
      addRow().querySelector("input").focus();
    } else if (target?.closest("[data-kv-remove]")) {
      const row = target.closest("[data-kv-row]");
      const next = row.nextElementSibling ?? row.previousElementSibling;
      row.remove();
      if (!rows.children.length) {
        addRow();
      }
      (next ?? rows.firstElementChild).querySelector("input").focus();
    }
  });
  field.querySelector("[data-kv-tabs]").addEventListener("keydown", (event) => {
    const at = tabs.indexOf(document.activeElement);
    const to = { ArrowLeft: at - 1, ArrowRight: at + 1, Home: 0, End: tabs.length - 1 }[event.key];
    if (at < 0 || to === undefined) {
      return;
    }
    event.preventDefault();
    select(tabs[(to + tabs.length) % tabs.length].dataset.kvTab, true);
  });

  if (mode.value === "rows" && !rows.children.length) {
    addRow();
  }
  field.querySelector("[data-kv-tabs]").hidden = false;
}

ready((root) => within(root, "[data-kv]").forEach(setup), { history: true });
