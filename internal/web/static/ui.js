// ui.js: what the other modules share. Each module marks the elements it
// serves with data-<module>-* attributes and sets them up through ready, so
// content htmx swaps in is served as the page was.

// csrf is the session's CSRF token, from the csrf-token meta element.
export const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content ?? "";

// dialogOpen says whether a dialog is open, so nothing is replaced under a
// question being answered.
export const dialogOpen = () => document.querySelector("dialog[open]") !== null;

// within lists root itself, when it matches, and the elements in it that do.
export function within(root, selector) {
  const found = [...root.querySelectorAll(selector)];
  return root instanceof Element && root.matches(selector) ? [root, ...found] : found;
}

// ready runs setup(root) on the document now, and on each part htmx swaps
// in once it has settled. With history, it also runs on the document once
// htmx has put a new address in the history, for setup that reads it.
export function ready(setup, { history = false } = {}) {
  setup(document);
  document.addEventListener("htmx:after:settle", ({ target }) => setup(target instanceof Element ? target : document));
  if (history) {
    document.addEventListener("htmx:after:history:push", () => setup(document));
  }
}
