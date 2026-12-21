// ui.js: what the other modules share. Each module marks the elements it
// serves with data-<module>-* attributes.

// csrf is the session's CSRF token, from the csrf-token meta element.
export const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content ?? "";

// within lists root itself, when it matches, and the elements in it that do.
export function within(root, selector) {
  const found = [...root.querySelectorAll(selector)];
  return root instanceof Element && root.matches(selector) ? [root, ...found] : found;
}
