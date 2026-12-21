// Refreshes elements marked data-poll="MILLISECONDS" by sending them a
// "poll" event, which their hx-trigger answers. No refresh starts while the
// tab is hidden or a dialog is open, and one that was already on its way
// when a dialog opened is dropped, so a confirmation being answered is
// never replaced under the pointer.
import { dialogOpen } from "./ui.js";

const due = new WeakMap();

setInterval(() => {
  if (document.hidden || dialogOpen()) {
    return;
  }
  const now = Date.now();
  for (const el of document.querySelectorAll("[data-poll]")) {
    const every = Number(el.dataset.poll) || 5000;
    if (!due.has(el)) {
      due.set(el, now + every);
    } else if (now >= due.get(el)) {
      due.set(el, now + every);
      el.dispatchEvent(new CustomEvent("poll"));
    }
  }
}, 500);

document.addEventListener("htmx:before:swap", (event) => {
  if (event.target instanceof Element && event.target.closest("[data-poll]") && dialogOpen()) {
    event.preventDefault();
  }
});
