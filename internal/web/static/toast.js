// Closes a toast when its button (data-toast-close) is pressed, and takes
// the notice out of the address once the page has shown it, so that loading
// the page again does not show it again.
import { ready } from "./ui.js";

document.addEventListener("click", ({ target }) => {
  if (target instanceof Element) {
    target.closest("[data-toast-close]")?.closest(".toast")?.remove();
  }
});

// htmx puts a swapped page's address in the history before it settles.
ready(() => {
  const url = new URL(location.href);
  if (!url.searchParams.has("notice")) {
    return;
  }
  url.searchParams.delete("notice");
  history.replaceState(history.state, "", url);
});
