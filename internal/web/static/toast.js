// Closes a toast when its button is pressed, and takes the notice out of the
// address once the page has shown it, so that loading the page again does
// not show it again.
const shown = () => {
  const url = new URL(location.href);
  if (!url.searchParams.has("notice")) {
    return;
  }
  url.searchParams.delete("notice");
  history.replaceState(history.state, "", url);
};

document.addEventListener("click", ({ target }) => {
  if (target instanceof Element) {
    target.closest("[data-close]")?.closest(".toast")?.remove();
  }
});

shown();
// htmx puts a swapped page's address in the history before it settles.
document.addEventListener("htmx:after:settle", shown);
