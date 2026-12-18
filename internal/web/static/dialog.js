// Opens and closes dialogs in a browser that does not yet understand the
// command and commandfor attributes. A browser that does needs none of this.
// It listens on the document, so it also serves content htmx swapped in.
if (!("command" in HTMLButtonElement.prototype)) {
  document.addEventListener("click", ({ target }) => {
    const button = target instanceof Element ? target.closest("button[commandfor]") : null;
    const dialog = document.getElementById(button?.getAttribute("commandfor") ?? "");
    if (!(dialog instanceof HTMLDialogElement)) {
      return;
    }
    const command = button.getAttribute("command");
    if (command === "show-modal" && !dialog.open) {
      dialog.showModal();
    } else if (command === "close") {
      dialog.close();
    }
  });
}

// Two dialogs open without a button being pressed. One the page was sent
// with already open holds a form that was refused: it is shown as the
// others are, over the page. And one the address names, as in
// /connections#new-connection, is opened, so that a link elsewhere can lead
// straight to its form. The name then leaves the address, or the dialog
// would open again each time part of the page is replaced.
function openDialogs() {
  for (const dialog of document.querySelectorAll("dialog[open]:not(:modal)")) {
    dialog.close();
    dialog.showModal();
  }
  if (location.hash.length < 2) {
    return;
  }
  const named = document.getElementById(decodeURIComponent(location.hash.slice(1)));
  if (named instanceof HTMLDialogElement) {
    history.replaceState(history.state, "", location.pathname + location.search);
    if (!named.open) {
      named.showModal();
    }
  }
}

openDialogs();
document.addEventListener("htmx:after:settle", openDialogs);
document.addEventListener("htmx:after:history:push", openDialogs);
window.addEventListener("hashchange", openDialogs);
