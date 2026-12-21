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
