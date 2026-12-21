// After htmx swaps a page into the main region, moves the keyboard's focus
// there, as a full page load would move it to the top of the page. A page
// that asks for the focus itself, with autofocus, keeps it. A dialog that is
// not open asks for it only once it is opened.
document.addEventListener("htmx:after:settle", ({ target }) => {
  const main = document.getElementById("main");
  if (target !== main || main.querySelector("[autofocus]:not(dialog [autofocus])")) {
    return;
  }
  main.focus({ preventScroll: true });
});

// A page that Back or Forward brings out of the browser's page cache comes
// back as it was left, with whatever was typed since. A form marked
// data-nav-reset goes back to the values the server wrote, so the
// Run page's form always matches the result above it.
window.addEventListener("pageshow", ({ persisted }) => {
  if (!persisted) {
    return;
  }
  for (const form of document.querySelectorAll("form[data-nav-reset]")) {
    form.reset();
  }
});
