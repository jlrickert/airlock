// help.js: the "?" buttons beside titles and fields. Each opens an
// explanation popover on hover or focus (interestfor) and on a press
// (popovertarget). The markup does the work; this keeps it right where the
// browser falls short.

// A browser without popover="hint" treats it as "manual", which a press
// would leave open for good. Such a popover opens as "auto" instead, so
// Escape and a press elsewhere close it. The type is read after
// beforetoggle, which does not bubble.
const probe = document.createElement("div");
probe.popover = "hint";
if (probe.popover !== "hint") {
  document.addEventListener("beforetoggle", (event) => {
    const pop = event.target;
    if (event.newState === "open" && pop.getAttribute("popover") === "hint" && pop.parentElement?.classList.contains("help")) {
      pop.popover = "auto";
    }
  }, true);
}

// The button says whether its explanation is open, however it opened or
// closed (hover, a press, Escape, a press elsewhere). toggle does not
// bubble either.
document.addEventListener("toggle", (event) => {
  const pop = event.target;
  if (!pop.id || !pop.parentElement?.classList.contains("help")) {
    return;
  }
  const open = String(event.newState === "open");
  for (const button of document.querySelectorAll(`[popovertarget="${CSS.escape(pop.id)}"]`)) {
    button.setAttribute("aria-expanded", open);
  }
}, true);
