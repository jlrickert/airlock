// Applies the appearance chosen in the menu (light, dark, or the system's)
// and remembers it in localStorage. Loaded in <head> as a classic script,
// not a module: a module runs after the page is parsed, and the page would
// paint once in the wrong scheme. It is a file and not inline, so the
// Content-Security-Policy needs no nonce or hash for it.
{
  const key = "airlock-scheme";
  const root = document.documentElement;

  const apply = (value) => {
    if (value === "light" || value === "dark") {
      root.dataset.scheme = value;
    } else {
      delete root.dataset.scheme;
    }
  };

  let saved = null;
  try {
    saved = localStorage.getItem(key);
  } catch {
    // Private browsing: follow the system.
  }
  apply(saved);

  document.addEventListener("DOMContentLoaded", () => {
    const menu = document.getElementById("scheme");
    if (!menu) {
      return;
    }
    menu.value = root.dataset.scheme ?? "system";
    menu.closest(".scheme").hidden = false;
    menu.addEventListener("change", () => {
      apply(menu.value);
      try {
        localStorage.setItem(key, menu.value);
      } catch {
        // The choice lasts for this page only.
      }
    });
  });
}
