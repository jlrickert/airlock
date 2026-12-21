// Sends the session's CSRF token with every request htmx makes. Forms also
// carry it in a hidden field, so they work without this script. htmx 4 does
// not inherit hx-headers from <body> unless asked, so the header is added
// here, in one place.
import { csrf } from "./ui.js";

const token = csrf();

if (token) {
  document.addEventListener("htmx:config:request", ({ detail }) => {
    detail.ctx.request.headers["X-CSRF-Token"] = token;
  });
}
