// Sends the session's CSRF token with every request htmx makes, from the
// csrf-token meta element. Forms also carry it in a hidden field, so they
// work without this script. htmx 4 does not inherit hx-headers from <body>
// unless asked, so the header is added here, in one place.
const token = document.querySelector('meta[name="csrf-token"]')?.content;

if (token) {
  document.addEventListener("htmx:config:request", ({ detail }) => {
    detail.ctx.request.headers["X-CSRF-Token"] = token;
  });
}
