// term.js: the recording viewer. It draws a transcript's output with
// xterm.js as the session's terminal showed it, and keeps drawing while the
// session is open. The server sends only what was printed, never what was
// typed.
import { Terminal } from "/static/vendor/xterm.mjs";

const box = document.getElementById("term");
const state = document.getElementById("term-state");

// color resolves one of the page's colors (light-dark() and all) to rgb.
function color(name) {
  const probe = document.createElement("span");
  probe.style.color = `var(${name})`;
  probe.hidden = true;
  document.body.append(probe);
  const value = getComputedStyle(probe).color;
  probe.remove();
  return value;
}

function theme() {
  return {
    background: color("--surface-raised"),
    foreground: color("--ink"),
    cursor: color("--ink-dim"),
    selectionBackground: color("--surface-high"),
  };
}

function say(text, ok) {
  if (state) {
    state.textContent = text;
    state.classList.toggle("ok", ok);
  }
}

if (box) {
  // xterm measures the font once, so it waits for it.
  await document.fonts.ready;
  const term = new Terminal({
    disableStdin: true,
    cursorBlink: false,
    convertEol: false,
    scrollback: 10000,
    fontFamily: getComputedStyle(document.documentElement).getPropertyValue("--mono") || "monospace",
    fontSize: 13,
    theme: theme(),
  });
  term.open(box);
  // xterm's hidden input takes no typing here; a name keeps it a proper form field.
  term.textarea?.setAttribute("name", "term-input");
  // Follow the page between light and dark.
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => { term.options.theme = theme(); });
  new MutationObserver(() => { term.options.theme = theme(); })
    .observe(document.documentElement, { attributes: true, attributeFilter: ["data-scheme", "class", "style"] });

  const source = new EventSource(box.dataset.termStream);
  const size = (data) => {
    const { cols, rows } = JSON.parse(data);
    term.resize(Math.min(cols, 500), Math.min(rows, 200));
  };
  source.addEventListener("start", (e) => {
    size(e.data);
    // Without a terminal, programs end lines with a bare line feed.
    term.options.convertEol = !JSON.parse(e.data).tty;
  });
  source.addEventListener("r", (e) => size(e.data));
  source.addEventListener("o", (e) => term.write(JSON.parse(e.data)));
  source.addEventListener("m", (e) => term.write(`\r\n\x1b[2m[${JSON.parse(e.data)}]\x1b[0m\r\n`));
  source.addEventListener("end", () => {
    // Closed here, or the browser would connect again and play it twice.
    source.close();
    say("ended", false);
  });
  source.addEventListener("error", () => {
    if (source.readyState !== EventSource.CLOSED) {
      source.close();
      say("disconnected: reload to watch again", false);
    }
  });
}
