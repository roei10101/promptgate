// Light and dark mode. Loaded in <head> so a saved choice applies before the
// first paint; until the visitor picks one, the page follows the system.
{
  const root = document.documentElement;
  const media = matchMedia("(prefers-color-scheme: dark)");
  let saved = null;
  try {
    saved = localStorage.getItem("theme");
  } catch {
    // Storage can be blocked; the toggle still works for this visit.
  }
  if (saved === "light" || saved === "dark") root.dataset.theme = saved;

  const isDark = () => (root.dataset.theme || (media.matches ? "dark" : "light")) === "dark";
  const sync = () => {
    root.toggleAttribute("data-dark", isDark());
    const button = document.getElementById("theme");
    if (button) button.setAttribute("aria-pressed", String(isDark()));
  };
  sync();
  media.addEventListener("change", sync);

  document.addEventListener("DOMContentLoaded", () => {
    const button = document.getElementById("theme");
    button.hidden = false;
    sync();
    button.addEventListener("click", () => {
      root.dataset.theme = isDark() ? "light" : "dark";
      try {
        localStorage.setItem("theme", root.dataset.theme);
      } catch {
        // See above.
      }
      sync();
    });
  });
}
