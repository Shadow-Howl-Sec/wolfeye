(() => {
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content;
  const nativeFetch = window.fetch.bind(window);
  window.fetch = (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : input.url, window.location.href);
    const method = (init.method || (input instanceof Request ? input.method : "GET")).toUpperCase();
    if (csrfToken && url.origin === window.location.origin && !["GET", "HEAD", "OPTIONS"].includes(method)) {
      const headers = new Headers(input instanceof Request ? input.headers : undefined);
      new Headers(init.headers || {}).forEach((value, key) => headers.set(key, value));
      headers.set("X-CSRFToken", csrfToken);
      init = {...init, headers};
    }
    return nativeFetch(input, init);
  };
  const sidebar = document.getElementById("sidebar");
  document.getElementById("sidebar-toggle")?.addEventListener("click", () => sidebar?.classList.toggle("open"));
  const refresh = document.getElementById("refresh-btn");
  refresh?.addEventListener("click", () => window.location.reload());
  const sync = document.getElementById("sync-indicator");
  if (sync) sync.textContent = `Updated ${new Date().toLocaleTimeString()}`;
})();
