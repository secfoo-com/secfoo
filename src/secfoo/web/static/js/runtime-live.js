/* Live polling for the per-project Runtime monitoring page (#72):
   refreshes /projects/{id}/runtime.json every 10s while the tab is visible. */
(function () {
  var root = document.getElementById("runtime-root");
  if (!root) return;
  var url = root.getAttribute("data-runtime-poll-url");
  if (!url) return;

  function setText(id, value) {
    var el = document.getElementById(id);
    if (el) el.textContent = String(value);
  }

  function refresh() {
    if (document.visibilityState !== "visible") return;
    fetch(url, { headers: { Accept: "application/json" } })
      .then(function (resp) {
        return resp.ok ? resp.json() : null;
      })
      .then(function (data) {
        if (!data) return;
        setText("runtime-healthy-count", data.healthy_count);
        setText("runtime-stale-count", data.stale_count);
        var cov = data.coverage || {};
        setText("runtime-coverage-pct", cov.percent === null || cov.percent === undefined ? "—" : cov.percent + "%");
        setText("runtime-coverage-counts", (cov.functions_executed || 0) + " / " + (cov.functions_total || 0));
        setText("runtime-routes-count", (cov.routes_seen || []).length);
        setText("runtime-poll-status", "Last refreshed " + new Date().toLocaleTimeString());
      })
      .catch(function () {});
  }

  setInterval(refresh, 10000);
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "visible") refresh();
  });
})();
