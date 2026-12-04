(function () {
  function filter(input, rows, status, emptyText) {
    if (!input || !rows) return;
    var q = input.value.trim().toLowerCase();
    var n = 0;
    for (var i = 0; i < rows.length; i++) {
      var hay = (rows[i].getAttribute("data-filter-text") || "").toLowerCase();
      var ok = !q || hay.indexOf(q) !== -1;
      rows[i].hidden = !ok;
      if (ok) n++;
    }
    if (!status) return;
    if (!q) status.textContent = "";
    else if (n === 0) status.textContent = emptyText;
    else status.textContent = "Showing " + n + " of " + rows.length;
  }
  var imageFilter = document.querySelector("[data-filter='images']");
  if (imageFilter) {
    var apply = function () {
      filter(imageFilter, document.querySelectorAll("[data-image-row]"), document.querySelector("#shown"), "No images match this filter.");
    };
    imageFilter.addEventListener("input", apply);
  }
  var findingFilter = document.querySelector("[data-filter='findings']");
  if (findingFilter) {
    findingFilter.addEventListener("input", function () {
      filter(findingFilter, document.querySelectorAll("[data-finding-row]"), document.querySelector("#shown"), "No findings match this filter.");
    });
  }
  var text = document.querySelector("#progress-text");
  var reload = document.querySelector("#reload");
  var timer = 0;
  var started = text && text.getAttribute("data-busy") === "1";
  function stop() {
    if (timer) {
      clearInterval(timer);
      timer = 0;
    }
  }
  function poll() {
    if (!text) return;
    fetch("/progress").then(function (r) { return r.json(); }).then(function (p) {
      if (p.busy) {
        started = true;
        text.textContent = p.line || "Scanning…";
        if (reload) reload.hidden = false;
        if (!timer) timer = setInterval(poll, 5000);
      } else if (timer || started) {
        text.textContent = "Scan finished.";
        if (reload) reload.hidden = false;
        started = false;
        stop();
      }
    }).catch(function () {});
  }
  if (text && text.getAttribute("data-busy") === "1") {
    if (reload) reload.hidden = false;
    poll();
  }
  var forms = document.querySelectorAll("form");
  for (var i = 0; i < forms.length; i++) {
    forms[i].addEventListener("submit", function (ev) {
      var btn = ev.currentTarget.querySelector("button");
      if (!btn || btn.disabled) return;
      btn.disabled = true;
      if ((btn.textContent || "").indexOf("Update") !== -1) btn.textContent = "Updating…";
      else btn.textContent = "Scanning…";
    });
  }
})();
