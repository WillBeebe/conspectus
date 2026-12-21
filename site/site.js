/* 16 Conspectus (The traveling five) — standalone site interactions. Zero external dependencies. */
(function () {
  "use strict";

  var THEME_KEY = "conspectus.theme.v1";
  var root = document.documentElement;

  function safeGet(k) {
    try { return window.localStorage.getItem(k); } catch (_e) { return null; }
  }
  function safeSet(k, v) {
    try { window.localStorage.setItem(k, v); } catch (_e) {}
  }

  function applyTheme(theme, persist) {
    var next = theme === "light" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    if (persist) safeSet(THEME_KEY, next);
    var btns = document.querySelectorAll("[data-theme-toggle]");
    for (var i = 0; i < btns.length; i++) {
      btns[i].textContent = next === "light" ? "Dark mode" : "Light mode";
      btns[i].setAttribute("aria-pressed", String(next === "light"));
      btns[i].setAttribute("aria-label", next === "light" ? "Switch to dark slate theme" : "Switch to light archival theme");
    }
  }

  var saved = safeGet(THEME_KEY);
  if (saved === "light") {
    root.setAttribute("data-theme", "light");
  }

  function boot() {
    applyTheme(root.getAttribute("data-theme") === "light" ? "light" : "dark", false);

    var toggles = document.querySelectorAll("[data-theme-toggle]");
    for (var i = 0; i < toggles.length; i++) {
      toggles[i].addEventListener("click", function () {
        var cur = root.getAttribute("data-theme") === "light" ? "light" : "dark";
        applyTheme(cur === "light" ? "dark" : "light", true);
      });
    }

    // Copy setup brief
    var briefBtn = document.querySelector("[data-brief]");
    var briefField = document.getElementById("agent-instructions");
    var briefStatus = document.getElementById("cid-conspectus-copy-status");
    if (briefBtn && briefField) {
      briefBtn.addEventListener("click", function (ev) {
        ev.preventDefault();
        var text = briefField.value || "";
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(function () {
            if (briefStatus) briefStatus.textContent = "Copied setup brief";
          }, function () {
            briefField.hidden = false;
            briefField.select();
            if (briefStatus) briefStatus.textContent = "Selected — press Ctrl/Cmd+C";
          });
        } else {
          briefField.hidden = false;
          briefField.select();
          if (briefStatus) briefStatus.textContent = "Selected — press Ctrl/Cmd+C";
        }
      });
    }

    // Handoff bench tabs
    var tabBtns = Array.prototype.slice.call(document.querySelectorAll("[data-cs-tab]"));
    var tabPanels = Array.prototype.slice.call(document.querySelectorAll("[data-cs-panel]"));
    function selectTab(id) {
      tabBtns.forEach(function (b) {
        var active = b.getAttribute("data-cs-tab") === id;
        b.setAttribute("aria-pressed", String(active));
      });
      tabPanels.forEach(function (p) {
        p.hidden = p.getAttribute("data-cs-panel") !== id;
      });
    }
    tabBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        selectTab(b.getAttribute("data-cs-tab"));
      });
    });

    // CLI walkthrough switcher
    var cmdBtns = Array.prototype.slice.call(document.querySelectorAll("[data-cs-cmd]"));
    var cmdPanels = Array.prototype.slice.call(document.querySelectorAll("[data-cs-cmd-panel]"));
    function selectCmd(id) {
      cmdBtns.forEach(function (b) {
        var active = b.getAttribute("data-cs-cmd") === id;
        b.setAttribute("aria-pressed", String(active));
      });
      cmdPanels.forEach(function (p) {
        p.hidden = p.getAttribute("data-cs-cmd-panel") !== id;
      });
    }
    cmdBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        selectCmd(b.getAttribute("data-cs-cmd"));
      });
    });

    // Sync hero byte-loupe slider state with Handoff Bench tab when user drags across the handoff
    document.addEventListener("catena:identity-state", function (ev) {
      if (!ev || !ev.detail || ev.detail.slug !== "conspectus") return;
      var v = ev.detail.state;
      var activeNegative = tabBtns.some(function (b) {
        return b.getAttribute("data-cs-tab") === "negative" && b.getAttribute("aria-pressed") === "true";
      });
      if (!activeNegative) {
        selectTab(v < 50 ? "builder" : "reviewer");
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
