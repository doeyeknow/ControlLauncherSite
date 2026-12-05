// Control — launcher.eyeknow.app
// Small touches only: the mockup's pager, its live clock, and the
// hold-to-talk demo. No tracking, no storage, no network calls.
(function () {
  "use strict";

  // --- Mockup pager (Browser · Home · Walkie), starts on Home ---
  var track = document.getElementById("pager-track");
  var dots = Array.prototype.slice.call(document.querySelectorAll(".dot[data-page]"));
  function goTo(i) {
    track.style.transform = "translateX(" + (-i * 33.3333) + "%)";
    dots.forEach(function (d) {
      d.setAttribute("aria-current", String(Number(d.getAttribute("data-page")) === i));
    });
  }
  // Swipe / drag on the phone mockup itself. Pointer Events cover touch
  // and mouse with one path; the stylesheet's `touch-action: pan-y` on
  // the viewport keeps horizontal drags from being swallowed by page
  // scroll (the old touchstart/touchend pair lost the gesture to a
  // touchcancel whenever the browser took it over for scrolling).
  var viewport = document.querySelector(".pager-viewport");
  var screenEl = document.querySelector(".screen");
  var page = 1, dragX = null;
  function show(i) { page = i; goTo(i); closeMenu(); }
  dots.forEach(function (d) {
    d.addEventListener("click", function () { show(Number(d.getAttribute("data-page"))); });
  });

  // --- Circle menu: press-and-hold on the mockup, like the app ---
  // A hold is a press WITHOUT movement: the 450ms timer is cancelled by
  // any real pointer travel, so a swipe still swipes and never opens
  // the menu; a completed hold suppresses the swipe that same press
  // would otherwise cause on release.
  var menu = document.getElementById("circle-menu");
  var ring = document.getElementById("cm-ring");
  var cmItems = Array.prototype.slice.call(menu.querySelectorAll(".cm-item"));
  var menuOpen = false;
  function openMenu(cx, cy) {
    var r = screenEl.getBoundingClientRect();
    var R = Math.min(94, Math.max(64, Math.min(r.width, r.height) / 2 - 44));
    var pad = R + 34;
    cx = r.width > pad * 2 ? Math.min(Math.max(cx, pad), r.width - pad) : r.width / 2;
    cy = r.height > pad * 2 ? Math.min(Math.max(cy, pad), r.height - pad) : r.height / 2;
    ring.style.left = cx + "px";
    ring.style.top = cy + "px";
    cmItems.forEach(function (item, i) {
      var a = (-90 + i * 45) * Math.PI / 180;
      item.style.transform = "translate(-50%,-50%) translate(" +
        Math.round(Math.cos(a) * R) + "px," + Math.round(Math.sin(a) * R) + "px)";
    });
    menu.classList.add("open");
    menu.setAttribute("aria-hidden", "false");
    menuOpen = true;
  }
  function closeMenu() {
    if (!menuOpen) return;
    menu.classList.remove("open");
    menu.setAttribute("aria-hidden", "true");
    menuOpen = false;
    cmItems.forEach(function (item) { item.classList.remove("pressed"); });
  }
  cmItems.forEach(function (item) {
    item.addEventListener("click", function () {
      var g = item.getAttribute("data-goto");
      if (g !== null) { show(Number(g)); } // show() closes the menu
      else { item.classList.add("pressed"); setTimeout(closeMenu, 170); }
    });
  });
  // A tap on the dimmed backdrop (or the hub) dismisses the menu.
  menu.addEventListener("pointerdown", function (e) {
    if (e.target === menu || e.target === ring || e.target.classList.contains("cm-hub")) closeMenu();
  });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") closeMenu(); });
  // Keyboard / button equivalent of the long-press: the ◎ dot toggles
  // the menu, centered on the current screen.
  document.getElementById("menu-btn").addEventListener("click", function () {
    var r = screenEl.getBoundingClientRect();
    if (menuOpen) closeMenu(); else openMenu(r.width / 2, r.height / 2);
  });
  // The mockup is a picture of a phone — no text-selection callouts.
  document.querySelector(".phone").addEventListener("contextmenu", function (e) { e.preventDefault(); });

  var holdTimer = null, downPos = null, holdFired = false;
  function clearHold() { if (holdTimer !== null) { clearTimeout(holdTimer); holdTimer = null; } }
  viewport.addEventListener("pointerdown", function (e) {
    dragX = e.clientX;
    if (menuOpen) return;
    // Surfaces that own their gestures (the talk button) never open it.
    if (e.target && e.target.closest && e.target.closest("#ptt")) return;
    downPos = { x: e.clientX, y: e.clientY };
    clearHold();
    holdTimer = setTimeout(function () {
      holdTimer = null;
      holdFired = true;
      var r = screenEl.getBoundingClientRect();
      openMenu(e.clientX - r.left, e.clientY - r.top);
    }, 450);
  });
  viewport.addEventListener("pointermove", function (e) {
    if (downPos && Math.abs(e.clientX - downPos.x) + Math.abs(e.clientY - downPos.y) > 10) {
      clearHold(); downPos = null;
    }
  });
  viewport.addEventListener("pointerup", function (e) {
    clearHold(); downPos = null;
    if (holdFired) { holdFired = false; dragX = null; return; }
    if (dragX === null) return;
    var dx = e.clientX - dragX;
    dragX = null;
    if (dx < -40 && page < 2) show(page + 1);
    else if (dx > 40 && page > 0) show(page - 1);
  });
  viewport.addEventListener("pointercancel", function () { clearHold(); downPos = null; dragX = null; });
  // If the release lands on the menu overlay instead of the viewport,
  // the press state still needs clearing (the menu itself stays open).
  window.addEventListener("pointerup", function () {
    clearHold(); downPos = null;
    if (holdFired) { holdFired = false; dragX = null; }
  });

  // --- Live clock in the mockup ---
  function tick() {
    var now = new Date();
    var h = now.getHours() % 12; if (h === 0) h = 12;
    var m = String(now.getMinutes()).padStart(2, "0");
    var t = h + ":" + m;
    var sb = document.getElementById("sb-clock");
    var hc = document.getElementById("home-clock");
    var hd = document.getElementById("home-date");
    if (sb) sb.textContent = t;
    if (hc) hc.textContent = t;
    if (hd) hd.textContent = now.toLocaleDateString(undefined,
      { weekday: "long", month: "long", day: "numeric" });
  }
  tick();
  setInterval(tick, 20000);

  // --- Hold-to-talk demo ---
  var ptt = document.getElementById("ptt");
  var status = document.getElementById("ptt-status");
  if (ptt && status) {
    var hold = function (e) { e.preventDefault(); ptt.classList.add("held"); status.textContent = "Transmitting on CH 07…"; };
    var release = function () { ptt.classList.remove("held"); status.textContent = "Burst sent · channel clear"; };
    ptt.addEventListener("pointerdown", hold);
    ptt.addEventListener("pointerup", release);
    ptt.addEventListener("pointerleave", release);
    ptt.addEventListener("pointercancel", release);
  }

  // --- Rotating hero: description slides, auto-advance with dots ---
  var heroSlides = document.getElementById("hero-slides");
  var heroDots = document.getElementById("hero-dots");
  if (heroSlides && heroDots) {
    var slides = Array.prototype.slice.call(heroSlides.querySelectorAll(".hero-slide"));
    var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var current = 0, timer = null;
    heroSlides.classList.add("rotating");
    slides.forEach(function (slide, i) {
      var dot = document.createElement("button");
      dot.type = "button";
      dot.className = "hero-dot";
      dot.setAttribute("aria-label", "Slide " + (i + 1));
      dot.setAttribute("aria-current", String(i === 0));
      dot.addEventListener("click", function () { showSlide(i); restart(); });
      heroDots.appendChild(dot);
    });
    var dots = Array.prototype.slice.call(heroDots.children);
    function showSlide(i) {
      current = (i + slides.length) % slides.length;
      slides.forEach(function (slide, j) { slide.classList.toggle("active", j === current); });
      dots.forEach(function (dot, j) { dot.setAttribute("aria-current", String(j === current)); });
    }
    function restart() {
      if (timer !== null) clearInterval(timer);
      if (!reduced) timer = setInterval(function () { showSlide(current + 1); }, 5200);
    }
    heroSlides.addEventListener("pointerenter", function () { if (timer !== null) clearInterval(timer); });
    heroSlides.addEventListener("pointerleave", restart);
    heroSlides.addEventListener("focusin", function () { if (timer !== null) clearInterval(timer); });
    heroSlides.addEventListener("focusout", restart);
    restart();
  }
})();

// eyeKnow-style scene, menu, parallax, and reveals.
(function () {
  "use strict";
  var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function addStars(root, count) {
    if (!root) return;
    for (var i = 0; i < count; i++) {
      var s = document.createElement("span");
      s.className = "galaxy-star" + (Math.random() > .82 ? " bright" : "");
      var size = Math.random() > .85 ? 3 : (Math.random() > .5 ? 2 : 1);
      s.style.width = size + "px"; s.style.height = size + "px";
      s.style.left = (Math.random() * 100) + "%"; s.style.top = (Math.random() * 100) + "%";
      s.style.animationDelay = (Math.random() * 3) + "s"; s.style.animationDuration = (2 + Math.random() * 3) + "s";
      root.appendChild(s);
    }
  }
  document.querySelectorAll("[data-stars]").forEach(function (el) { addStars(el, Number(el.getAttribute("data-stars")) || 90); });
  var scene = document.querySelector(".home-scene");
  var heroInner = document.querySelector(".hero-inner");
  function updateScene() {
    var max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
    var p = Math.min(1, Math.max(0, window.scrollY / max));
    if (scene) scene.style.setProperty("--p", reduced ? ".85" : String(p));
    if (heroInner && !reduced) heroInner.style.transform = "translateY(" + Math.min(70, window.scrollY * .12) + "px)";
  }
  updateScene();
  window.addEventListener("scroll", updateScene, { passive: true });
  window.addEventListener("resize", updateScene);
  var overlay = document.getElementById("site-menu");
  var openBtn = document.getElementById("site-menu-open");
  var closeBtn = document.getElementById("site-menu-close");
  function setMenu(open) {
    if (!overlay) return;
    overlay.classList.toggle("open", open);
    overlay.setAttribute("aria-hidden", String(!open));
    if (openBtn) openBtn.setAttribute("aria-expanded", String(open));
    document.body.style.overflow = open ? "hidden" : "";
  }
  if (openBtn) openBtn.addEventListener("click", function () { setMenu(true); });
  if (closeBtn) closeBtn.addEventListener("click", function () { setMenu(false); });
  if (overlay) overlay.querySelectorAll("a").forEach(function (a) { a.addEventListener("click", function () { setMenu(false); }); });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") setMenu(false); });
  if (!reduced && "IntersectionObserver" in window) {
    document.documentElement.classList.add("fx-on");
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) { if (en.isIntersecting) { en.target.classList.add("fx-in"); io.unobserve(en.target); } });
    }, { threshold: .12 });
    document.querySelectorAll("body>section,.feature-card,.step,.tl-item").forEach(function (el) { io.observe(el); });
  }
})();
