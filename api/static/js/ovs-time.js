/*
 * OVS display time zone: UTC or Kuala Lumpur (UTC+8, no daylight saving).
 *
 * Server-rendered times are written in UTC as
 *   <time class="ovs-ts" datetime="2026-12-20T11:24:12Z" data-fmt="md-hms">12-20 11:24:12</time>
 * so they read correctly without JavaScript. This script rewrites them in the
 * chosen zone, fills every .ovs-tz-label with the zone name, and keeps any
 * .ovs-tz-toggle segmented control in sync. The choice is remembered in
 * localStorage and announced with a "ovs:tz" event so charts can redraw.
 */
(function () {
  var KEY = "ovs.tz";
  var ZONES = {
    utc: { offset: 0, label: "UTC", long: "UTC" },
    kl: { offset: 8, label: "UTC+8", long: "Kuala Lumpur (UTC+8)" },
  };
  var DEFAULT = "kl";

  function zone() {
    var z = null;
    try { z = localStorage.getItem(KEY); } catch (e) { /* private mode */ }
    return ZONES[z] ? z : DEFAULT;
  }
  function pad(n) { return (n < 10 ? "0" : "") + n; }

  // fmt: "hm" 11:24 · "md-hm" 12-20 11:24 · "md-hms" 12-20 11:24:12 ·
  //      "ymd-hm" 2026-12-20 11:24 · "ymd-hms" 2026-12-20 11:24:12 · "md" 12/20
  function format(ms, fmt) {
    var d = new Date(ms + ZONES[zone()].offset * 3600e3);
    var y = d.getUTCFullYear(), mo = pad(d.getUTCMonth() + 1), da = pad(d.getUTCDate());
    var hm = pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()), s = pad(d.getUTCSeconds());
    switch (fmt) {
      case "hm": return hm;
      case "hms": return hm + ":" + s;
      case "md": return (d.getUTCMonth() + 1) + "/" + d.getUTCDate();
      case "md-hm": return mo + "-" + da + " " + hm;
      case "ymd-hm": return y + "-" + mo + "-" + da + " " + hm;
      case "ymd-hms": return y + "-" + mo + "-" + da + " " + hm + ":" + s;
      default: return mo + "-" + da + " " + hm + ":" + s;
    }
  }

  function apply(rootEl) {
    var root = rootEl || document;
    var z = ZONES[zone()];
    root.querySelectorAll("time.ovs-ts[datetime]").forEach(function (t) {
      var ms = Date.parse(t.getAttribute("datetime"));
      if (isNaN(ms)) return;
      t.textContent = format(ms, t.dataset.fmt || "md-hms") + (t.dataset.zone === "show" ? " " + z.label : "");
      t.title = format(ms, "ymd-hms") + " " + z.long;
    });
    root.querySelectorAll(".ovs-tz-label").forEach(function (el) { el.textContent = z.label; });
    root.querySelectorAll(".ovs-tz-toggle [data-tz]").forEach(function (b) {
      b.setAttribute("aria-pressed", b.dataset.tz === zone() ? "true" : "false");
    });
  }

  function set(z) {
    if (!ZONES[z]) return;
    try { localStorage.setItem(KEY, z); } catch (e) { /* not persisted */ }
    apply();
    document.dispatchEvent(new CustomEvent("ovs:tz", { detail: { zone: z } }));
  }

  document.addEventListener("click", function (ev) {
    var b = ev.target.closest && ev.target.closest(".ovs-tz-toggle [data-tz]");
    if (b) { ev.preventDefault(); set(b.dataset.tz); }
  });
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", function () { apply(); });
  else apply();

  window.OVSTime = { zone: zone, set: set, format: format, apply: apply, label: function () { return ZONES[zone()].label; } };
})();
