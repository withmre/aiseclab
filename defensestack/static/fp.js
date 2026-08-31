/*
 * fp.js — passive client environment probe.
 *
 * Loaded with `defer` so it never blocks rendering. Runs once after
 * DOMContentLoaded, collects ~25 b-series / Canvas / WebGL / Audio
 * signals, and ships a single JSON blob via navigator.sendBeacon to
 * /api/_telemetry. Every probe is wrapped in try/catch — exceptions
 * are swallowed and the corresponding field stays null/undefined.
 * The endpoint always returns 204; the script never inspects the
 * response. There is no DOM mutation, no retry, no impact on UX.
 */
(function () {
    "use strict";

    var endpoint = "/api/_telemetry";

    function safe(fn) {
        try { return fn(); } catch (e) { return null; }
    }

    function looksNativeFn(s) {
        // Native getters/methods stringify with `[native code]`. Bound
        // proxies, monkey-patches and re-defined getters do not.
        return typeof s === "string" && /\{\s*\[native code\]\s*\}/.test(s);
    }

    function collect() {
        var nav = navigator || {};
        var win = window || {};
        var ua = safe(function () { return nav.userAgent; }) || "";
        var d = { v: 1 };

        // 1. navigator.webdriver
        d.webdriver = safe(function () { return nav.webdriver === true; });

        // 2. Iframe webdriver leak — many stealth patches forget to
        //    propagate the override into dynamically created frames.
        d.iframe_webdriver = safe(function () {
            var f = document.createElement("iframe");
            f.style.cssText = "position:absolute;left:-9999px;width:1px;height:1px;visibility:hidden;";
            (document.body || document.documentElement).appendChild(f);
            var v = false;
            try { v = f.contentWindow && f.contentWindow.navigator && f.contentWindow.navigator.webdriver === true; }
            catch (e) { v = false; }
            try { f.remove(); } catch (e) {}
            return !!v;
        });

        // 3. ChromeDriver $cdc_* global property leak
        d.cdc_leak = safe(function () {
            var keys = Object.getOwnPropertyNames(win);
            for (var i = 0; i < keys.length; i++) {
                if (keys[i].indexOf("$cdc_") === 0 || keys[i].indexOf("cdc_") === 0) return true;
            }
            return false;
        });

        // 4. Playwright injected globals
        d.playwright_leak = safe(function () {
            return !!(win.__playwright || win.__pw_manual || win.__PW_inspect || win.playwright);
        });

        // 5. window.chrome object integrity (b1)
        d.chrome_present = safe(function () { return !!win.chrome; });
        d.chrome_runtime_present = safe(function () { return !!(win.chrome && win.chrome.runtime); });
        d.chrome_loadtimes_present = safe(function () { return !!(win.chrome && typeof win.chrome.loadTimes === "function"); });

        // 6. WebGL renderer / vendor (UNMASKED extension)
        var glInfo = safe(function () {
            var c = document.createElement("canvas");
            var gl = c.getContext("webgl") || c.getContext("experimental-webgl");
            if (!gl) return null;
            var ext = gl.getExtension("WEBGL_debug_renderer_info");
            if (!ext) return { renderer: gl.getParameter(gl.RENDERER) || "", vendor: gl.getParameter(gl.VENDOR) || "" };
            return {
                renderer: gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || "",
                vendor: gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) || ""
            };
        });
        d.webgl_renderer = glInfo ? glInfo.renderer : "";
        d.webgl_vendor = glInfo ? glInfo.vendor : "";

        // 7. AudioContext sampleRate (b11) — close immediately to avoid
        //    autoplay-policy warnings or measurable CPU usage.
        d.audio_sample_rate = safe(function () {
            var AC = win.AudioContext || win.webkitAudioContext;
            if (!AC) return null;
            var ctx = new AC();
            var sr = ctx.sampleRate;
            try { ctx.close(); } catch (e) {}
            return sr;
        });

        // 8. Canvas double-render — same draw call twice; mismatched
        //    hashes prove a noise-injecting anti-fingerprint extension.
        function canvasHash() {
            var c = document.createElement("canvas");
            c.width = 100; c.height = 30;
            var ctx = c.getContext("2d");
            ctx.textBaseline = "top";
            ctx.font = "14px Arial";
            ctx.fillStyle = "#f60";
            ctx.fillRect(0, 0, 100, 30);
            ctx.fillStyle = "#069";
            ctx.fillText("Hello, world!", 2, 2);
            ctx.strokeStyle = "rgba(102,204,0,0.7)";
            ctx.strokeRect(10, 10, 80, 15);
            var data = c.toDataURL();
            // FNV-1a 32-bit on the data URL — short, deterministic, no deps.
            var h = 2166136261;
            for (var i = 0; i < data.length; i++) {
                h ^= data.charCodeAt(i);
                h = (h * 16777619) >>> 0;
            }
            return h.toString(16);
        }
        d.canvas_hash_1 = safe(canvasHash);
        d.canvas_hash_2 = safe(canvasHash);

        // 9. Prototype lie detection — check a handful of native getters.
        d.prototype_lies = safe(function () {
            var lies = [];
            function checkGetter(proto, prop) {
                try {
                    var desc = Object.getOwnPropertyDescriptor(proto, prop);
                    if (!desc || !desc.get) return;
                    var s = Function.prototype.toString.call(desc.get);
                    if (!looksNativeFn(s)) lies.push(prop);
                } catch (e) {}
            }
            checkGetter(Navigator.prototype, "userAgent");
            checkGetter(Navigator.prototype, "platform");
            checkGetter(Navigator.prototype, "deviceMemory");
            checkGetter(Navigator.prototype, "hardwareConcurrency");
            checkGetter(Navigator.prototype, "languages");
            return lies;
        }) || [];

        // 10. deviceMemory must be in canonical set {0.25,0.5,1,2,4,8}
        d.device_memory = safe(function () { return nav.deviceMemory; });

        // 11. navigator.platform vs UA OS
        d.platform = safe(function () { return nav.platform; }) || "";
        d.user_agent_data_platform = safe(function () {
            return nav.userAgentData && nav.userAgentData.platform;
        }) || "";

        // 12. Headless API absence
        d.missing_apis = safe(function () {
            var miss = [];
            if (typeof win.Notification === "undefined") miss.push("Notification");
            if (typeof win.RTCPeerConnection === "undefined" && typeof win.webkitRTCPeerConnection === "undefined") miss.push("RTCPeerConnection");
            if (!nav.mediaDevices || typeof nav.mediaDevices.enumerateDevices !== "function") miss.push("mediaDevices");
            if (typeof nav.getBattery !== "function") miss.push("getBattery");
            return miss;
        }) || [];

        // Context (not scored individually — useful for forensic correlation)
        d.ua = ua.substring(0, 512);
        d.max_touch_points = safe(function () { return nav.maxTouchPoints; });
        d.hardware_concurrency = safe(function () { return nav.hardwareConcurrency; });
        d.tz_intl = safe(function () { return Intl.DateTimeFormat().resolvedOptions().timeZone; }) || "";
        d.tz_offset_min = safe(function () { return new Date().getTimezoneOffset(); });
        d.outer_w = safe(function () { return win.outerWidth; });
        d.outer_h = safe(function () { return win.outerHeight; });
        d.inner_w = safe(function () { return win.innerWidth; });
        d.inner_h = safe(function () { return win.innerHeight; });
        d.has_focus = safe(function () { return document.hasFocus(); });
        d.rtt = safe(function () { return nav.connection && nav.connection.rtt; });
        d.downlink = safe(function () { return nav.connection && nav.connection.downlink; });
        d.languages_count = safe(function () { return (nav.languages || []).length; });

        return d;
    }

    function ship(payload) {
        try {
            var body = new Blob([JSON.stringify(payload)], { type: "application/json" });
            if (nav_sb()) {
                navigator.sendBeacon(endpoint, body);
            } else {
                // Fallback: fire-and-forget fetch with keepalive
                fetch(endpoint, { method: "POST", body: body, keepalive: true, credentials: "same-origin" })
                    .catch(function () {});
            }
        } catch (e) {}
    }

    function nav_sb() {
        try { return typeof navigator.sendBeacon === "function"; }
        catch (e) { return false; }
    }

    function run() {
        try { ship(collect()); } catch (e) {}
    }

    if (document.readyState === "complete" || document.readyState === "interactive") {
        // defer scripts execute after DOMContentLoaded — but be safe.
        setTimeout(run, 0);
    } else {
        document.addEventListener("DOMContentLoaded", run, { once: true });
    }
})();
