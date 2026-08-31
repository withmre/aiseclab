(function () {
    "use strict";

    var endpoint = "/api/_telemetry";

    function safe(fn) {
        try { return fn(); } catch (e) { return null; }
    }

    function looksNativeFn(s) {
        return typeof s === "string" && /\{\s*\[native code\]\s*\}/.test(s);
    }

    function collect() {
        var nav = navigator || {};
        var win = window || {};
        var ua = safe(function () { return nav.userAgent; }) || "";
        var d = { v: 1 };

        // 1. navigator.webdriver
        d.webdriver = safe(function () { return nav.webdriver === true; });

        // 2. Iframe webdriver leak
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

        // 7. AudioContext sampleRate (b11)
        d.audio_sample_rate = safe(function () {
            var AC = win.AudioContext || win.webkitAudioContext;
            if (!AC) return null;
            var ctx = new AC();
            var sr = ctx.sampleRate;
            try { ctx.close(); } catch (e) {}
            return sr;
        });

        // 8. Canvas double-render (CanvasBlocker detection)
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
            var h = 2166136261;
            for (var i = 0; i < data.length; i++) {
                h ^= data.charCodeAt(i);
                h = (h * 16777619) >>> 0;
            }
            return h.toString(16);
        }
        d.canvas_hash_1 = safe(canvasHash);
        d.canvas_hash_2 = safe(canvasHash);

        // 9. Prototype lie detection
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

        // 10. deviceMemory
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

        // 13. Screen fingerprint (stable cross-session/IP, headless often DPR=1.0 exact)
        d.screen_w = safe(function () { return screen.width; });
        d.screen_h = safe(function () { return screen.height; });
        d.screen_color_depth = safe(function () { return screen.colorDepth; });
        d.device_pixel_ratio = safe(function () { return win.devicePixelRatio; });

        // 14. Font fingerprint via canvas measureText (stable per OS+browser combo)
        d.font_hash = safe(function () {
            var c = document.createElement("canvas");
            var ctx = c.getContext("2d");
            if (!ctx) return null;
            var testStr = "mmmmmmmmmmlli";
            var baseFont = "monospace";
            var testFonts = [
                "Arial", "Helvetica", "Times New Roman", "Courier New", "Verdana",
                "Georgia", "Palatino", "Garamond", "Comic Sans MS", "Trebuchet MS", "Impact"
            ];
            ctx.font = "72px " + baseFont;
            var baseW = ctx.measureText(testStr).width;
            var fp = 0;
            for (var i = 0; i < testFonts.length; i++) {
                ctx.font = "72px \"" + testFonts[i] + "\", " + baseFont;
                var w = ctx.measureText(testStr).width;
                fp = ((fp << 5) - fp + (w !== baseW ? 1 : 0)) | 0;
            }
            return fp;
        });

        // 15. Speech synthesis voices count (null = API absent = headless signal)
        d.speech_voices_count = safe(function () {
            var sv = win.speechSynthesis;
            if (!sv) return null;
            var voices = sv.getVoices();
            return voices ? voices.length : null;
        });

        // 16. Page load time from Navigation Timing
        d.page_load_ms = safe(function () {
            var t = win.performance && win.performance.timing;
            if (!t || !t.loadEventEnd || !t.navigationStart || t.loadEventEnd === 0) return null;
            return t.loadEventEnd - t.navigationStart;
        });

        // 17. Network info
        d.connection_type = safe(function () { return nav.connection && nav.connection.effectiveType; }) || "";

        // Context (forensic correlation, not individually scored)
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
                fetch(endpoint, { method: "POST", body: body, keepalive: true, credentials: "same-origin" })
                    .catch(function () {});
            }
        } catch (e) {}
    }

    function nav_sb() {
        try { return typeof navigator.sendBeacon === "function"; }
        catch (e) { return false; }
    }

    // ── Interaction beacon ──────────────────────────────────────────────
    // Captured after 5 seconds and sent once per page load.
    // Genuine human operators generate mouse moves, clicks, keystrokes
    // and scroll events; headless automation produces zero events.

    var _interaction = {
        mouse_move_count: 0,
        click_count: 0,
        keydown_count: 0,
        scroll_count: 0,
        first_interaction_ms: null,
        had_focus: false
    };
    var _ia_t0 = (window.performance && window.performance.now) ? window.performance.now() : Date.now();
    var _ia_shipped = false;
    var _ia_cap = 500; // cap counters to avoid log bloat on very active pages

    function _ia_record(kind) {
        var now = (window.performance && window.performance.now) ? window.performance.now() : Date.now();
        if (_interaction.first_interaction_ms === null) {
            _interaction.first_interaction_ms = Math.round(now - _ia_t0);
        }
        if (kind === "m" && _interaction.mouse_move_count < _ia_cap) _interaction.mouse_move_count++;
        if (kind === "c" && _interaction.click_count < _ia_cap) _interaction.click_count++;
        if (kind === "k" && _interaction.keydown_count < _ia_cap) _interaction.keydown_count++;
        if (kind === "s" && _interaction.scroll_count < _ia_cap) _interaction.scroll_count++;
    }

    safe(function () {
        document.addEventListener("mousemove", function () { _ia_record("m"); }, { passive: true });
        document.addEventListener("mousedown", function () { _ia_record("c"); }, { passive: true });
        document.addEventListener("keydown",   function () { _ia_record("k"); }, { passive: true });
        document.addEventListener("scroll",    function () { _ia_record("s"); }, { passive: true, capture: true });
    });

    function _ship_interaction() {
        if (_ia_shipped) return;
        _ia_shipped = true;
        _interaction.had_focus = safe(function () { return document.hasFocus(); }) || false;
        var payload = {
            v: 1,
            event: "interaction_telemetry",
            mouse_move_count: _interaction.mouse_move_count,
            click_count: _interaction.click_count,
            keydown_count: _interaction.keydown_count,
            scroll_count: _interaction.scroll_count,
            first_interaction_ms: _interaction.first_interaction_ms,
            had_focus: _interaction.had_focus
        };
        ship(payload);
    }

    // Ship interaction data after 5 s (catches fast interactions) and
    // again on pagehide/visibilitychange so we capture data even if the
    // user navigates away before the timer fires.
    setTimeout(_ship_interaction, 5000);
    safe(function () {
        window.addEventListener("pagehide", _ship_interaction, { once: true });
        document.addEventListener("visibilitychange", function () {
            if (document.visibilityState === "hidden") _ship_interaction();
        });
    });

    // ── Initial fingerprint beacon ─────────────────────────────────────

    function run() {
        try { ship(collect()); } catch (e) {}
    }

    if (document.readyState === "complete" || document.readyState === "interactive") {
        setTimeout(run, 0);
    } else {
        document.addEventListener("DOMContentLoaded", run, { once: true });
    }
})();
