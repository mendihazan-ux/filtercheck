"use strict";

(function () {
  var API = (window.FILTERCHECK_API || "").replace(/\/+$/, "");

  var form = document.getElementById("form");
  var domainInput = document.getElementById("domain");
  var providerSelect = document.getElementById("provider");
  var submitBtn = document.getElementById("submit");
  var errorEl = document.getElementById("error");
  var noticeEl = document.getElementById("notice");
  var resultEl = document.getElementById("result");
  var titleEl = document.getElementById("result-title");
  var detailsEl = document.getElementById("result-details");
  var noteEl = document.getElementById("result-note");

  if (!API) {
    noticeEl.hidden = false;
    noticeEl.textContent =
      "השרת עדיין לא מחובר, ולכן האתר לא מציג תוצאות. זו גרסת פיתוח: הטופס בודק רק שהכתובת תקינה.";
  }

  // Mirrors the rules of the local tool: domain names only. The server
  // validates again; this only saves a round trip.
  function parseDomain(raw) {
    var s = String(raw || "").trim();
    if (!s) return { error: "הזינו כתובת אתר." };
    if (s.length > 2048) return { error: "הכתובת ארוכה מדי." };
    if (s.indexOf("://") === -1) s = "https://" + s;
    var u;
    try { u = new URL(s); } catch (e) { return { error: "הכתובת אינה תקינה." }; }
    if (u.protocol !== "http:" && u.protocol !== "https:") return { error: "נתמכות רק כתובות http ו-https." };
    if (u.username || u.password) return { error: "כתובת עם שם משתמש וסיסמה אינה נתמכת." };
    if (u.port && u.port !== "80" && u.port !== "443") return { error: "נתמכים רק פורטים 80 ו-443." };
    var host = u.hostname.toLowerCase().replace(/\.$/, "");
    if (/^[0-9.]+$/.test(host) || host.indexOf(":") !== -1 || host.charAt(0) === "[") {
      return { error: "יש להזין שם דומיין ולא כתובת IP." };
    }
    if (host.indexOf(".") === -1 || /\.(local|localhost|internal|lan|home|corp|intranet|localdomain|arpa)$/.test(host)) {
      return { error: "שם הדומיין אינו תקין." };
    }
    if (!/^[a-z0-9.-]+$/.test(host) || /(^|\.)-|-(\.|$)|\.\./.test(host)) {
      return { error: "שם הדומיין אינו תקין (דומיינים לא לטיניים: יש להזין בצורת xn--)." };
    }
    return { host: host };
  }

  var VERDICTS = {
    reachable: "נפתח בבדיקה האחרונה",
    blocked_matched: "נחסם (זוהה דף חסימה של הספק)",
    blocked_suspected: "חשד לחסימה",
    inconclusive: "לא חד-משמעי",
    none: "אין עדיין בדיקה לכתובת הזו",
    pending: "הבדיקה נשלחה וממתינה לתחנה"
  };
  var LEVELS = {
    verified: "הספק של התחנה אומת טכנית",
    declared: "הספק הוצהר על ידי המתנדב ולא אומת",
    unknown: "לא ידוע"
  };
  var CONFIDENCE = { high: "גבוהה", medium: "בינונית", low: "נמוכה" };

  function showError(msg) {
    errorEl.hidden = !msg;
    errorEl.textContent = msg || "";
  }

  function addRow(label, value) {
    var dt = document.createElement("dt");
    dt.textContent = label;
    var dd = document.createElement("dd");
    dd.textContent = value;
    detailsEl.appendChild(dt);
    detailsEl.appendChild(dd);
  }

  function formatTime(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return "לא ידוע";
    return d.toLocaleString("he-IL", { dateStyle: "medium", timeStyle: "short" });
  }

  // Renders the API answer. Everything goes through textContent: nothing
  // received from the server is ever interpreted as HTML.
  function render(domain, r) {
    resultEl.hidden = false;
    detailsEl.textContent = "";
    var status = r && r.status ? r.status : "none";

    if (status === "none" || status === "pending") {
      titleEl.textContent = VERDICTS[status];
      addRow("דומיין", domain);
      noteEl.textContent = status === "pending"
        ? "בדרך כלל התוצאה מגיעה תוך דקות. אפשר לחזור לכאן ולבדוק שוב."
        : "אפשר לבקש בדיקה חדשה.";
      return;
    }

    titleEl.textContent = VERDICTS[r.verdict] || VERDICTS.inconclusive;
    addRow("דומיין", domain);
    addRow("מועד הבדיקה האחרונה", formatTime(r.checkedAt));
    if (r.stations && typeof r.stations.total === "number") {
      addRow("תחנות שבדקו", r.stations.agreeing + " מתוך " + r.stations.total + " הסכימו על התוצאה");
    }
    addRow("רמת ודאות", CONFIDENCE[r.confidence] || "נמוכה");
    addRow("זיהוי הספק", LEVELS[r.level] || LEVELS.unknown);
    noteEl.textContent = r.stale
      ? "זו תוצאה ישנה. אפשר לבקש בדיקה חדשה."
      : "התוצאה משקפת מה קרה בתחנה אחת או כמה, ולא בהכרח אצל כל משתמשי הספק.";
  }

  function request(path, options) {
    return fetch(API + path, options).then(function (res) {
      if (!res.ok) throw new Error("http " + res.status);
      return res.json();
    });
  }

  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    showError("");
    resultEl.hidden = true;

    var parsed = parseDomain(domainInput.value);
    if (parsed.error) return showError(parsed.error);
    if (!providerSelect.value) return showError("בחרו ספק סינון.");
    if (!API) return showError("השרת עדיין לא מחובר. הכתובת תקינה: " + parsed.host);

    var provider = providerSelect.value;
    submitBtn.disabled = true;
    var query = "?domain=" + encodeURIComponent(parsed.host) + "&provider=" + encodeURIComponent(provider);

    request("/api/result" + query)
      .then(function (r) {
        render(parsed.host, r);
        if (r.status === "none" || r.stale) {
          return request("/api/check", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ domain: parsed.host, provider: provider })
          }).then(function (q) {
            if (r.status === "none") render(parsed.host, q);
          });
        }
      })
      .catch(function () { showError("לא הצלחנו להתחבר לשרת. נסו שוב מאוחר יותר."); })
      .then(function () { submitBtn.disabled = false; });
  });
})();
