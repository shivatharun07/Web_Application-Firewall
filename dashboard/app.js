const API = "http://127.0.0.1:8080";

const IP_REGEX = /^(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)(\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)){3}$/;
const CC_REGEX  = /^[A-Za-z]{2}$/;

// ISO 3166-1 alpha-2 display names (common subset)
const COUNTRY_NAMES = {
    AF:"Afghanistan",  AL:"Albania",      DZ:"Algeria",      AD:"Andorra",
    AO:"Angola",       AR:"Argentina",    AM:"Armenia",      AU:"Australia",
    AT:"Austria",      AZ:"Azerbaijan",   BH:"Bahrain",      BD:"Bangladesh",
    BY:"Belarus",      BE:"Belgium",      BZ:"Belize",       BJ:"Benin",
    BT:"Bhutan",       BO:"Bolivia",      BA:"Bosnia",       BW:"Botswana",
    BR:"Brazil",       BN:"Brunei",       BG:"Bulgaria",     BF:"Burkina Faso",
    BI:"Burundi",      CV:"Cabo Verde",   KH:"Cambodia",     CM:"Cameroon",
    CA:"Canada",       CF:"C. African R.",TD:"Chad",         CL:"Chile",
    CN:"China",        CO:"Colombia",     KM:"Comoros",      CG:"Congo",
    CR:"Costa Rica",   HR:"Croatia",      CU:"Cuba",         CY:"Cyprus",
    CZ:"Czech Rep.",   DK:"Denmark",      DJ:"Djibouti",     DO:"Dominican Rep.",
    EC:"Ecuador",      EG:"Egypt",        SV:"El Salvador",  GQ:"Eq. Guinea",
    ER:"Eritrea",      EE:"Estonia",      SZ:"Eswatini",     ET:"Ethiopia",
    FJ:"Fiji",         FI:"Finland",      FR:"France",       GA:"Gabon",
    GM:"Gambia",       GE:"Georgia",      DE:"Germany",      GH:"Ghana",
    GR:"Greece",       GT:"Guatemala",    GN:"Guinea",       GW:"Guinea-Bissau",
    GY:"Guyana",       HT:"Haiti",        HN:"Honduras",     HU:"Hungary",
    IS:"Iceland",      IN:"India",        ID:"Indonesia",    IR:"Iran",
    IQ:"Iraq",         IE:"Ireland",      IL:"Israel",       IT:"Italy",
    JM:"Jamaica",      JP:"Japan",        JO:"Jordan",       KZ:"Kazakhstan",
    KE:"Kenya",        KP:"North Korea",  KR:"South Korea",  KW:"Kuwait",
    KG:"Kyrgyzstan",   LA:"Laos",         LV:"Latvia",       LB:"Lebanon",
    LS:"Lesotho",      LR:"Liberia",      LY:"Libya",        LI:"Liechtenstein",
    LT:"Lithuania",    LU:"Luxembourg",   MG:"Madagascar",   MW:"Malawi",
    MY:"Malaysia",     MV:"Maldives",     ML:"Mali",         MT:"Malta",
    MR:"Mauritania",   MU:"Mauritius",    MX:"Mexico",       MD:"Moldova",
    MC:"Monaco",       MN:"Mongolia",     ME:"Montenegro",   MA:"Morocco",
    MZ:"Mozambique",   MM:"Myanmar",      NA:"Namibia",      NP:"Nepal",
    NL:"Netherlands",  NZ:"New Zealand",  NI:"Nicaragua",    NE:"Niger",
    NG:"Nigeria",      MK:"North Macedonia", NO:"Norway",    OM:"Oman",
    PK:"Pakistan",     PA:"Panama",       PG:"Papua N.G.",   PY:"Paraguay",
    PE:"Peru",         PH:"Philippines",  PL:"Poland",       PT:"Portugal",
    QA:"Qatar",        RO:"Romania",      RU:"Russia",       RW:"Rwanda",
    SA:"Saudi Arabia", SN:"Senegal",      RS:"Serbia",       SL:"Sierra Leone",
    SG:"Singapore",    SK:"Slovakia",     SI:"Slovenia",     SO:"Somalia",
    ZA:"South Africa", SS:"South Sudan",  ES:"Spain",        LK:"Sri Lanka",
    SD:"Sudan",        SR:"Suriname",     SE:"Sweden",       CH:"Switzerland",
    SY:"Syria",        TW:"Taiwan",       TJ:"Tajikistan",   TZ:"Tanzania",
    TH:"Thailand",     TL:"Timor-Leste",  TG:"Togo",         TT:"Trinidad",
    TN:"Tunisia",      TR:"Turkey",       TM:"Turkmenistan", UG:"Uganda",
    UA:"Ukraine",      AE:"UAE",          GB:"United Kingdom", US:"United States",
    UY:"Uruguay",      UZ:"Uzbekistan",   VE:"Venezuela",    VN:"Vietnam",
    YE:"Yemen",        ZM:"Zambia",       ZW:"Zimbabwe"
};

let pieChart   = null;
let barChart   = null;
let geoChart   = null;
let botChart   = null;
let ssrfChart  = null;
let jwtChart   = null;
let apikeyChart = null;
let xxeChart    = null;

// ── Utilities ─────────────────────────────────────────────────────────────────

function showMessage(text, type = "success") {
    const el = document.getElementById("wafMessage");
    el.textContent = text;
    el.className = `waf-message ${type}`;
    clearTimeout(el._hideTimer);
    el._hideTimer = setTimeout(() => {
        el.className = "waf-message hidden";
    }, 3500);
}

function isValidIP(ip)          { return IP_REGEX.test(ip.trim()); }
function isValidCC(code)        { return CC_REGEX.test(code.trim()); }
function countryName(code)      { return COUNTRY_NAMES[code.toUpperCase()] || code; }

// ── Status ─────────────────────────────────────────────────────────────────────

async function loadStatus() {
    const response = await fetch(`${API}/waf/status`);
    const data = await response.json();

    document.getElementById("wafStatus").innerText = data.status;
    document.getElementById("redisStatus").innerText =
        data.redis_connected ? "Connected" : "Disconnected";
}

// ── Stats ──────────────────────────────────────────────────────────────────────

async function loadStats() {
    const response = await fetch(`${API}/waf/stats`);
    const data = await response.json();

    document.getElementById("totalAttacks").innerText =
        data.stats.total_attacks || 0;
    document.getElementById("sqlCount").innerText =
        data.stats["SQL Injection"] || 0;
    document.getElementById("blockedBotsCount").innerText =
        data.stats["Bot Detection"] || 0;
    document.getElementById("blockedSsrfCount").innerText =
        data.stats["SSRF Detection"] || 0;
    document.getElementById("blockedJwtCount").innerText =
        data.stats["JWT Security"] || 0;
    document.getElementById("blockedApiKeyCount").innerText =
        data.stats["API Key Detection"] || 0;
    document.getElementById("blockedXxeCount").innerText =
        data.stats["XXE Detection"] || 0;
}

// ── Attack Table ───────────────────────────────────────────────────────────────

async function loadAttacks() {
    const response = await fetch(`${API}/waf/attacks`);
    const data = await response.json();

    const tbody = document.querySelector("#attackTable tbody");
    tbody.innerHTML = "";

    data.attacks.forEach(attack => {
        let severity = "LOW";
        if (
            attack.attack_type === "SQL Injection" ||
            attack.attack_type === "Path Traversal" ||
            attack.attack_type === "Command Injection" ||
            attack.attack_type === "Geo-IP Filter"
        ) {
            severity = "HIGH";
        } else if (attack.attack_type === "Cross-Site Scripting") {
            severity = "MEDIUM";
        }

        const tr = document.createElement("tr");
        tr.innerHTML = `
            <td>${attack.id}</td>
            <td>${attack.attack_type}</td>
            <td>${attack.client_ip}</td>
            <td>${attack.method}</td>
            <td>${attack.detector}</td>
            <td><span class="severity ${severity.toLowerCase()}">${severity}</span></td>
            <td>${attack.timestamp}</td>
        `;
        tbody.appendChild(tr);
    });
}

// ── Charts ─────────────────────────────────────────────────────────────────────

async function loadCharts() {
    const response = await fetch(`${API}/waf/stats`);
    const data = await response.json();

    const stats  = data.stats;
    const labels = [];
    const values = [];

    Object.keys(stats).forEach(key => {
        if (key !== "total_attacks" && key !== "Blocked IP") {
            labels.push(key);
            values.push(stats[key]);
        }
    });

    if (pieChart) pieChart.destroy();
    if (barChart) barChart.destroy();

    pieChart = new Chart(document.getElementById("attackPieChart"), {
        type: "pie",
        data: { labels, datasets: [{ data: values }] }
    });

    barChart = new Chart(document.getElementById("attackBarChart"), {
        type: "bar",
        data: {
            labels,
            datasets: [{ label: "Attack Count", data: values }]
        }
    });
}

// ── Geo Chart ─────────────────────────────────────────────────────────────────

async function loadGeoChart() {
    const response = await fetch(`${API}/waf/countries`);
    const data     = await response.json();

    const codes  = data.countries || [];
    const labels = codes.map(c => `${c} – ${countryName(c)}`);
    const values = codes.map(() => 1);          // 1 bar per blocked country

    if (geoChart) geoChart.destroy();

    if (codes.length === 0) {
        geoChart = null;
        return;
    }

    geoChart = new Chart(document.getElementById("geoBarChart"), {
        type: "bar",
        data: {
            labels,
            datasets: [{
                label: "Blocked Countries",
                data: values,
                backgroundColor: "rgba(231, 76, 60, 0.75)"
            }]
        },
        options: {
            indexAxis: "y",
            plugins: { legend: { display: false } },
            scales: {
                x: { display: false },
                y: { ticks: { font: { size: 12 } } }
            }
        }
    });
}

// ── Whitelist ──────────────────────────────────────────────────────────────────

async function loadWhitelist() {
    const response = await fetch(`${API}/waf/whitelist`);
    const data     = await response.json();
    const ips      = data.ips || [];

    document.getElementById("whitelistCount").innerText = ips.length;

    const tbody = document.getElementById("whitelistTableBody");
    tbody.innerHTML = "";

    if (ips.length === 0) {
        tbody.innerHTML = `<tr><td colspan="3" class="empty-row">No whitelisted IPs</td></tr>`;
        return;
    }

    ips.forEach(ip => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
            <td>${ip}</td>
            <td><span class="status-badge whitelisted">Whitelisted</span></td>
            <td><button class="remove-btn" onclick="removeFromWhitelist('${ip}')">Remove</button></td>
        `;
        tbody.appendChild(tr);
    });
}

async function addToWhitelist() {
    const input = document.getElementById("whitelistInput");
    const ip    = input.value.trim();

    if (!ip)           { showMessage("Please enter an IP address.", "error"); return; }
    if (!isValidIP(ip)) { showMessage(`"${ip}" is not a valid IP address.`, "error"); return; }

    const response = await fetch(`${API}/waf/whitelist/add`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip })
    });
    const data = await response.json();

    if (data.status === "success") {
        showMessage(`✅ ${ip} added to whitelist.`, "success");
        input.value = "";
        await loadWhitelist();
    } else {
        showMessage(`❌ Failed to add ${ip}.`, "error");
    }
}

async function removeFromWhitelist(ip) {
    const response = await fetch(`${API}/waf/whitelist/remove`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip })
    });
    const data = await response.json();

    if (data.status === "success") {
        showMessage(`✅ ${ip} removed from whitelist.`, "success");
        await loadWhitelist();
    } else {
        showMessage(`❌ Failed to remove ${ip}.`, "error");
    }
}

// ── Blocked IPs ───────────────────────────────────────────────────────────────

async function loadBlockedIPs() {
    const response = await fetch(`${API}/waf/ipban/status`);
    const data     = await response.json();
    const blocked_ips = data.blocked_ips || [];

    document.getElementById("blockedIps").innerText = blocked_ips.length;

    const tbody = document.getElementById("blockedIPTableBody");
    tbody.innerHTML = "";

    if (blocked_ips.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="empty-row">No blocked IPs</td></tr>`;
        return;
    }

    blocked_ips.forEach(item => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
            <td>${item.ip}</td>
            <td><span class="status-badge blocked">Temporary</span></td>
            <td>${item.ttl}s</td>
            <td><button class="unblock-btn" onclick="unblockIP('${item.ip}')">Unblock</button></td>
        `;
        tbody.appendChild(tr);
    });
}

async function unblockIP(ip) {
    const response = await fetch(`${API}/waf/ipban/unblock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip })
    });
    const data = await response.json();

    if (data.status === "success") {
        showMessage(`✅ ${ip} has been unblocked.`, "success");
        await loadBlockedIPs();
    } else {
        showMessage(`❌ Failed to unblock ${ip}: ${data.message}`, "error");
    }
}

// ── Country Management ────────────────────────────────────────────────────────

async function loadCountries() {
    const response = await fetch(`${API}/waf/countries`);
    const data     = await response.json();
    const codes    = data.countries || [];

    document.getElementById("blockedCountriesCount").innerText = codes.length;

    const tbody = document.getElementById("countryTableBody");
    tbody.innerHTML = "";

    if (codes.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="empty-row">No blocked countries</td></tr>`;
        return;
    }

    codes.forEach(code => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
            <td><span class="country-flag">${codeToFlag(code)}</span> ${code}</td>
            <td>${countryName(code)}</td>
            <td><span class="status-badge country-blocked">Blocked</span></td>
            <td><button class="unblock-country-btn" onclick="unblockCountry('${code}')">Unblock</button></td>
        `;
        tbody.appendChild(tr);
    });
}

async function blockCountry() {
    const input = document.getElementById("countryInput");
    const code  = input.value.trim().toUpperCase();

    if (!code)           { showMessage("Please enter a country code.", "error"); return; }
    if (!isValidCC(code)) { showMessage(`"${code}" is not a valid 2-letter ISO country code.`, "error"); return; }

    const response = await fetch(`${API}/waf/country/block`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ country_code: code })
    });
    const data = await response.json();

    if (data.status === "success") {
        showMessage(`✅ ${code} (${countryName(code)}) blocked.`, "success");
        input.value = "";
        await loadCountries();
        await loadGeoChart();
    } else {
        showMessage(`❌ Failed to block ${code}: ${data.message}`, "error");
    }
}

async function unblockCountry(code) {
    const response = await fetch(`${API}/waf/country/unblock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ country_code: code })
    });
    const data = await response.json();

    if (data.status === "success") {
        showMessage(`✅ ${code} (${countryName(code)}) unblocked.`, "success");
        await loadCountries();
        await loadGeoChart();
    } else {
        showMessage(`❌ Failed to unblock ${code}: ${data.message}`, "error");
    }
}

/** Convert ISO-2 code to emoji flag (works in modern browsers) */
function codeToFlag(code) {
    return code.toUpperCase().split('').map(
        c => String.fromCodePoint(0x1F1E0 - 65 + c.charCodeAt(0))
    ).join('');
}

// ── Custom Rules ───────────────────────────────────────────────────────────────────

async function loadRules() {
    const response = await fetch(`${API}/waf/rules`);
    const data     = await response.json();
    const rules    = data.rules || [];

    document.getElementById('customRulesCount').innerText = rules.length;

    const tbody = document.getElementById('rulesTableBody');
    tbody.innerHTML = '';

    if (rules.length === 0) {
        tbody.innerHTML = `<tr><td colspan="5" class="empty-row">No custom rules defined</td></tr>`;
        return;
    }

    rules.forEach(rule => {
        const isEnabled  = rule.enabled;
        const toggleLabel = isEnabled ? 'Disable' : 'Enable';
        const toggleFn    = isEnabled ? `disableRule('${rule.id}')` : `enableRule('${rule.id}')`;
        const toggleClass = isEnabled ? 'rule-disable-btn' : 'rule-enable-btn';

        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td>${rule.name}</td>
            <td><code class="rule-pattern">${rule.pattern}</code></td>
            <td><span class="rule-action ${rule.action}">${rule.action.toUpperCase()}</span></td>
            <td><span class="status-badge ${isEnabled ? 'rule-enabled' : 'rule-disabled'}">
                ${isEnabled ? 'Enabled' : 'Disabled'}
            </span></td>
            <td class="rule-actions-cell">
                <button class="${toggleClass}" onclick="${toggleFn}">${toggleLabel}</button>
                <button class="rule-delete-btn" onclick="deleteRule('${rule.id}')">Delete</button>
            </td>
        `;
        tbody.appendChild(tr);
    });
}

async function addRule() {
    const name    = document.getElementById('ruleNameInput').value.trim();
    const pattern = document.getElementById('rulePatternInput').value.trim();
    const action  = document.getElementById('ruleActionSelect').value;

    if (!name)    { showMessage('Please enter a rule name.', 'error');    return; }
    if (!pattern) { showMessage('Please enter a regex pattern.', 'error'); return; }

    // Client-side regex validation
    try { new RegExp(pattern); }
    catch (e) { showMessage(`Invalid regex: ${e.message}`, 'error'); return; }

    const response = await fetch(`${API}/waf/rules/add`, {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify({ name, pattern, action })
    });
    const data = await response.json();

    if (data.status === 'success') {
        showMessage(`✅ Rule "${name}" added.`, 'success');
        document.getElementById('ruleNameInput').value    = '';
        document.getElementById('rulePatternInput').value = '';
        await loadRules();
    } else {
        showMessage(`❌ ${data.message}`, 'error');
    }
}

async function deleteRule(id) {
    const response = await fetch(`${API}/waf/rules/delete/${id}`, {
        method: 'DELETE'
    });
    const data = await response.json();

    if (data.status === 'success') {
        showMessage('✅ Rule deleted.', 'success');
        await loadRules();
    } else {
        showMessage(`❌ ${data.message}`, 'error');
    }
}

async function enableRule(id) {
    const response = await fetch(`${API}/waf/rules/enable/${id}`, { method: 'POST' });
    const data     = await response.json();
    if (data.status === 'success') {
        showMessage('✅ Rule enabled.', 'success');
        await loadRules();
    } else {
        showMessage(`❌ ${data.message}`, 'error');
    }
}

async function disableRule(id) {
    const response = await fetch(`${API}/waf/rules/disable/${id}`, { method: 'POST' });
    const data     = await response.json();
    if (data.status === 'success') {
        showMessage('✅ Rule disabled.', 'success');
        await loadRules();
    } else {
        showMessage(`❌ ${data.message}`, 'error');
    }
}

// ── XXE Detection ──────────────────────────────────────────────────────────────

async function loadXxeStats() {
    const response = await fetch(`${API}/waf/xxe/stats`);
    const data     = await response.json();
    if (data.status !== 'success') return;

    const d = data.data;
    document.getElementById('blockedXxeCount').innerText = d.total_blocked || 0;

    // Recent XXE attacks table
    const tbody = document.getElementById('xxeAttackTableBody');
    tbody.innerHTML = '';
    const recent = d.recent || [];
    if (recent.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-row">No XXE attacks recorded</td></tr>`;
    } else {
        recent.forEach(row => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>${row.id}</td>
                <td>${row.client_ip}</td>
                <td>${row.method}</td>
                <td>${row.request_path}</td>
                <td><span class="upload-reason">${row.pattern_matched || ''}</span></td>
                <td>${row.timestamp}</td>
            `;
            tbody.appendChild(tr);
        });
    }

    // XXE bar chart
    const breakdown = d.breakdown || [];
    const labels = breakdown.map(r => r.pattern_matched || 'Unknown');
    const values = breakdown.map(r => r.count);

    if (xxeChart) xxeChart.destroy();
    if (breakdown.length === 0) { xxeChart = null; return; }

    xxeChart = new Chart(document.getElementById('xxeBarChart'), {
        type: 'bar',
        data: {
            labels,
            datasets: [{
                label: 'XXE Detections',
                data: values,
                backgroundColor: 'rgba(230, 126, 34, 0.75)'
            }]
        },
        options: {
            indexAxis: 'y',
            plugins: { legend: { display: false } },
            scales: { x: { beginAtZero: true } }
        }
    });
}

// ── API Key Detection ──────────────────────────────────────────────────────────

async function loadApiKeyStats() {
    const response = await fetch(`${API}/waf/apikey/stats`);
    const data     = await response.json();
    if (data.status !== 'success') return;

    const d = data.data;
    document.getElementById('blockedApiKeyCount').innerText = d.total_blocked || 0;

    // Recent API key leak attacks table
    const tbody = document.getElementById('apikeyAttackTableBody');
    tbody.innerHTML = '';
    const recent = d.recent || [];
    if (recent.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-row">No API key leaks recorded</td></tr>`;
    } else {
        recent.forEach(row => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>${row.id}</td>
                <td>${row.client_ip}</td>
                <td>${row.method}</td>
                <td>${row.request_path}</td>
                <td><span class="upload-reason">${row.pattern_matched || ''}</span></td>
                <td>${row.timestamp}</td>
            `;
            tbody.appendChild(tr);
        });
    }

    // API Key bar chart
    const breakdown = d.breakdown || [];
    const labels = breakdown.map(r => r.pattern_matched || 'Unknown');
    const values = breakdown.map(r => r.count);

    if (apikeyChart) apikeyChart.destroy();
    if (breakdown.length === 0) { apikeyChart = null; return; }

    apikeyChart = new Chart(document.getElementById('apikeyBarChart'), {
        type: 'bar',
        data: {
            labels,
            datasets: [{
                label: 'API Key Detections',
                data: values,
                backgroundColor: 'rgba(39, 174, 96, 0.75)'
            }]
        },
        options: {
            indexAxis: 'y',
            plugins: { legend: { display: false } },
            scales: { x: { beginAtZero: true } }
        }
    });
}

// ── JWT Security ────────────────────────────────────────────────────────────────

async function loadJwtStats() {
    const response = await fetch(`${API}/waf/jwt/stats`);
    const data     = await response.json();
    if (data.status !== 'success') return;

    const d = data.data;
    document.getElementById('blockedJwtCount').innerText = d.total_blocked || 0;

    // Recent JWT attacks table
    const tbody = document.getElementById('jwtAttackTableBody');
    tbody.innerHTML = '';
    const recent = d.recent || [];
    if (recent.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-row">No JWT attacks recorded</td></tr>`;
    } else {
        recent.forEach(row => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>${row.id}</td>
                <td>${row.client_ip}</td>
                <td>${row.method}</td>
                <td>${row.request_path}</td>
                <td><span class="upload-reason">${row.pattern_matched || ''}</span></td>
                <td>${row.timestamp}</td>
            `;
            tbody.appendChild(tr);
        });
    }

    // JWT bar chart
    const breakdown = d.breakdown || [];
    const labels = breakdown.map(r => r.pattern_matched || 'Unknown');
    const values = breakdown.map(r => r.count);

    if (jwtChart) jwtChart.destroy();
    if (breakdown.length === 0) { jwtChart = null; return; }

    jwtChart = new Chart(document.getElementById('jwtBarChart'), {
        type: 'bar',
        data: {
            labels,
            datasets: [{
                label: 'JWT Detections',
                data: values,
                backgroundColor: 'rgba(52, 152, 219, 0.75)'
            }]
        },
        options: {
            indexAxis: 'y',
            plugins: { legend: { display: false } },
            scales: { x: { beginAtZero: true } }
        }
    });
}

// ── SSRF Detection ────────────────────────────────────────────────────────────────

async function loadSsrfStats() {
    const response = await fetch(`${API}/waf/ssrf/stats`);
    const data     = await response.json();
    if (data.status !== 'success') return;

    const d = data.data;
    document.getElementById('blockedSsrfCount').innerText = d.total_blocked || 0;

    // Recent SSRF attacks table
    const tbody = document.getElementById('ssrfAttackTableBody');
    tbody.innerHTML = '';
    const recent = d.recent || [];
    if (recent.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-row">No SSRF attacks recorded</td></tr>`;
    } else {
        recent.forEach(row => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>${row.id}</td>
                <td>${row.client_ip}</td>
                <td>${row.method}</td>
                <td>${row.request_path}</td>
                <td><span class="upload-reason">${row.pattern_matched || ''}</span></td>
                <td>${row.timestamp}</td>
            `;
            tbody.appendChild(tr);
        });
    }

    // SSRF bar chart
    const breakdown = d.breakdown || [];
    const labels = breakdown.map(r => r.pattern_matched || 'Unknown');
    const values = breakdown.map(r => r.count);

    if (ssrfChart) ssrfChart.destroy();
    if (breakdown.length === 0) { ssrfChart = null; return; }

    ssrfChart = new Chart(document.getElementById('ssrfBarChart'), {
        type: 'bar',
        data: {
            labels,
            datasets: [{
                label: 'SSRF Detections',
                data: values,
                backgroundColor: 'rgba(231, 76, 60, 0.75)'
            }]
        },
        options: {
            indexAxis: 'y',
            plugins: { legend: { display: false } },
            scales: { x: { beginAtZero: true } }
        }
    });
}

// ── Bot Detection ─────────────────────────────────────────────────────────────────

async function loadBotStats() {
    const response = await fetch(`${API}/waf/bot/stats`);
    const data     = await response.json();
    if (data.status !== 'success') return;

    const d = data.data;
    document.getElementById('blockedBotsCount').innerText = d.total_blocked || 0;

    // Recent bot attacks table
    const tbody = document.getElementById('botAttackTableBody');
    tbody.innerHTML = '';
    const recent = d.recent || [];
    if (recent.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-row">No bot attacks recorded</td></tr>`;
    } else {
        recent.forEach(row => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>${row.id}</td>
                <td>${row.client_ip}</td>
                <td>${row.method}</td>
                <td>${row.request_path}</td>
                <td><span class="upload-reason">${row.pattern_matched || ''}</span></td>
                <td>${row.timestamp}</td>
            `;
            tbody.appendChild(tr);
        });
    }

    // Bot bar chart
    const breakdown = d.breakdown || [];
    const labels = breakdown.map(r => r.pattern_matched || 'Unknown');
    const values = breakdown.map(r => r.count);

    if (botChart) botChart.destroy();
    if (breakdown.length === 0) { botChart = null; return; }

    botChart = new Chart(document.getElementById('botBarChart'), {
        type: 'bar',
        data: {
            labels,
            datasets: [{
                label: 'Bot Detections',
                data: values,
                backgroundColor: 'rgba(155, 89, 182, 0.75)'
            }]
        },
        options: {
            indexAxis: 'y',
            plugins: { legend: { display: false } },
            scales: { x: { beginAtZero: true } }
        }
    });
}

// ── File Upload Scanner ─────────────────────────────────────────────────────────────

async function loadUploadStats() {
    const response = await fetch(`${API}/waf/upload_scanner/stats`);
    const data     = await response.json();

    if (data.status !== 'success') return;

    const d = data.data;
    const total = d.total_blocked || 0;

    document.getElementById('blockedUploadsCount').innerText = total;
    document.getElementById('uploadTotalBlocked').innerText  = total;

    // Tally extension / signature / keyword hits from breakdown
    let extCount = 0, sigCount = 0, kwCount = 0;
    (d.breakdown || []).forEach(row => {
        const reason = (row.pattern_matched || '').toLowerCase();
        if (reason.startsWith('dangerous file extension'))      extCount += row.count;
        else if (reason.startsWith('dangerous file content'))   sigCount += row.count;
        else if (reason.startsWith('dangerous filename keyword')) kwCount += row.count;
    });

    document.getElementById('uploadExtCount').innerText = extCount || '—';
    document.getElementById('uploadSigCount').innerText = sigCount || '—';
    document.getElementById('uploadKwCount').innerText  = kwCount  || '—';

    // Recent upload attacks table
    const tbody = document.getElementById('uploadAttackTableBody');
    tbody.innerHTML = '';
    const recent = d.recent || [];
    if (recent.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-row">No upload attacks recorded</td></tr>`;
    } else {
        recent.forEach(row => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>${row.id}</td>
                <td>${row.client_ip}</td>
                <td>${row.method}</td>
                <td>${row.request_path}</td>
                <td><span class="upload-reason">${row.pattern_matched || ''}</span></td>
                <td>${row.timestamp}</td>
            `;
            tbody.appendChild(tr);
        });
    }

    // Top detection patterns breakdown table
    const btbody = document.getElementById('uploadBreakdownTableBody');
    btbody.innerHTML = '';
    const breakdown = d.breakdown || [];
    if (breakdown.length === 0) {
        btbody.innerHTML = `<tr><td colspan="2" class="empty-row">No data</td></tr>`;
    } else {
        breakdown.forEach(row => {
            const tr = document.createElement('tr');
            tr.innerHTML = `<td>${row.pattern_matched}</td><td>${row.count}</td>`;
            btbody.appendChild(tr);
        });
    }
}

// ── Export ─────────────────────────────────────────────────────────────────────

function exportCSV() {
    window.open(`${API}/waf/export`, "_blank");
}

// ── Dashboard Refresh ──────────────────────────────────────────────────────────

async function refreshDashboard() {
    await loadStatus();
    await loadStats();
    await loadAttacks();
    await loadWhitelist();
    await loadBlockedIPs();
    await loadCountries();
    await loadRules();
    await loadUploadStats();
    await loadBotStats();
    await loadSsrfStats();
    await loadJwtStats();
    await loadApiKeyStats();
    await loadXxeStats();
    await loadCharts();
    await loadGeoChart();
}

refreshDashboard();

setInterval(refreshDashboard, 5000);
