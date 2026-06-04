import React, { useCallback, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Download,
  FileBarChart,
  Gauge,
  Globe,
  History,
  LayoutDashboard,
  Moon,
  Search,
  Settings,
  ShieldCheck,
  ShieldX,
  SlidersHorizontal,
  Sun,
  Wifi
} from "lucide-react";
import {
  ArcElement,
  CategoryScale,
  Chart as ChartJS,
  Legend,
  LinearScale,
  LineElement,
  PointElement,
  Tooltip
} from "chart.js";
import { Doughnut, Line } from "react-chartjs-2";
import { mockScans, trendData } from "./data/mockScans";
import "./styles.css";

ChartJS.register(ArcElement, CategoryScale, Legend, LinearScale, LineElement, PointElement, Tooltip);

const PAGE_SIZE = 5;
const DEFAULT_API_URL = "http://127.0.0.1:8000";

const NAV_ITEMS = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "scanner", label: "URL Scanner", icon: Search },
  { id: "history", label: "Scan History", icon: History },
  { id: "intel", label: "Threat Intelligence", icon: ShieldX },
  { id: "reports", label: "Reports", icon: FileBarChart },
  { id: "status", label: "Extension Status", icon: Wifi },
  { id: "settings", label: "Settings", icon: Settings }
];

function formatScanTime(timestamp) {
  if (!timestamp) return "Unknown";
  return new Intl.DateTimeFormat("en-IN", {
    dateStyle: "medium",
    timeStyle: "short"
  }).format(new Date(timestamp));
}

function scanStatus(scan) {
  if (scan.risk_level) return scan.risk_level;
  return scan.prediction === "phishing" ? "malicious" : "safe";
}

function mapApiScan(scan, index) {
  const reasons = Array.isArray(scan.reasons) ? scan.reasons : [];
  return {
    id: `${scan.timestamp || index}-${scan.url}`,
    url: scan.url,
    status: scanStatus(scan),
    confidence: Math.round(Number(scan.confidence || 0) * 1000) / 10,
    time: formatScanTime(scan.timestamp),
    reason: reasons[0] || "No reason provided"
  };
}

function hostFromUrl(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return url.replace(/^https?:\/\//, "").split("/")[0].replace(/^www\./, "");
  }
}

function tldFromUrl(url) {
  const host = hostFromUrl(url);
  const parts = host.split(".");
  return parts.length > 1 ? `.${parts.at(-1)}` : "unknown";
}

function countValues(values) {
  return values.reduce((acc, value) => {
    acc[value] = (acc[value] || 0) + 1;
    return acc;
  }, {});
}

function topEntries(values, limit = 5) {
  return Object.entries(countValues(values))
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit);
}

function csvEscape(value) {
  return `"${String(value).replaceAll('"', '""')}"`;
}

function downloadCsv(scans) {
  const rows = [
    ["URL", "Status", "Confidence", "Time", "Reason"],
    ...scans.map((scan) => [scan.url, scan.status, `${scan.confidence}%`, scan.time, scan.reason])
  ];
  const csv = rows.map((row) => row.map(csvEscape).join(",")).join("\n");
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "zerophish-scan-history.csv";
  link.click();
  URL.revokeObjectURL(url);
}

function StatCard({ icon: Icon, label, value, tone, delta }) {
  return (
    <article className="rounded-lg border border-line bg-panel/80 p-4">
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="text-sm text-slate-400">{label}</p>
          <strong className="mt-2 block text-3xl text-white">{value}</strong>
        </div>
        <div className={`grid h-10 w-10 place-items-center rounded-md ${tone}`}>
          <Icon size={22} />
        </div>
      </div>
      <p className="mt-3 text-sm text-mint">{delta}</p>
    </article>
  );
}

function StatusBadge({ status }) {
  const styles = {
    malicious: "bg-red-500/15 text-red-300 ring-red-500/30",
    suspicious: "bg-amber-500/15 text-amber-200 ring-amber-500/30",
    safe: "bg-emerald-500/15 text-emerald-200 ring-emerald-500/30"
  };
  return <span className={`rounded px-2 py-1 text-xs font-bold capitalize ring-1 ${styles[status]}`}>{status}</span>;
}

function ScanTable({ scans, query, setQuery, filter, setFilter, sortBy, setSortBy, page, setPage, showExport = true }) {
  const filteredScans = useMemo(() => {
    const sorted = [...scans].sort((a, b) => {
      if (sortBy === "confidence") return b.confidence - a.confidence;
      if (sortBy === "status") return a.status.localeCompare(b.status);
      if (sortBy === "url") return a.url.localeCompare(b.url);
      return 0;
    });

    return sorted.filter((scan) => {
      const matchesQuery = scan.url.toLowerCase().includes(query.toLowerCase());
      const matchesFilter = filter === "all" || scan.status === filter;
      return matchesQuery && matchesFilter;
    });
  }, [filter, query, scans, sortBy]);

  const totalPages = Math.max(1, Math.ceil(filteredScans.length / PAGE_SIZE));
  const pageItems = filteredScans.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  useEffect(() => {
    if (page > totalPages) setPage(totalPages);
  }, [page, setPage, totalPages]);

  return (
    <section className="rounded-lg border border-line bg-panel">
      <div className="flex flex-col gap-3 border-b border-line p-5 xl:flex-row xl:items-center xl:justify-between">
        <h2 className="text-lg font-bold text-white">Recent Scans</h2>
        <div className="flex flex-col gap-3 md:flex-row">
          <label className="flex items-center gap-2 rounded-md border border-line bg-ink px-3 py-2">
            <Search size={16} className="text-slate-400" />
            <input value={query} onChange={(event) => { setQuery(event.target.value); setPage(1); }} placeholder="Search URL..." className="w-full bg-transparent text-sm outline-none" />
          </label>
          <select value={filter} onChange={(event) => { setFilter(event.target.value); setPage(1); }} className="rounded-md border border-line bg-ink px-3 py-2 text-sm outline-none">
            <option value="all">All Status</option>
            <option value="safe">Safe</option>
            <option value="suspicious">Suspicious</option>
            <option value="malicious">Malicious</option>
          </select>
          <select value={sortBy} onChange={(event) => setSortBy(event.target.value)} className="rounded-md border border-line bg-ink px-3 py-2 text-sm outline-none">
            <option value="time">Sort by Time</option>
            <option value="confidence">Sort by Confidence</option>
            <option value="status">Sort by Status</option>
            <option value="url">Sort by URL</option>
          </select>
          {showExport && (
            <button onClick={() => downloadCsv(filteredScans)} className="inline-flex items-center justify-center gap-2 rounded-md border border-line bg-ink px-3 py-2 text-sm font-bold text-slate-100">
              <Download size={16} />
              Export CSV
            </button>
          )}
        </div>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[760px] text-left text-sm">
          <thead className="text-slate-400">
            <tr>
              <th className="px-5 py-3">URL</th>
              <th className="px-5 py-3">Status</th>
              <th className="px-5 py-3">Confidence</th>
              <th className="px-5 py-3">Time</th>
              <th className="px-5 py-3">Reason</th>
            </tr>
          </thead>
          <tbody>
            {pageItems.length === 0 && (
              <tr className="border-t border-line">
                <td className="px-5 py-8 text-center text-slate-400" colSpan="5">
                  No scans yet. Use the URL scanner, Chrome extension, or POST /predict to populate live analytics.
                </td>
              </tr>
            )}
            {pageItems.map((scan) => (
              <tr className="border-t border-line" key={scan.id}>
                <td className="max-w-xs truncate px-5 py-4 font-medium text-white">{scan.url}</td>
                <td className="px-5 py-4"><StatusBadge status={scan.status} /></td>
                <td className="px-5 py-4">{scan.confidence}%</td>
                <td className="px-5 py-4 text-slate-300">{scan.time}</td>
                <td className="px-5 py-4 text-slate-400">{scan.reason}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="flex items-center justify-between border-t border-line p-4 text-sm text-slate-400">
        <span>Page {page} of {totalPages}</span>
        <div className="flex gap-2">
          <button disabled={page === 1} onClick={() => setPage((value) => Math.max(1, value - 1))} className="rounded-md border border-line px-3 py-2 disabled:opacity-40">Prev</button>
          <button disabled={page === totalPages} onClick={() => setPage((value) => Math.min(totalPages, value + 1))} className="rounded-md border border-line px-3 py-2 disabled:opacity-40">Next</button>
        </div>
      </div>
    </section>
  );
}

function App() {
  const [activeView, setActiveView] = useState("dashboard");
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("all");
  const [sortBy, setSortBy] = useState("time");
  const [page, setPage] = useState(1);
  const [liveScans, setLiveScans] = useState([]);
  const [summary, setSummary] = useState(null);
  const [liveTrends, setLiveTrends] = useState([]);
  const [health, setHealth] = useState(null);
  const [apiStatus, setApiStatus] = useState("connecting");
  const [apiUrl, setApiUrl] = useState(DEFAULT_API_URL);
  const [scanUrl, setScanUrl] = useState("");
  const [scanResult, setScanResult] = useState(null);
  const [scanError, setScanError] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [darkMode, setDarkMode] = useState(true);
  const [notifications, setNotifications] = useState(true);
  const [autoScan, setAutoScan] = useState(true);
  const [autoBlock, setAutoBlock] = useState(true);
  const [sensitivity, setSensitivity] = useState(65);

  const loadAnalytics = useCallback(async () => {
    try {
      const [recentResponse, summaryResponse, trendsResponse, healthResponse] = await Promise.all([
        fetch(`${apiUrl}/analytics/recent?limit=100`),
        fetch(`${apiUrl}/analytics/summary`),
        fetch(`${apiUrl}/analytics/trends?days=7`),
        fetch(`${apiUrl}/health`)
      ]);

      if (!recentResponse.ok || !summaryResponse.ok || !trendsResponse.ok || !healthResponse.ok) {
        throw new Error("Analytics API is unavailable");
      }

      const [recentData, summaryData, trendsData, healthData] = await Promise.all([
        recentResponse.json(),
        summaryResponse.json(),
        trendsResponse.json(),
        healthResponse.json()
      ]);

      setLiveScans(recentData.map(mapApiScan));
      setSummary(summaryData);
      setLiveTrends(Array.isArray(trendsData.days) ? trendsData.days : []);
      setHealth(healthData);
      setApiStatus("live");
    } catch {
      setApiStatus("fallback");
      setHealth(null);
    }
  }, [apiUrl]);

  useEffect(() => {
    loadAnalytics();
    const intervalId = window.setInterval(loadAnalytics, 5000);
    return () => window.clearInterval(intervalId);
  }, [loadAnalytics]);

  const scans = apiStatus === "live" ? liveScans : mockScans;
  const trends = apiStatus === "live" && liveTrends.length > 0 ? liveTrends : trendData;
  const malicious = summary?.risk_distribution?.malicious ?? scans.filter((scan) => scan.status === "malicious").length;
  const safe = summary?.risk_distribution?.safe ?? scans.filter((scan) => scan.status === "safe").length;
  const suspicious = summary?.risk_distribution?.suspicious ?? scans.filter((scan) => scan.status === "suspicious").length;
  const totalScanned = summary?.total_scanned ?? scans.length;

  const lineData = {
    labels: trends.map((item) => item.label || item.day),
    datasets: [
      { label: "Malicious", data: trends.map((item) => item.malicious), borderColor: "#ef4444", backgroundColor: "#ef4444", tension: 0.35 },
      { label: "Suspicious", data: trends.map((item) => item.suspicious || 0), borderColor: "#f59e0b", backgroundColor: "#f59e0b", tension: 0.35 },
      { label: "Safe", data: trends.map((item) => item.safe), borderColor: "#34d399", backgroundColor: "#34d399", tension: 0.35 }
    ]
  };

  const doughnutData = {
    labels: ["Safe", "Suspicious", "Malicious"],
    datasets: [{ data: [safe, suspicious, malicious], backgroundColor: ["#34d399", "#f59e0b", "#ef4444"], borderColor: "#0d1622", borderWidth: 4 }]
  };

  const threatIntel = useMemo(() => {
    const phishingScans = scans.filter((scan) => scan.status === "malicious" || scan.status === "suspicious");
    const keywordList = ["login", "verify", "secure", "bank", "update", "account", "password", "gift"];
    const keywords = phishingScans.flatMap((scan) => keywordList.filter((keyword) => scan.url.toLowerCase().includes(keyword)));
    return {
      domains: topEntries(phishingScans.map((scan) => hostFromUrl(scan.url))),
      keywords: topEntries(keywords),
      tlds: topEntries(phishingScans.map((scan) => tldFromUrl(scan.url))),
      categories: [
        ["Credential Phishing", phishingScans.filter((scan) => /login|verify|account|password/i.test(scan.url)).length],
        ["Financial Impersonation", phishingScans.filter((scan) => /bank|paypal|payment/i.test(scan.url)).length],
        ["Reward Scam", phishingScans.filter((scan) => /gift|win|free/i.test(scan.url)).length]
      ]
    };
  }, [scans]);

  async function handleManualScan(event) {
    event.preventDefault();
    setIsScanning(true);
    setScanError("");
    setScanResult(null);

    try {
      const response = await fetch(`${apiUrl}/predict`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: scanUrl })
      });

      if (!response.ok) {
        const errorText = await response.text();
        throw new Error(errorText || "Scan failed");
      }

      const result = await response.json();
      setScanResult(result);
      await loadAnalytics();
    } catch (error) {
      setScanError(error.message);
    } finally {
      setIsScanning(false);
    }
  }

  function renderDashboard() {
    return (
      <>
        <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          <StatCard icon={ShieldCheck} label="Total URLs Scanned" value={totalScanned.toLocaleString()} tone="bg-emerald-500/15 text-emerald-300" delta={apiStatus === "live" ? "Updated from backend" : "Fallback demo data"} />
          <StatCard icon={ShieldX} label="Phishing Detections" value={malicious} tone="bg-red-500/15 text-red-300" delta="Detected malicious URLs" />
          <StatCard icon={CheckCircle2} label="Safe URLs" value={safe} tone="bg-sky-500/15 text-sky-300" delta="Classified as legitimate" />
          <StatCard icon={AlertTriangle} label="Suspicious URLs" value={suspicious} tone="bg-amber-500/15 text-amber-200" delta="Needs careful review" />
        </section>

        <section className="grid gap-4 xl:grid-cols-[1.6fr_1fr]">
          <article className="rounded-lg border border-line bg-panel p-5">
            <h2 className="text-lg font-bold text-white">Threat Trends</h2>
            <div className="mt-5 h-72">
              <Line data={lineData} options={{ maintainAspectRatio: false, plugins: { legend: { labels: { color: "#cbd5e1" } } }, scales: { x: { ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" } }, y: { ticks: { color: "#94a3b8", precision: 0 }, grid: { color: "#1e293b" } } } }} />
            </div>
          </article>
          <article className="rounded-lg border border-line bg-panel p-5">
            <h2 className="text-lg font-bold text-white">Risk Distribution</h2>
            <div className="mt-5 h-72">
              <Doughnut data={doughnutData} options={{ maintainAspectRatio: false, plugins: { legend: { labels: { color: "#cbd5e1" }, position: "bottom" } } }} />
            </div>
          </article>
        </section>

        <ScanTable scans={scans.slice(0, 5)} query={query} setQuery={setQuery} filter={filter} setFilter={setFilter} sortBy={sortBy} setSortBy={setSortBy} page={page} setPage={setPage} showExport={false} />
      </>
    );
  }

  function renderScanner() {
    const risk = scanResult?.risk_level || "safe";
    return (
      <section className="grid gap-4 xl:grid-cols-[1.2fr_1fr]">
        <article className="rounded-lg border border-line bg-panel p-5">
          <h2 className="text-xl font-bold text-white">Manual URL Scanner</h2>
          <form className="mt-5 flex flex-col gap-3 md:flex-row" onSubmit={handleManualScan}>
            <input value={scanUrl} onChange={(event) => setScanUrl(event.target.value)} placeholder="https://example.com" className="min-w-0 flex-1 rounded-md border border-line bg-ink px-4 py-3 text-sm outline-none" />
            <button disabled={isScanning || !scanUrl.trim()} className="rounded-md bg-emerald-400 px-5 py-3 text-sm font-black text-slate-950 disabled:opacity-50">
              {isScanning ? "Scanning..." : "Scan URL"}
            </button>
          </form>
          {scanError && <p className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-200">{scanError}</p>}
        </article>

        <article className="rounded-lg border border-line bg-panel p-5">
          <h2 className="text-xl font-bold text-white">Scan Result</h2>
          {!scanResult && <p className="mt-4 text-slate-400">Enter a URL and run a scan to see model output.</p>}
          {scanResult && (
            <div className="mt-5 space-y-4">
              <StatusBadge status={risk} />
              <div>
                <strong className="block text-3xl capitalize text-white">{risk}</strong>
                <p className="mt-1 text-slate-300">Confidence: {Math.round(scanResult.confidence * 1000) / 10}%</p>
              </div>
              <ul className="space-y-2 text-sm text-slate-300">
                {scanResult.reasons.map((reason) => <li key={reason}>- {reason}</li>)}
              </ul>
            </div>
          )}
        </article>
      </section>
    );
  }

  function renderIntel() {
    return (
      <section className="grid gap-4 xl:grid-cols-2">
        {[
          ["Most Detected Phishing Domains", threatIntel.domains],
          ["Common Phishing Keywords", threatIntel.keywords],
          ["Top Suspicious TLDs", threatIntel.tlds],
          ["Threat Categories", threatIntel.categories]
        ].map(([title, items]) => (
          <article className="rounded-lg border border-line bg-panel p-5" key={title}>
            <h2 className="text-lg font-bold text-white">{title}</h2>
            <div className="mt-4 space-y-3">
              {items.length === 0 && <p className="text-sm text-slate-400">No live threat data yet.</p>}
              {items.map(([label, count]) => (
                <div className="flex items-center justify-between rounded-md border border-line bg-ink px-3 py-3" key={label}>
                  <span className="text-slate-200">{label}</span>
                  <strong className="text-mint">{count}</strong>
                </div>
              ))}
            </div>
          </article>
        ))}
      </section>
    );
  }

  function renderReports() {
    return (
      <section className="grid gap-4 md:grid-cols-3">
        {["Daily Report", "Weekly Report", "Monthly Report"].map((label) => (
          <article className="rounded-lg border border-line bg-panel p-5" key={label}>
            <FileBarChart className="text-mint" size={28} />
            <h2 className="mt-4 text-lg font-bold text-white">{label}</h2>
            <p className="mt-2 text-sm text-slate-400">Scans: {totalScanned} | Malicious: {malicious} | Safe: {safe}</p>
            <button onClick={() => downloadCsv(scans)} className="mt-5 rounded-md border border-line bg-ink px-4 py-2 text-sm font-bold">Export CSV</button>
          </article>
        ))}
      </section>
    );
  }

  function renderStatus() {
    return (
      <section className="grid gap-4 md:grid-cols-3">
        <StatCard icon={Wifi} label="Backend Online" value={apiStatus === "live" ? "Yes" : "No"} tone="bg-emerald-500/15 text-emerald-300" delta={apiUrl} />
        <StatCard icon={Gauge} label="Model Loaded" value={health?.model_loaded ? "Yes" : "No"} tone="bg-sky-500/15 text-sky-300" delta="FastAPI health check" />
        <StatCard icon={Globe} label="Extension Connected" value={apiStatus === "live" ? "Ready" : "Waiting"} tone="bg-amber-500/15 text-amber-200" delta="Uses POST /predict" />
      </section>
    );
  }

  function renderSettings() {
    return (
      <section className="grid gap-4 xl:grid-cols-2">
        <article className="rounded-lg border border-line bg-panel p-5">
          <h2 className="text-lg font-bold text-white">System Settings</h2>
          <label className="mt-5 block text-sm text-slate-400">API URL</label>
          <input value={apiUrl} onChange={(event) => setApiUrl(event.target.value)} className="mt-2 w-full rounded-md border border-line bg-ink px-4 py-3 text-sm outline-none" />
          <label className="mt-5 block text-sm text-slate-400">Scan Sensitivity: {sensitivity}%</label>
          <input type="range" min="1" max="100" value={sensitivity} onChange={(event) => setSensitivity(event.target.value)} className="mt-3 w-full" />
        </article>
        <article className="rounded-lg border border-line bg-panel p-5">
          <h2 className="text-lg font-bold text-white">Protection Options</h2>
          {[
            ["Dark mode", darkMode, setDarkMode, darkMode ? Moon : Sun],
            ["Browser notifications", notifications, setNotifications, Bell],
            ["Real-time scanning", autoScan, setAutoScan, Search],
            ["Auto block phishing sites", autoBlock, setAutoBlock, ShieldX]
          ].map(([label, value, setter, Icon]) => (
            <label className="mt-4 flex items-center justify-between rounded-md border border-line bg-ink px-3 py-3" key={label}>
              <span className="flex items-center gap-3 text-sm text-slate-200"><Icon size={16} /> {label}</span>
              <input type="checkbox" checked={value} onChange={(event) => setter(event.target.checked)} />
            </label>
          ))}
        </article>
      </section>
    );
  }

  const activeLabel = NAV_ITEMS.find((item) => item.id === activeView)?.label || "Dashboard";
  const viewMap = {
    dashboard: renderDashboard,
    scanner: renderScanner,
    history: () => <ScanTable scans={scans} query={query} setQuery={setQuery} filter={filter} setFilter={setFilter} sortBy={sortBy} setSortBy={setSortBy} page={page} setPage={setPage} />,
    intel: renderIntel,
    reports: renderReports,
    status: renderStatus,
    settings: renderSettings
  };

  return (
    <div className={darkMode ? "min-h-screen bg-ink text-slate-100" : "min-h-screen bg-slate-100 text-slate-950"}>
      <aside className="fixed inset-y-0 left-0 hidden w-64 border-r border-line bg-[#07111f] p-5 lg:block">
        <div className="mb-10 flex items-center gap-3">
          <div className="grid h-10 w-10 place-items-center rounded-md bg-emerald-500 text-slate-950">
            <ShieldCheck size={24} />
          </div>
          <div>
            <strong className="text-lg">ZeroPhish</strong>
            <p className="text-xs text-slate-400">Threat Operations</p>
          </div>
        </div>
        <nav className="space-y-2 text-sm">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button
              className={`flex w-full items-center gap-3 rounded-md px-3 py-2 text-left ${activeView === id ? "bg-emerald-500/15 text-emerald-200" : "text-slate-400 hover:bg-white/5"}`}
              key={id}
              onClick={() => { setActiveView(id); setPage(1); }}
            >
              <Icon size={16} />
              {label}
            </button>
          ))}
        </nav>
      </aside>

      <main className="lg:ml-64">
        <header className="border-b border-line bg-[#07111f]/80 px-5 py-5 text-slate-100 backdrop-blur">
          <div className="mx-auto flex max-w-7xl flex-col gap-4 md:flex-row md:items-center md:justify-between">
            <div>
              <p className="text-sm font-bold uppercase tracking-wider text-mint">ZeroPhish</p>
              <h1 className="mt-1 text-3xl font-black text-white">{activeLabel}</h1>
            </div>
            <div className="flex items-center gap-3 rounded-lg border border-line bg-panel px-4 py-3">
              <Gauge className="text-mint" size={20} />
              <span className="text-sm text-slate-300">
                {apiStatus === "live" && "Backend: live analytics connected"}
                {apiStatus === "connecting" && "Backend: connecting to analytics"}
                {apiStatus === "fallback" && "Backend: unavailable, showing mock data"}
              </span>
            </div>
          </div>
          <nav className="mx-auto mt-4 flex max-w-7xl gap-2 overflow-x-auto lg:hidden">
            {NAV_ITEMS.map(({ id, label }) => (
              <button className={`shrink-0 rounded-md px-3 py-2 text-sm ${activeView === id ? "bg-emerald-500/20 text-emerald-100" : "bg-panel text-slate-300"}`} key={id} onClick={() => setActiveView(id)}>
                {label}
              </button>
            ))}
          </nav>
        </header>

        <div className="mx-auto max-w-7xl space-y-6 px-5 py-6">
          {viewMap[activeView]()}
        </div>
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")).render(<App />);
