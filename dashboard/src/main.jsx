import React, { useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  AlertTriangle,
  CheckCircle2,
  Gauge,
  LayoutDashboard,
  Search,
  ShieldCheck,
  ShieldX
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
const API_BASE_URL = "http://127.0.0.1:8000";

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
  return <span className={`rounded px-2 py-1 text-xs font-bold ring-1 ${styles[status]}`}>{status}</span>;
}

function App() {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("all");
  const [page, setPage] = useState(1);
  const [liveScans, setLiveScans] = useState([]);
  const [summary, setSummary] = useState(null);
  const [liveTrends, setLiveTrends] = useState([]);
  const [apiStatus, setApiStatus] = useState("connecting");

  useEffect(() => {
    let active = true;

    async function loadAnalytics() {
      try {
        const [recentResponse, summaryResponse, trendsResponse] = await Promise.all([
          fetch(`${API_BASE_URL}/analytics/recent?limit=100`),
          fetch(`${API_BASE_URL}/analytics/summary`),
          fetch(`${API_BASE_URL}/analytics/trends?days=7`)
        ]);

        if (!recentResponse.ok || !summaryResponse.ok || !trendsResponse.ok) {
          throw new Error("Analytics API is unavailable");
        }

        const [recentData, summaryData, trendsData] = await Promise.all([
          recentResponse.json(),
          summaryResponse.json(),
          trendsResponse.json()
        ]);

        if (!active) return;
        setLiveScans(recentData.map(mapApiScan));
        setSummary(summaryData);
        setLiveTrends(Array.isArray(trendsData.days) ? trendsData.days : []);
        setApiStatus("live");
      } catch {
        if (!active) return;
        setApiStatus("fallback");
      }
    }

    loadAnalytics();
    const intervalId = window.setInterval(loadAnalytics, 5000);

    return () => {
      active = false;
      window.clearInterval(intervalId);
    };
  }, []);

  const scans = apiStatus === "live" ? liveScans : mockScans;
  const trends = apiStatus === "live" && liveTrends.length > 0 ? liveTrends : trendData;

  const filteredScans = useMemo(() => {
    return scans.filter((scan) => {
      const matchesQuery = scan.url.toLowerCase().includes(query.toLowerCase());
      const matchesFilter = filter === "all" || scan.status === filter;
      return matchesQuery && matchesFilter;
    });
  }, [query, filter, scans]);

  const totalPages = Math.max(1, Math.ceil(filteredScans.length / PAGE_SIZE));
  const pageItems = filteredScans.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);
  const malicious = summary?.risk_distribution?.malicious ?? scans.filter((scan) => scan.status === "malicious").length;
  const safe = summary?.risk_distribution?.safe ?? scans.filter((scan) => scan.status === "safe").length;
  const suspicious = summary?.risk_distribution?.suspicious ?? scans.filter((scan) => scan.status === "suspicious").length;
  const totalScanned = summary?.total_scanned ?? scans.length;

  useEffect(() => {
    if (page > totalPages) {
      setPage(totalPages);
    }
  }, [page, totalPages]);

  const lineData = {
    labels: trends.map((item) => item.label || item.day),
    datasets: [
      {
        label: "Malicious",
        data: trends.map((item) => item.malicious),
        borderColor: "#ef4444",
        backgroundColor: "#ef4444",
        tension: 0.35
      },
      {
        label: "Suspicious",
        data: trends.map((item) => item.suspicious || 0),
        borderColor: "#f59e0b",
        backgroundColor: "#f59e0b",
        tension: 0.35
      },
      {
        label: "Safe",
        data: trends.map((item) => item.safe),
        borderColor: "#34d399",
        backgroundColor: "#34d399",
        tension: 0.35
      }
    ]
  };

  const doughnutData = {
    labels: ["Safe", "Suspicious", "Malicious"],
    datasets: [
      {
        data: [safe, suspicious, malicious],
        backgroundColor: ["#34d399", "#f59e0b", "#ef4444"],
        borderColor: "#0d1622",
        borderWidth: 4
      }
    ]
  };

  return (
    <div className="min-h-screen bg-ink text-slate-100">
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
          {["Dashboard", "URL Scanner", "Scan History", "Threat Intelligence", "Settings"].map((item, index) => (
            <button
              className={`flex w-full items-center gap-3 rounded-md px-3 py-2 text-left ${index === 0 ? "bg-emerald-500/15 text-emerald-200" : "text-slate-400 hover:bg-white/5"}`}
              key={item}
            >
              <LayoutDashboard size={16} />
              {item}
            </button>
          ))}
        </nav>
      </aside>

      <main className="lg:ml-64">
        <header className="border-b border-line bg-[#07111f]/80 px-5 py-5 backdrop-blur">
          <div className="mx-auto flex max-w-7xl flex-col gap-4 md:flex-row md:items-center md:justify-between">
            <div>
              <p className="text-sm font-bold uppercase tracking-wider text-mint">Real-time analytics</p>
              <h1 className="mt-1 text-3xl font-black text-white">ZeroPhish Dashboard</h1>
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
        </header>

        <div className="mx-auto max-w-7xl space-y-6 px-5 py-6">
          <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
            <StatCard icon={ShieldCheck} label="Total URLs Scanned" value={totalScanned.toLocaleString()} tone="bg-emerald-500/15 text-emerald-300" delta={apiStatus === "live" ? "Updated from backend" : "+12.5% this month"} />
            <StatCard icon={ShieldX} label="Phishing Detections" value={malicious} tone="bg-red-500/15 text-red-300" delta="+8.2% this month" />
            <StatCard icon={CheckCircle2} label="Safe URLs" value={safe} tone="bg-sky-500/15 text-sky-300" delta="+15.3% this month" />
            <StatCard icon={AlertTriangle} label="Suspicious URLs" value={suspicious} tone="bg-amber-500/15 text-amber-200" delta="+3.4% this month" />
          </section>

          <section className="grid gap-4 xl:grid-cols-[1.6fr_1fr]">
            <article className="rounded-lg border border-line bg-panel p-5">
              <h2 className="text-lg font-bold text-white">Threat Trends</h2>
              <div className="mt-5 h-72">
                <Line data={lineData} options={{ maintainAspectRatio: false, plugins: { legend: { labels: { color: "#cbd5e1" } } }, scales: { x: { ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" } }, y: { ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" } } } }} />
              </div>
            </article>
            <article className="rounded-lg border border-line bg-panel p-5">
              <h2 className="text-lg font-bold text-white">Risk Distribution</h2>
              <div className="mt-5 h-72">
                <Doughnut data={doughnutData} options={{ maintainAspectRatio: false, plugins: { legend: { labels: { color: "#cbd5e1" }, position: "bottom" } } }} />
              </div>
            </article>
          </section>

          <section className="rounded-lg border border-line bg-panel">
            <div className="flex flex-col gap-3 border-b border-line p-5 md:flex-row md:items-center md:justify-between">
              <h2 className="text-lg font-bold text-white">Recent Scans</h2>
              <div className="flex flex-col gap-3 sm:flex-row">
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
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[760px] text-left text-sm">
                <thead className="text-slate-400">
                  <tr>
                    <th className="px-5 py-3">URL</th>
                    <th className="px-5 py-3">Status</th>
                    <th className="px-5 py-3">Confidence</th>
                    <th className="px-5 py-3">Date & Time</th>
                    <th className="px-5 py-3">Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {pageItems.length === 0 && (
                    <tr className="border-t border-line">
                      <td className="px-5 py-8 text-center text-slate-400" colSpan="5">
                        No scans yet. Use the Chrome extension or POST /predict to populate live analytics.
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
        </div>
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")).render(<App />);
