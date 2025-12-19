import React, { useState, useEffect } from "react";
import '../../styles/apiscanner.css';

import { useScan } from "../../context/ScanContext";
import GameModal from "../../components/Game/GameModal";

const API_BASE = "http://localhost:8000/api/apiscanner";

export default function ApiScanner() {
  const { setScanRunning, setScanId } = useScan();
  const [targetUrl, setTargetUrl] = useState("");
  const [scanId, localSetScanId] = useState("");
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState([]);
  const [results, setResults] = useState([]);
  const [message, setMessage] = useState("");
  const [showGame, setShowGame] = useState(false);
  const [pastScans, setPastScans] = useState([]);
  const [visibleCount, setVisibleCount] = useState(5);

  useEffect(() => {
    fetchPastScans();
  }, []);

  useEffect(() => {
    if (loading) {
      const timer = setTimeout(() => setShowGame(true), 5000);
      return () => clearTimeout(timer);
    }
  }, [loading]);

  useEffect(() => {
    let poll;
    if (scanId) {
      poll = setInterval(async () => {
        try {
          const token = localStorage.getItem("access");
          const res = await fetch(`${API_BASE}/status/${scanId}/`, {
            headers: { "Authorization": `Bearer ${token}` }
          });
          const d = await res.json();
          if (res.ok) {
            setProgress(d.progress || []);
            if (d.status === "finished") {
              const token = localStorage.getItem("access");
              const rr = await fetch(`${API_BASE}/results/${scanId}/`, {
                headers: { "Authorization": `Bearer ${token}` }
              });
              const rd = await rr.json();
              setResults(rd.results || []);
              setMessage(`✅ Scan finished: ${rd.results.length} alerts`);
              setLoading(false);
              setScanRunning(false);
              clearInterval(poll);
              fetchPastScans();
            } else if (d.status === "error") {
              setMessage(`❌ Scan error: ${d.error || "unknown"}`);
              setLoading(false);
              setScanRunning(false);
              clearInterval(poll);
            } else {
              setMessage("🔍 Scan running...");
            }
          } else {
            setMessage(d.error || "Failed to get status");
            setLoading(false);
            setScanRunning(false);
            clearInterval(poll);
          }
        } catch (err) {
          setMessage("Network error while polling status.");
          setLoading(false);
          setScanRunning(false);
          clearInterval(poll);
        }
      }, 2000);
    }
    return () => clearInterval(poll);
  }, [scanId]);

  const startScan = async (e) => {
    e.preventDefault();
    if (!targetUrl.trim()) {
      setMessage("Please enter an API base URL to scan.");
      return;
    }
    setLoading(true);
    setMessage("⚠️ Don’t switch tabs during the scan.");
    setResults([]);
    setProgress([]);
    setScanRunning(true);

    try {
      const token = localStorage.getItem("access");
      const res = await fetch(`${API_BASE}/scan/`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${token}`
        },
        body: JSON.stringify({ target: targetUrl }),
      });
      const d = await res.json();
      if (!res.ok) {
        setMessage(d.error || "Failed to start scan");
        setLoading(false);
        setScanRunning(false);
        return;
      }
      localSetScanId(d.scan_id);
      setScanId && setScanId(d.scan_id);
    } catch {
      setMessage("Network error starting scan");
      setLoading(false);
      setScanRunning(false);
    }
  };

  const downloadPdf = async (id) => {
    if (!id) return;
    try {
      const token = localStorage.getItem("access");
      const res = await fetch(`${API_BASE}/download-pdf/${id}/`, {
        headers: {
          "Authorization": `Bearer ${token}`
        }
      });
      if (!res.ok) throw new Error("Download failed");
      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `api_scan_${id}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      console.error("Download error:", err);
      setMessage("Failed to download PDF");
    }
  };

  const getPercent = () => {
    if (!progress || progress.length === 0) return 0;
    const active = progress.find((p) => p.stage === "active_scan");
    const spider = progress.find((p) => p.stage === "spider");
    const pick = active || spider || progress[progress.length - 1];
    const val = pick && pick.status ? pick.status : "0%";
    return val === "done" ? 100 : parseInt(String(val).replace("%", "")) || 0;
  };

  const fetchPastScans = async () => {
    try {
      const token = localStorage.getItem("access");
      const res = await fetch(`${API_BASE}/past-scans/`, {
        headers: { "Authorization": `Bearer ${token}` }
      });
      const data = await res.json();
      if (res.ok) setPastScans(data || []);
    } catch (err) {
      console.error(err);
    }
  };

  const expandScans = () => setVisibleCount((prev) => prev + 5);

  return (
    <div className="apiscanner-container">
      <h2 className="title-nameee">API Scanner</h2>

      <form onSubmit={startScan} className="apiscanner-form">
        <label>Base URL:</label>
        <input
          value={targetUrl}
          onChange={(e) => setTargetUrl(e.target.value)}
          placeholder="https://api.example.com"
        />
        <div className="buttons">
          <button type="submit" disabled={loading}>
            {loading ? "Scanning..." : "Start Scan"}
          </button>
        </div>
      </form>

      {message && (
        <div className={message.toLowerCase().includes("error") ? "error" : "info"}>
          {message}
        </div>
      )}

      <div className="progress-area">
        <label>Overall Progress</label>
        <div className="progress-line">
          <div className="progress-line-fill" style={{ width: `${getPercent()}%` }} />
        </div>
        <div className="progress-percent">{getPercent()}%</div>
      </div>

      <div className="progress-details">
        {progress.map((p, i) => (
          <div key={i}>
            <strong>{p.stage}</strong> — <span>{p.status}</span>
          </div>
        ))}
      </div>

      <div className="past-scans-container">
        <h2 className="history-title">Scan History</h2>

        <div className="table-wrapper">
          <table className="past-scans-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Target</th>
                <th>Status</th>
                <th>Completed</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {pastScans.slice(0, visibleCount).map((scan, idx) => {
                const dt = new Date(scan.created_at);
                return (
                  <tr key={scan.id}>
                    <td>{idx + 1}</td>
                    <td className="url-cell">{scan.target}</td>
                    <td className="status-cell">{scan.status}</td>
                    <td>{dt.toLocaleDateString()} {dt.toLocaleTimeString()}</td>
                    <td>
                      <button className="download-btn" onClick={() => downloadPdf(scan.id)}>
                        View PDF
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {pastScans.length > visibleCount && (
          <button className="expand-btnn" onClick={expandScans}>
            Load More
          </button>
        )}
      </div>

      <GameModal open={showGame} onClose={() => setShowGame(false)} />
    </div>
  );
}
