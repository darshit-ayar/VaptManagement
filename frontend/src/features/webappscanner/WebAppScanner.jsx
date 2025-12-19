// /Users/darshitayar/Desktop/VaptManagement /frontend/src/features/webappscanner/WebAppScanner.jsx


import React, { useState, useEffect, useRef } from "react";
import "../../styles/webappscanner.css";
import { useScan } from "../../context/ScanContext";
import GameModal from "../../components/Game/GameModal";

const prettyStageLabel = {
  open_url: "Open URL",
  spider: "Spider Scan",
  active_scan: "Active Scan",
};

const API_BASE = "http://localhost:8000/api/webappscanner";

const WebAppScanner = () => {
  const { setScanRunning, setScanId: contextSetScanId } = useScan();
  const [protocol, setProtocol] = useState("https://");
  const [targetUrl, setTargetUrl] = useState("");
  const [scanId, localSetScanId] = useState("");
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState([]);
  const [message, setMessage] = useState("");
  const [progress, setProgress] = useState({
    open_url: 0,
    spider: 0,
    active_scan: 0,
  });
  const pollRef = useRef(null);

  // Game modal
  const [showGame, setShowGame] = useState(false);

  // Confirm leave modal
  const [showConfirmLeave, setShowConfirmLeave] = useState(false);
  const leaveEventRef = useRef(null);

  // Scan history
  const [scanHistory, setScanHistory] = useState([]);
  const [visibleCount, setVisibleCount] = useState(3);

  // ---------- Utilities ----------
  async function safeJsonResponse(res) {
    const text = await res.text();
    const contentType = res.headers.get("content-type") || "";

    if (!res.ok) {
      try {
        return { ok: false, status: res.status, body: JSON.parse(text), raw: text };
      } catch {
        return { ok: false, status: res.status, body: null, raw: text };
      }
    }

    if (contentType.includes("application/json")) {
      try {
        return { ok: true, status: res.status, body: JSON.parse(text), raw: text };
      } catch {
        return { ok: false, status: res.status, body: null, raw: text };
      }
    }

    return { ok: false, status: res.status, body: null, raw: text };
  }

  const updateProgressSafely = (newProgressMap) => {
    setProgress((prev) => {
      const next = { ...prev };
      for (const k of Object.keys(newProgressMap)) {
        const raw = newProgressMap[k];
        let reported = 0;
        if (raw === "done") reported = 100;
        else if (raw === "timeout") reported = 100;
        else {
          const parsed = parseInt(String(raw).replace("%", "").trim()) || 0;
          reported = parsed;
        }
        next[k] = Math.max(next[k] || 0, reported);
      }
      return next;
    });
  };

  // ---------- Polling ----------
  const startPolling = (id) => {
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }

    pollRef.current = setInterval(async () => {
      try {
        const token = localStorage.getItem("access");
        const res = await fetch(`${API_BASE}/status/${id}/`, {
          headers: {
            Accept: "application/json",
            "Authorization": `Bearer ${token}`
          },
          credentials: "include",
        });
        const safe = await safeJsonResponse(res);

        if (!safe.ok) {
          console.error("[Polling] bad response:", safe.status, safe.raw);
          setMessage(
            `❌ Scan error: server returned ${safe.status} — ${String(safe.raw).slice(0, 300)}`
          );
          setLoading(false);
          setScanRunning(false);
          clearInterval(pollRef.current);
          pollRef.current = null;
          return;
        }

        const d = safe.body || {};

        if (Array.isArray(d.progress)) {
          updateProgressSafely(
            d.progress.reduce((acc, p) => {
              acc[p.stage] = p.status;
              return acc;
            }, {})
          );
        }

        if (d.status === "finished") {
          setResults(Array.isArray(d.results) ? d.results : []);
          setMessage(`✅ Scan finished: ${Array.isArray(d.results) ? d.results.length : 0} alerts`);
          setLoading(false);
          setScanRunning(false);
          clearInterval(pollRef.current);
          pollRef.current = null;
          refreshHistory();
        } else if (d.status === "error") {
          const details = d.details || d.error_message || d.message || "Unknown error";
          setMessage(`❌ Scan error: ${details}`);
          setLoading(false);
          setScanRunning(false);
          clearInterval(pollRef.current);
          pollRef.current = null;
        } else {
          setMessage(`Scanning — status: ${d.status || "scanning"}`);
        }
      } catch (err) {
        console.error("Polling network error:", err);
      }
    }, 1500);
  };

  // ---------- History ----------
  const refreshHistory = async () => {
    try {
      const token = localStorage.getItem("access");
      const res = await fetch(`${API_BASE}/history/`, {
        headers: {
          Accept: "application/json",
          "Authorization": `Bearer ${token}`
        }
      });
      const safe = await safeJsonResponse(res);
      if (!safe.ok) {
        console.error("[History] bad response:", safe.status, safe.raw);
        setScanHistory([]);
        return;
      }
      const data = safe.body;
      if (Array.isArray(data)) setScanHistory(data);
      else if (Array.isArray(data.scans)) setScanHistory(data.scans);
      else setScanHistory(Array.isArray(data) ? data : []);
    } catch (err) {
      console.error("Error fetching history:", err);
      setScanHistory([]);
    }
  };

  // ---------- Helpers for URL/protocol handling & validation ----------
  // Accepts user input; if they paste a full URL (http://... or https://...), we auto-detect
  const handleTargetChange = (e) => {
    const v = e.target.value || "";
    const trimmed = v.trim();
    if (trimmed.toLowerCase().startsWith("http://")) {
      setProtocol("http://");
      setTargetUrl(trimmed.replace(/^(http:\/\/)/i, ""));
    } else if (trimmed.toLowerCase().startsWith("https://")) {
      setProtocol("https://");
      setTargetUrl(trimmed.replace(/^(https:\/\/)/i, ""));
    } else {
      setTargetUrl(v);
    }
  };

  const handleProtocolChange = (e) => setProtocol(e.target.value);

  // Basic host/path validator (allows domain names, localhost, IPv4, optional port and path)
  const targetValidator = (candidate) => {
    if (!candidate) return false;
    const trimmed = candidate.trim();
    // allow urls like: example.com, example.com/path, localhost:8000, 127.0.0.1:5000/path
    const hostRegex = /^(?:(?:localhost)|(?:\d{1,3}(?:\.\d{1,3}){3})|(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,})(?::\d+)?(?:\/.*)?$/;
    return hostRegex.test(trimmed);
  };

  // ---------- Submit ----------
  const handleSubmit = async (e) => {
    e.preventDefault();
    const raw = (targetUrl || "").trim();
    if (!raw) {
      setMessage("Please enter a URL to scan.");
      return;
    }

    // Validate the host/path portion (we handle protocol separately)
    if (!targetValidator(raw)) {
      setMessage("Invalid URL — please enter a valid domain, IP, or localhost (e.g. example.com, localhost:8000, 192.168.1.10/path).");
      return;
    }

    const full = `${protocol}${raw}`;

    setLoading(true);
    setMessage("⚠️ Don’t switch tabs or let the screen turn off!");
    setResults([]);
    setProgress({ open_url: 0, spider: 0, active_scan: 0 });

    try {
      const token = localStorage.getItem("access");
      const res = await fetch(`${API_BASE}/scan/`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "Authorization": `Bearer ${token}`
        },
        body: JSON.stringify({ target: full }),
        credentials: "include",
      });

      const safe = await safeJsonResponse(res);
      if (!safe.ok) {
        console.error("[StartScan] bad response:", safe.status, safe.raw);
        const errMsg = (safe.body && (safe.body.error || safe.body.details)) || safe.raw || "Server error";
        throw new Error(errMsg);
      }

      const data = safe.body;
      if (!data || !data.scan_id) throw new Error("Invalid response from server (no scan_id)");

      localSetScanId(data.scan_id);
      if (typeof contextSetScanId === "function") contextSetScanId(data.scan_id);
      setScanRunning(true);
      startPolling(data.scan_id);
    } catch (err) {
      console.error("startScan error:", err);
      setMessage(err.message || "Could not start scan");
      setLoading(false);
      setScanRunning(false);
    }
  };

  // ---------- Download ----------
  const handleDownload = async () => {
    const id = scanId;
    if (id) {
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
        a.download = `webapp_scan_${id}.pdf`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        window.URL.revokeObjectURL(url);
      } catch (err) {
        console.error("Download error:", err);
        setMessage("Failed to download PDF");
      }
    }
  };

  // ---------- Stop ----------
  const handleStop = () => {
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
    setLoading(false);
    setScanRunning(false);
    setMessage("⏹️ Scan stopped by user.");
  };

  const calcOverallProgress = () => {
    const values = Object.values(progress);
    if (values.length === 0) return 0;
    return Math.round(values.reduce((a, b) => a + b, 0) / values.length);
  };

  // Fetch history on mount
  useEffect(() => {
    refreshHistory();
    return () => {
      if (pollRef.current) {
        clearInterval(pollRef.current);
        pollRef.current = null;
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Warn & protect during scan
  useEffect(() => {
    if (!loading) return;

    const gameTimer = setTimeout(() => setShowGame(true), 5000);

    const onBeforeUnload = (e) => {
      e.preventDefault();
      e.returnValue = "A scan is running. Are you sure you want to leave?";
    };
    window.addEventListener("beforeunload", onBeforeUnload);

    const clickInterceptor = (e) => {
      const link = e.target.closest && e.target.closest("a");
      if (!link) return;
      e.preventDefault();
      leaveEventRef.current = e;
      setShowConfirmLeave(true);
    };
    document.addEventListener("click", clickInterceptor, true);

    return () => {
      clearTimeout(gameTimer);
      window.removeEventListener("beforeunload", onBeforeUnload);
      document.removeEventListener("click", clickInterceptor, true);
      if (pollRef.current) {
        clearInterval(pollRef.current);
        pollRef.current = null;
      }
    };
  }, [loading]);

  const handleConfirmLeave = () => {
    setShowConfirmLeave(false);
    const e = leaveEventRef.current;
    if (e && e.target.href) {
      window.location.href = e.target.href;
    }
  };

  const handleCancelLeave = () => {
    setShowConfirmLeave(false);
    leaveEventRef.current = null;
  };

  return (
    <div className="webapp-container">
      {loading && <div className="active-scan-banner">⚠️ An active scan is running — please stay on this tab!</div>}

      <h4 className="title-nameee">Webapp Scanner</h4>

      <form onSubmit={handleSubmit}>
        <div className="form-row">
          <label className="url">Target URL:</label>

          <div
            style={{
              display: "flex",
              alignItems: "center",
              width: "100%",
              gap: 8,
            }}
          >
            {/* 20% width */}
            <select
              style={{
                flex: "0 0 10%",
              }}
              value={protocol}
              onChange={handleProtocolChange}
              aria-label="Protocol selector"
            >
              <option value="http://">http://</option>
              <option value="https://">https://</option>
            </select>

            {/* 80% width */}
            <input
              style={{
                flex: "0 0 86.5%",
              }}
              type="text"
              value={targetUrl}
              onChange={handleTargetChange}
              placeholder="example.com or localhost:8000/path"
              aria-label="Target host and path"
            />
          </div>
        </div>

        <div className="form-row" style={{ display: "flex", gap: 8 }}>
          <button type="submit" disabled={loading}>
            {loading ? "Scanning..." : "Start Scan"}
          </button>

          <button
            type="button"
            onClick={handleDownload}
            disabled={!results.length}
          >
            Download PDF
          </button>

          {loading && (
            <button
              type="button"
              onClick={handleStop}
              style={{ backgroundColor: "red", color: "#fff" }}
            >
              Stop Scan
            </button>
          )}
        </div>
      </form>


      {loading && (
        <div className="progress-section">
          <div className="progress-summary"><p>Progress: {calcOverallProgress()}%</p></div>
          <div className="progress-bar-wrapper"><div className="progress-bar-fill" style={{ width: `${calcOverallProgress()}%` }}></div></div>

          <div className="progress-stages">
            {Object.keys(prettyStageLabel).map((key) => (
              <div key={key} className="stage">
                <span className="stage-label">{prettyStageLabel[key]}</span>
                <span className="stage-value">{progress[key] || 0}%</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {message && <p className={message.toLowerCase().includes("error") ? "error" : "success"}>{message}</p>}

      {results.length > 0 && (
        <div className="results-table-wrapper" style={{ marginTop: 20 }}>
          <h2 className="hasehase">Scan Results</h2>
          <div className="results-table-container">
            <table className="zap-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Alert</th>
                  <th>Risk</th>
                  <th>URL</th>
                  <th>Param</th>
                  <th>CWE</th>
                  <th>Suggestion</th>
                </tr>
              </thead>
              <tbody>
                {results.map((r, i) => (
                  <tr key={i}>
                    <td>{i + 1}</td>
                    <td>{r.alert}</td>
                    <td className={`risk-${r.risk?.toLowerCase() || "info"}`}>{r.risk}</td>
                    <td className="truncate-cell" title={r.url}>{r.url}</td>
                    <td>{r.param}</td>
                    <td>{r.cweid}</td>
                    <td className="truncate-cell" title={r.suggestion}>{r.suggestion}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {scanHistory.length > 0 && (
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
                {scanHistory.slice(0, visibleCount).map((scan, idx) => {
                  const dt = new Date(scan.created_at || scan.started_at || scan.timestamp);
                  return (
                    <tr key={scan.id || scan.scan_id}>
                      <td>{idx + 1}</td>
                      <td className="url-cell">{scan.target}</td>
                      <td className="status-cell">{scan.status}</td>
                      <td>{dt.toLocaleDateString()} {dt.toLocaleTimeString()}</td>
                      <td>
                        <button className="download-btn" onClick={() => window.open(`${API_BASE}/download-pdf/${scan.id || scan.scan_id}/`, "_blank")}>View PDF</button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {scanHistory.length > visibleCount && <button className="expand-btnn" onClick={() => setVisibleCount((prev) => prev + 5)}>Load More</button>}
        </div>
      )}

      {showConfirmLeave && (
        <div className="modal-backdrop">
          <div className="modal">
            <p>A scan is running. Leaving will stop it. Continue?</p>
            <div style={{ display: "flex", gap: 10, marginTop: 8 }}>
              <button onClick={handleConfirmLeave}>Yes</button>
              <button onClick={handleCancelLeave}>No</button>
            </div>
          </div>
        </div>
      )}

      <GameModal open={showGame} onClose={() => setShowGame(false)} />
    </div>
  );
};

export default WebAppScanner;
