import React, { useState, useEffect, useRef } from "react";
import "../../styles/webappscanner.css";
import { useScan } from "../../context/ScanContext";
import GameModal from "../../components/Game/GameModal";

const prettyStageLabel = {
  open_url: "Open URL",
  spider: "Spider Scan",
  active_scan: "Active Scan",
};

const WebAppScanner = () => {
  const { setScanRunning, setScanId } = useScan();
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

  // Fetch history
  useEffect(() => {
    refreshHistory();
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

  // polling
  const startPolling = (id) => {
    if (pollRef.current) clearInterval(pollRef.current);

    pollRef.current = setInterval(async () => {
      try {
        const r = await fetch(`http://localhost:8000/api/webappscanner/status/${id}/`);
        if (!r.ok) return;
        const d = await r.json();

        if (d.progress) {
          updateProgressSafely(
            d.progress.reduce((acc, p) => {
              acc[p.stage] = p.status;
              return acc;
            }, {})
          );
        }

        if (d.status === "finished") {
          setResults(d.results || []);
          setMessage(`✅ Scan finished: ${d.results ? d.results.length : 0} alerts`);
          setLoading(false);
          setScanRunning(false);
          clearInterval(pollRef.current);
          pollRef.current = null;
          refreshHistory();
        } else if (d.status === "error") {
          setMessage(`❌ Scan error: ${d.details}`);
          setLoading(false);
          setScanRunning(false);
          clearInterval(pollRef.current);
          pollRef.current = null;
        }
      } catch {
        // Ignore network flukes
      }
    }, 1500);
  };

  const refreshHistory = async () => {
    try {
      const res = await fetch("http://localhost:8000/api/webappscanner/history/");
      const data = await res.json();
      setScanHistory(Array.isArray(data) ? data : data.scans || []);
    } catch (err) {
      console.error("Error fetching history:", err);
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!targetUrl.trim()) {
      setMessage("Please enter a URL to scan.");
      return;
    }

    setLoading(true);
    setMessage("⚠️ Don’t switch tabs or let the screen turn off!");
    setResults([]);
    setProgress({ open_url: 0, spider: 0, active_scan: 0 });

    try {
      const res = await fetch("http://localhost:8000/api/webappscanner/scan/", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: targetUrl }),
        credentials: "include",
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Failed to start scan");

      setScanId(data.scan_id);
      localSetScanId(data.scan_id);
      setScanRunning(true);
      startPolling(data.scan_id);
    } catch (err) {
      setMessage(err.message || "Could not start scan");
      setLoading(false);
      setScanRunning(false);
    }
  };

  const handleDownload = () => {
    if (scanId) {
      window.open(`http://localhost:8000/api/webappscanner/download-pdf/${scanId}/`, "_blank");
    }
  };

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

  return (
    <div className="webapp-container">
      {/* ⚠️ Top Sticky Warning Banner */}
      {loading && (
        <div className="active-scan-banner">
          ⚠️ An active scan is running — please stay on this tab!
        </div>
      )}

      <h4 className="title-nameee">Webapp Scanner</h4>

      <form onSubmit={handleSubmit}>
        <div className="form-row">
          <label className="url">Target URL:</label>
          <input
            type="text"
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            placeholder="https://example.com"
          />
        </div>

        <div className="form-row" style={{ display: "flex", gap: 8 }}>
          <button type="submit" disabled={loading}>
            {loading ? "Scanning..." : "Start Scan"}
          </button>
          <button type="button" onClick={handleDownload} disabled={!results.length}>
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

      {/* 🔄 Progress Bar Section */}
      {loading && (
        <div className="progress-section">
          <div className="progress-summary">
            <p>Progress: {calcOverallProgress()}%</p>
          </div>
          <div className="progress-bar-wrapper">
            <div
              className="progress-bar-fill"
              style={{ width: `${calcOverallProgress()}%` }}
            ></div>
          </div>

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

      {message && (
        <p className={message.toLowerCase().includes("error") ? "error" : "success"}>{message}</p>
      )}

      {/* Results Table */}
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
                    <td className="truncate-cell" title={r.url}>
                      {r.url}
                    </td>
                    <td>{r.param}</td>
                    <td>{r.cweid}</td>
                    <td className="truncate-cell" title={r.suggestion}>
                      {r.suggestion}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* History Section */}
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
                  const dt = new Date(scan.created_at || scan.timestamp);
                  return (
                    <tr key={scan.id || scan.scan_id}>
                      <td>{idx + 1}</td>
                      <td className="url-cell">{scan.target}</td>
                      <td className="status-cell">{scan.status}</td>
                      <td>
                        {dt.toLocaleDateString()} {dt.toLocaleTimeString()}
                      </td>
                      <td>
                        <button
                          className="download-btn"
                          onClick={() =>
                            window.open(
                              `http://localhost:8000/api/webappscanner/download-pdf/${
                                scan.id || scan.scan_id
                              }/`,
                              "_blank"
                            )
                          }
                        >
                          View PDF
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {scanHistory.length > visibleCount && (
            <button
              className="expand-btnn"
              onClick={() => setVisibleCount((prev) => prev + 5)}
            >
              Load More
            </button>
          )}
        </div>
      )}

      {/* Confirm Leave Modal */}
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

      {/* Game Modal */}
      <GameModal open={showGame} onClose={() => setShowGame(false)} />
    </div>
  );
};

export default WebAppScanner;
