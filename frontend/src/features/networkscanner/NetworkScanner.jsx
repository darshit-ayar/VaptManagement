// src/features/networkscanner/NetworkScanner.js
import React, { useState, useEffect, useRef } from "react";
import "../../styles/webappscanner.css";

const API_BASE = "http://localhost:8000/api/networkscanner";
const SCAN_URL = `${API_BASE}/scan/`;
const STATUS_URL = (id) => `${API_BASE}/scan-status/${id}/`;
const RESULT_URL = (id) => `${API_BASE}/scan-result/${id}/`;
const PAST_URL = `${API_BASE}/past/`;
const DOWNLOAD_JSON_BASE = `${API_BASE}/download-json/`;
const DOWNLOAD_PDF_BASE = `${API_BASE}/download-pdf/`;

function isIPv4(s) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split(".").every(p => +p >= 0 && +p <= 255);
}
function isCIDR(s) {
  try {
    const [ip, bits] = s.split("/");
    return isIPv4(ip) && Number(bits) >= 0 && Number(bits) <= 32;
  } catch { return false; }
}
function isDomain(s) {
  return /^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$/.test(s);
}

// ---------- helper utilities ----------
function stripHtml(s) {
  if (!s) return "";
  return s.replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim();
}

/**
 * Parse fetch response in a safe way:
 * - If content-type is JSON -> return parsed JSON
 * - If content-type is PDF/stream -> return { __isBlob: true, blob }
 * - Otherwise throw an Error with readable message (HTML stripped)
 */
async function parseFetchResponse(res) {
  const ct = (res.headers.get("content-type") || "").toLowerCase();
  if (ct.includes("application/json")) {
    return await res.json();
  }
  if (ct.includes("application/pdf") || ct.includes("application/octet-stream")) {
    const blob = await res.blob();
    return { __isBlob: true, blob };
  }
  // fallback: read as text and throw
  const text = await res.text();
  const cleaned = stripHtml(text).slice(0, 2000) || `HTTP ${res.status}`;
  throw new Error(cleaned);
}

// used when we don't want exceptions but want to gracefully handle non-OK responses
async function fetchJsonOrText(res) {
  try {
    return await parseFetchResponse(res);
  } catch (err) {
    // If server returned a JSON-like string but with non-JSON content-type, try JSON.parse
    try {
      const txt = await res.text();
      const maybe = JSON.parse(txt);
      return maybe;
    } catch (_) {
      throw err;
    }
  }
}

// ---------- component ----------
export default function NetworkScanner() {
  const [mode, setMode] = useState("ip"); // ip | domain
  const [target, setTarget] = useState("");
  const [ports, setPorts] = useState("1-1024");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [currentResult, setCurrentResult] = useState(null);
  const [currentScanId, setCurrentScanId] = useState(null);
  const [progress, setProgress] = useState({ completed: 0, total: 0, message: "", status: "" });
  const [history, setHistory] = useState([]);
  const [visibleCount, setVisibleCount] = useState(5);

  const mounted = useRef(true);
  const pollIntervalRef = useRef(null);
  const resultsRef = useRef(null);

  useEffect(() => {
    mounted.current = true;
    fetchHistory();
    return () => {
      mounted.current = false;
      stopPolling();
    };
  }, []);

  // fetch past scans (for history table)
  async function fetchHistory() {
    try {
      const token = localStorage.getItem("access");
      const res = await fetch(PAST_URL, {
        headers: {
          "Authorization": `Bearer ${token}`
        }
      });
      if (!res.ok) {
        const txt = await res.text();
        console.error("Failed to fetch history:", stripHtml(txt));
        return;
      }
      const arr = await parseFetchResponse(res); // should be JSON
      if (mounted.current) setHistory(Array.isArray(arr) ? arr : []);
    } catch (e) {
      console.error("fetchHistory error:", e);
    }
  }

  function placeholderForMode() {
    if (mode === "ip") return "e.g. 192.168.1.1";
    if (mode === "domain") return "e.g. example.com";
    return "e.g. 192.168.1.0/24";
  }

  function validateBeforeScan() {
    const t = (target || "").trim();
    if (!t) {
      setError("Target is required.");
      return false;
    }
    if (mode === "ip" && !isIPv4(t)) { setError("Enter a valid IPv4 address (e.g., 192.168.1.1)."); return false; }
    if (mode === "domain" && !isDomain(t)) { setError("Enter a valid domain (e.g., example.com)."); return false; }
    if (!ports || ports.trim() === "") { setError("Ports are required."); return false; }
    if (!/^[0-9,\-\s]+$/.test(ports)) { setError("Ports must be like '1-1024' or '22,80,443'."); return false; }
    setError("");
    return true;
  }

  function startPolling(scanId) {
    stopPolling();
    pollIntervalRef.current = setInterval(async () => {
      try {
        const token = localStorage.getItem("access");
        const res = await fetch(STATUS_URL(scanId), {
          headers: {
            "Authorization": `Bearer ${token}`
          }
        });
        if (!res.ok) {
          const txt = await res.text();
          console.error("Status fetch failed:", stripHtml(txt));
          stopPolling();
          setLoading(false);
          setError(stripHtml(txt).slice(0, 300) || "Status fetch failed");
          return;
        }
        const j = await parseFetchResponse(res);
        if (!mounted.current) return;
        setProgress({ completed: j.progress || 0, total: j.progress_total || 0, message: j.progress_message || "", status: j.status || "" });
        if (j.status === "completed" || j.status === "failed") {
          stopPolling();
          // fetch full result
          try {
            const rres = await fetch(RESULT_URL(scanId), {
              headers: {
                "Authorization": `Bearer ${token}`
              }
            });
            if (rres.ok) {
              const rr = await parseFetchResponse(rres);
              setCurrentResult(rr);
              setCurrentScanId(scanId);
              scrollToResults();
              fetchHistory();
            } else {
              const txt = await rres.text();
              console.error("Failed to fetch result:", stripHtml(txt));
              setError(stripHtml(txt).slice(0, 300));
            }
          } catch (e) {
            console.error("fetch result error:", e);
            setError(e.message || "Failed to fetch scan result");
          }
          setLoading(false);
        }
      } catch (e) {
        console.error("poll error", e);
      }
    }, 1000);
  }

  function stopPolling() {
    if (pollIntervalRef.current) {
      clearInterval(pollIntervalRef.current);
      pollIntervalRef.current = null;
    }
  }

  function scrollToResults() {
    setTimeout(() => {
      if (resultsRef.current) resultsRef.current.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 150);
  }

  async function handleScan(ev) {
    ev && ev.preventDefault();
    if (!validateBeforeScan()) return;
    setError("");
    setLoading(true);
    setCurrentResult(null);
    setCurrentScanId(null);
    setProgress({ completed: 0, total: 0, message: "Queued", status: "pending" });

    try {
      const payload = {
        target: target,
        ports,
      };
      const token = localStorage.getItem("access");
      const res = await fetch(SCAN_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${token}`
        },
        body: JSON.stringify(payload),
      });

      if (res.status === 202) {
        // success: parse JSON safely
        const j = await parseFetchResponse(res);
        const scanId = j.scan_id;
        setCurrentScanId(scanId);
        startPolling(scanId);
      } else {
        // try to extract a helpful error message (handles HTML error pages too)
        const text = await res.text();
        // if backend returned JSON string but wrong content-type, attempt parse:
        let parsedMsg = null;
        try {
          const maybe = JSON.parse(text);
          parsedMsg = maybe.error || maybe.message || JSON.stringify(maybe);
        } catch (_) {
          parsedMsg = stripHtml(text);
        }
        throw new Error(parsedMsg || `Scan request failed (status ${res.status})`);
      }
    } catch (err) {
      console.error(err);
      setError(err.message || "Scan error");
      setLoading(false);
      stopPolling();
    }
  }

  async function handleViewHistory(scan) {
    try {
      const token = localStorage.getItem("access");
      const res = await fetch(RESULT_URL(scan.id), {
        headers: {
          "Authorization": `Bearer ${token}`
        }
      });
      if (!res.ok) {
        const txt = await res.text();
        setError(stripHtml(txt).slice(0, 300) || "Failed to fetch scan");
        return;
      }
      const j = await parseFetchResponse(res);
      setCurrentResult(j);
      setCurrentScanId(scan.id);
      setProgress({ completed: j.progress || 0, total: j.progress_total || 0, message: j.progress_message || "", status: j.status || "" });
      scrollToResults();
    } catch (e) {
      console.error(e);
      setError(e.message || "Failed to load scan result");
    }
  }

  async function handleDownloadJSON(scanId) {
    if (!scanId) return alert("No scan id");
    try {
      const token = localStorage.getItem("access");
      const res = await fetch(`${DOWNLOAD_JSON_BASE}${scanId}/`, {
        headers: {
          "Authorization": `Bearer ${token}`
        }
      });
      if (!res.ok) throw new Error("Failed to fetch JSON");
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `scan_${scanId}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      console.error(e);
      alert("Download JSON failed: " + (e.message || ""));
    }
  }

  function handleDownloadPDF(scanId) {
    if (!scanId) return alert("No scan id");
    // open a new tab which will either download PDF or show an HTML error page (handled by browser)
    window.open(`${DOWNLOAD_PDF_BASE}${scanId}/`, "_blank");
  }

  // Render helpers
  function renderHostTable(hosts) {
    if (!Array.isArray(hosts) || hosts.length === 0) {
      return <div className="no-results">No results to show.</div>;
    }
    return hosts.map((h, idx) => {
      const portsList = h.ports || h.open_ports || [];
      return (
        <div key={idx} className="host-block" style={{ border: "1px solid #222", padding: 12, marginBottom: 12, borderRadius: 8 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
            <div>
              <strong>{h.host || h.ip || `host-${idx}`}</strong>
              <div style={{ fontSize: 12, color: "#999" }}>
                {h.ip ? `IP: ${h.ip}` : ""} {h.http && h.http.status_code ? ` | HTTP ${h.http.status_code}` : ""}
              </div>
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              {currentScanId && <button onClick={() => handleDownloadJSON(currentScanId)}>Download JSON</button>}
              {currentScanId && <button onClick={() => handleDownloadPDF(currentScanId)}>Download PDF</button>}
            </div>
          </div>

          <div className="host-ports">
            <table style={{ width: "100%", borderCollapse: "collapse" }}>
              <thead>
                <tr style={{ textAlign: "left", background: "#1DB9FF" }}>
                  <th style={{ padding: 8 }}>Port</th>
                  <th style={{ padding: 8 }}>Proto</th>
                  <th style={{ padding: 8 }}>State</th>
                  <th style={{ padding: 8 }}>Service</th>
                </tr>
              </thead>
              <tbody>
                {portsList.length === 0 ? (
                  <tr><td style={{ padding: 8 }} colSpan={4}>No open ports.</td></tr>
                ) : (
                  portsList.map((p, i) => (
                    <tr key={i} style={{ borderTop: "1px solid #eee" }}>
                      <td style={{ padding: 8 }}>{p.port}</td>
                      <td style={{ padding: 8 }}>{p.protocol}</td>
                      <td style={{ padding: 8 }}>{p.state}</td>
                      <td style={{ padding: 8 }}>{p.name || p.product || "-"}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      );
    });
  }

  function ProgressBar({ completed, total, message, status }) {
    const pct = total ? Math.round((completed / total) * 100) : (status === "completed" ? 100 : 0);
    return (
      <div style={{ marginTop: 12, marginBottom: 12 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
          <div style={{ fontSize: 13 }}>{message || "Progress"}</div>
          <div style={{ fontSize: 12, color: "#666" }}>{pct}%</div>
        </div>
        <div style={{ background: "#eee", height: 10, borderRadius: 6, overflow: "hidden" }}>
          <div style={{ width: `${pct}%`, height: 10, background: "#2b85ff", transition: "width .4s" }} />
        </div>
      </div>
    );
  }

  return (
    <div className="networkscanner-container scanner-container" style={{ maxWidth: 980, margin: "0 auto", padding: 16 }}>
      <h3 className="title-name">Network Scanner</h3>

      <form className="scanner-form" onSubmit={handleScan} style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
        <select value={mode} onChange={(e) => { setMode(e.target.value); setTarget(""); }}>
          <option value="ip">IP</option>
          <option value="domain">Domain</option>
        </select>

        <input
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder={placeholderForMode()}
          style={{ minWidth: 260, padding: 8 }}
        />

        <input
          value={ports}
          onChange={(e) => setPorts(e.target.value)}
          placeholder="Ports e.g. 1-1024 or 22,80,443"
          style={{ width: 180, padding: 8 }}
        />

        <button type="submit" disabled={loading} style={{ padding: "8px 12px" }}>
          {loading ? "Scanning…" : "Start Deep Scan"}
        </button>


      </form>

      {error && <div className="error-message" style={{ marginTop: 8, color: "crimson" }}>{error}</div>}

      <div style={{ marginTop: 18 }}>
        <h4 style={{ marginBottom: 6 }}>Scan Progress</h4>
        <ProgressBar completed={progress.completed} total={progress.total} message={progress.message} status={progress.status} />
      </div>

      <div ref={resultsRef} className="current-result" style={{ marginTop: 18 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <h4>Current Scan Result</h4>
        </div>
        {currentResult ? renderHostTable(currentResult.hosts || currentResult.hosts || (currentResult.hosts === undefined ? currentResult : [])) : <div className="hint">No current result. Run a scan or click View in history.</div>}
      </div>

      <div className="history-wrapper" style={{ marginTop: 20 }}>
        <h4>Scan History</h4>

        {history.length === 0 ? (
          <p>No past scans available.</p>
        ) : (
          <table className="history-table" style={{ width: "100%", borderCollapse: "collapse" }}>
            <thead>
              <tr style={{ textAlign: "left" }}>
                <th style={{ padding: 8 }}>Target</th>
                <th style={{ padding: 8 }}>Hosts</th>
                <th style={{ padding: 8 }}>Open Ports</th>
                <th style={{ padding: 8 }}>Date</th>
                <th style={{ padding: 8 }}>Status</th>
                <th style={{ padding: 8 }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {history.slice(0, visibleCount).map((h, idx) => (
                <tr key={idx} style={{ borderTop: "1px solid #e6e6e6" }}>
                  <td style={{ padding: 8 }}>{h.target_raw || h.normalized_target}</td>
                  <td style={{ padding: 8 }}>{h.total_hosts ?? "-"}</td>
                  <td style={{ padding: 8 }}>{h.total_open_ports ?? "-"}</td>
                  <td style={{ padding: 8 }}>{h.created_at ? new Date(h.created_at).toLocaleString() : "-"}</td>
                  <td style={{ padding: 8 }}>{h.status}</td>
                  <td style={{ padding: 8, display: "flex", gap: 8 }}>
                    <button onClick={() => handleViewHistory(h)}><b>View</b></button>
                    <button onClick={() => handleDownloadJSON(h.id)}><b>Download JSON</b></button>
                    <button onClick={() => handleDownloadPDF(h.id)}><b>Download PDF</b></button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        {visibleCount < history.length && (
          <div style={{ marginTop: 10 }}>
            <button onClick={() => setVisibleCount(v => v + 5)}>Show more</button>
          </div>
        )}
      </div>
    </div>
  );
}
