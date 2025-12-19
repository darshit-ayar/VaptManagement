// frontend-fixed/src/features/sslscanner/SSLScanner.jsx
import React, { useState, useEffect } from "react";
import axios from "axios";
import "../../styles/sslscanner.css";
import GameModal from "../../components/Game/GameModal";

const SSLScanner = () => {
  const [domain, setDomain] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [showGame, setShowGame] = useState(false);
  const [history, setHistory] = useState([]);
  const [visibleCount, setVisibleCount] = useState(5);

  useEffect(() => {
    fetchHistory();
  }, []);

  useEffect(() => {
    if (loading) {
      const timer = setTimeout(() => setShowGame(true), 5000);
      return () => clearTimeout(timer);
    }
  }, [loading]);

  const fetchHistory = async () => {
    try {
      const token = localStorage.getItem("access");
      const res = await axios.get("http://127.0.0.1:8000/api/sslscanner/history/", {
        headers: { "Authorization": `Bearer ${token}` }
      });
      // Expecting an array of past scans from backend
      setHistory(Array.isArray(res.data) ? res.data : []);
    } catch (err) {
      console.error("Error fetching SSL history:", err);
      // Keep history as-is on error
    }
  };

  const handleScan = async () => {
    if (!domain) return alert("Enter a domain (example.com)");
    setLoading(true);
    setResult(null);
    try {
      const token = localStorage.getItem("access");
      const res = await axios.post("http://127.0.0.1:8000/api/sslscanner/scan/",
        { domain },
        { headers: { "Authorization": `Bearer ${token}` } }
      );
      setResult(res.data);

      // If backend returns an object representing saved scan, refresh history
      // Otherwise push local entry (fallback)
      if (res.data?.saved && res.data?.scan) {
        fetchHistory();
      } else {
        setHistory(prev => [{ domain, data: res.data, created_at: new Date().toISOString() }, ...prev]);
      }
    } catch (error) {
      setResult({ error: error.response?.data?.error || error.message });
    }
    setLoading(false);
  };

  // Download handler supports two cases:
  // 1) history item contains pdf_base64
  // 2) request server endpoint to return blob PDF (download_pdf flag)
  const handleDownloadFromBase64 = (pdf_base64, domainName) => {
    if (!pdf_base64) return alert("No PDF available");
    const binary = atob(pdf_base64);
    const len = binary.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) bytes[i] = binary.charCodeAt(i);
    const blob = new Blob([bytes], { type: "application/pdf" });
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.setAttribute("download", `${domainName.replace(/\./g, '_')}_ssl_report.pdf`);
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
  };


  const handleDownload = async (historyItem) => {
    // If history item already has base64 PDF, use it
    if (historyItem?.data?.pdf_base64) {
      return handleDownloadFromBase64(historyItem.data.pdf_base64, historyItem.domain || domain);
    }

    // If current result has pdf_base64
    if (historyItem === "current" && result?.pdf_base64) {
      return handleDownloadFromBase64(result.pdf_base64, domain);
    }

    // Otherwise request server to produce blob
    try {
      const targetDomain = historyItem?.domain || domain;
      if (!targetDomain) return alert("No domain to download for.");
      const token = localStorage.getItem("access");
      const res = await axios.post(
        "http://127.0.0.1:8000/api/sslscanner/scan/",
        { domain: targetDomain, download_pdf: true },
        {
          responseType: "blob",
          headers: { "Authorization": `Bearer ${token}` }
        }
      );
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement("a");
      link.href = url;
      link.setAttribute("download", `${targetDomain.replace(/\./g, '_')}_ssl_report.pdf`);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      console.error("PDF download failed:", err);
      alert("Failed to download PDF. Check server logs or try scanning again.");
    }
  };

  const visibleHistory = history.slice(0, visibleCount);

  return (
    <div className="scanner-container">
      <h3 className="title-name">SSL Scanner</h3>

      <div className="scanner-form">
        <label className="url">Domain:</label>
        <input
          type="text"
          placeholder="Enter domain (example.com)"
          value={domain}
          onChange={(e) => setDomain(e.target.value)}
        />
        <button onClick={handleScan} disabled={loading}>
          {loading ? "Scanning..." : "Scan"}
        </button>
      </div>

      {/* Current Scan Result */}
      {result && (
        <div className="result">
          {result.error ? (
            <div style={{ color: "crimson" }}>{result.error}</div>
          ) : (
            <>
              <h4 className="results-title">Current Scan</h4>

              <table className="result-table">
                <tbody>
                  <tr>
                    <td className="key">Domain</td>
                    <td>{result.result?.domain || domain}</td>
                  </tr>
                  <tr>
                    <td className="key">Issuer</td>
                    <td>{result.result?.issuer || "N/A"}</td>
                  </tr>
                  <tr>
                    <td className="key">Subject</td>
                    <td>{result.result?.subject || "N/A"}</td>
                  </tr>
                  <tr>
                    <td className="key">Valid From</td>
                    <td>{result.result?.valid_from || "N/A"}</td>
                  </tr>
                  <tr>
                    <td className="key">Valid To</td>
                    <td>{result.result?.valid_to || "N/A"}</td>
                  </tr>
                  <tr>
                    <td className="key">Handshake TLS</td>
                    <td>{result.result?.tls_version || "N/A"}</td>
                  </tr>
                  <tr>
                    <td className="key">Supported TLS</td>
                    <td>{(result.result?.supported_tls_versions || []).join(", ") || "N/A"}</td>
                  </tr>
                  <tr>
                    <td className="key">SANs</td>
                    <td>{(result.result?.subject_alt_names || []).join(", ") || "N/A"}</td>
                  </tr>
                </tbody>
              </table>

              <h4 style={{ marginTop: 12 }}>Vulnerabilities</h4>
              {result.result?.vulnerabilities && result.result.vulnerabilities.length ? (
                <ul className="vuln-list">
                  {result.result.vulnerabilities.map((v, idx) => (
                    <li key={idx}>
                      <b>[{(v.priority || "info").toUpperCase()}]</b> {v.desc} {v.suggestion ? ` — ${v.suggestion}` : ""}
                    </li>
                  ))}
                </ul>
              ) : (
                <div>No vulnerabilities detected.</div>
              )}

              <div style={{ marginTop: 12 }}>
                <button className="download-btn" onClick={() => handleDownload("current")}>
                  📥 Download PDF Report
                </button>
              </div>
            </>
          )}
        </div>
      )}

      {/* Scan History (fetched from backend) */}
      <div className="history-wrapper">
        <h3 className="results-title">Past Scan History</h3>
        {visibleHistory.length === 0 ? (
          <p>No past scans available.</p>
        ) : (
          <table className="history-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Domain</th>
                <th>Valid To</th>
                <th>Status</th>
                <th>Scanned At</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {visibleHistory.map((scan, idx) => (
                <tr key={idx}>
                  <td>{idx + 1}</td>
                  <td>{scan.domain}</td>
                  <td>{scan.result_json?.valid_to || "N/A"}</td>
                  <td>{scan.result_json?.vulnerabilities?.length ? "Vulnerable" : "OK"}</td>
                  <td>{scan.scan_date ? new Date(scan.scan_date).toLocaleString() : new Date().toLocaleString()}</td>
                  <td>
                    <button onClick={() => handleDownloadFromBase64(scan.pdf_report, scan.domain)}><b>View PDF</b></button>
                  </td>
                </tr>
              ))}
            </tbody>

          </table>
        )}

        {visibleCount < history.length && (
          <div className="expand-container">
            <button className="expand-btn" onClick={() => setVisibleCount((prev) => prev + 5)}>
              Show More
            </button>
          </div>
        )}
      </div>

      <GameModal open={showGame} onClose={() => setShowGame(false)} />
    </div>
  );
};

export default SSLScanner;
