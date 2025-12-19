import React, { useState, useEffect } from "react";
import axios from "axios";
import "../../styles/domainscanner.css";
import GameModal from "../../components/Game/GameModal";

const DomainScanner = () => {
  const [domain, setDomain] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [showGame, setShowGame] = useState(false);
  const [history, setHistory] = useState([]);
  const [visibleCount, setVisibleCount] = useState(5);

  // --- Fetch History ---
  useEffect(() => {
    fetchHistory();
  }, []);

  const fetchHistory = async () => {
    try {
      const token = localStorage.getItem("access");
      const res = await axios.get("http://127.0.0.1:8000/api/domainscanner/past/", {
        headers: { "Authorization": `Bearer ${token}` }
      });
      setHistory(res.data);
    } catch (err) {
      console.error("Error fetching history:", err);
    }
  };

  useEffect(() => {
    if (loading) {
      const timer = setTimeout(() => setShowGame(true), 5000);
      return () => clearTimeout(timer);
    }
  }, [loading]);

  const handleScan = async () => {
    setLoading(true);
    setResult(null);
    try {
      const token = localStorage.getItem("access");
      const res = await axios.post("http://127.0.0.1:8000/api/domainscanner/scan/",
        { domain },
        { headers: { "Authorization": `Bearer ${token}` } }
      );
      setResult(res.data);
      fetchHistory();
    } catch (error) {
      setResult({ error: error.message });
    }
    setLoading(false);
  };

  const handleDownload = async (domainName) => {
    try {
      const token = localStorage.getItem("access");
      const res = await axios.post(
        "http://127.0.0.1:8000/api/domainscanner/scan/",
        { domain: domainName, download_pdf: true },
        {
          responseType: "blob",
          headers: { "Authorization": `Bearer ${token}` }
        }
      );
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement("a");
      link.href = url;
      link.setAttribute("download", `${domainName}_report.pdf`);
      document.body.appendChild(link);
      link.click();
      link.remove();
    } catch {
      alert("Failed to download PDF");
    }
  };

  const visibleHistory = history.slice(0, visibleCount);

  return (
    <div className="scanner-container">
      <h3 className="title-name">Domain Scanner</h3>

      <div className="scanner-form">
        <label className="url">Target URL:</label>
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

      {result && (
        <div className="result">
          <pre>{JSON.stringify(result, null, 2)}</pre>
          <button onClick={() => handleDownload(domain)}>📥 Download PDF Report</button>
        </div>
      )}

      {/* --- Past Scans History --- */}
      <div className="past-scans-container">
        <h3 className="history-title">Scan History</h3>
        {visibleHistory.length === 0 ? (
          <p>No past scans available.</p>
        ) : (
          <div className="table-wrapper">
            <table className="past-scans-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Domain</th>
                  <th>IP</th>
                  <th>Status</th>
                  <th>Date</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {visibleHistory.map((scan, idx) => (
                  <tr key={idx}>
                    <td data-label="#">{idx + 1}</td>
                    <td data-label="Domain">{scan.domain}</td>
                    <td data-label="IP">{scan.ip || "N/A"}</td>
                    <td data-label="Status">{scan.status_code || "N/A"}</td>
                    <td data-label="Date">{new Date(scan.created_at).toLocaleString()}</td>
                    <td data-label="Action">
                      <button
                        className="download-btn"
                        onClick={() => handleDownload(scan.domain)}
                      >
                        View PDF
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {visibleCount < history.length && (
          <button
            className="expand-btnn"
            onClick={() => setVisibleCount((prev) => prev + 5)}
          >
            Load More
          </button>
        )}
      </div>

      <GameModal open={showGame} onClose={() => setShowGame(false)} />
    </div>
  );
};

export default DomainScanner;
