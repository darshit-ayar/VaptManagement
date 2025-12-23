import { Loader2 } from 'lucide-react';
import React, { useState, useEffect } from 'react';
import './ScheduledScans.css';

const ScheduledScans = () => {
    const [scans, setScans] = useState([]);
    const [loading, setLoading] = useState(true);
    const [loadingRunId, setLoadingRunId] = useState(null); // Track which scan is starting
    const [showModal, setShowModal] = useState(false);
    const [email, setEmail] = useState('');
    const [verificationCode, setVerificationCode] = useState('');
    const [, setIsEmailVerified] = useState(false);
    const [step, setStep] = useState('email'); // email, verify, schedule

    // New Schedule Form State
    const [formData, setFormData] = useState({
        target: '',
        frequency: 'weekly',
        scan_type_full: false,
        scan_type_webapp: false,
        scan_type_domain: false,
        scan_type_network: false,
        scan_type_api: false,
        scan_type_ssl: false,
        timezone: 'UTC',
        network_target: '',
        network_ports: '1-1024'
    });

    const [editingId, setEditingId] = useState(null);

    useEffect(() => {
        fetchScans();
    }, []);

    const fetchScans = async () => {
        try {
            const token = sessionStorage.getItem('access') || localStorage.getItem('access');
            const res = await fetch('http://localhost:8000/api/schedule/scans/', {
                headers: { 'Authorization': `Bearer ${token}` }
            });
            if (res.ok) {
                const data = await res.json();
                setScans(data);
            }
        } catch (error) {
            console.error("Failed to fetch schedules", error);
        } finally {
            setLoading(false);
        }
    };

    const handleDelete = async (id) => {
        if (!window.confirm("Are you sure you want to delete this schedule?")) return;
        const token = sessionStorage.getItem('access') || localStorage.getItem('access');
        const res = await fetch(`http://localhost:8000/api/schedule/scans/${id}/`, {
            method: 'DELETE',
            headers: { 'Authorization': `Bearer ${token}` }
        });
        if (res.ok) fetchScans();
        else alert("Failed to delete schedule.");
    };

    const handleEdit = (scan) => {
        setEditingId(scan.id);
        setFormData({
            target: scan.target,
            frequency: scan.frequency,
            scan_type_full: scan.scan_type_full,
            scan_type_webapp: scan.scan_type_webapp,
            scan_type_domain: scan.scan_type_domain,
            scan_type_network: scan.scan_type_network,
            scan_type_api: scan.scan_type_api,
            scan_type_ssl: scan.scan_type_ssl,
            scheduled_time: scan.scheduled_time || '',
            timezone: scan.timezone || 'UTC',
            network_target: scan.network_target || '',
            network_ports: scan.network_ports || '1-1024',
        });
        setEmail(scan.email);
        setIsEmailVerified(true); // Assume verified since it exists
        setStep('schedule');
        setShowModal(true);
    };

    const validateEmail = (email) => {
        return String(email)
            .toLowerCase()
            .match(
                /^(([^<>()[\]\\.,;:\s@"]+(\.[^<>()[\]\\.,;:\s@"]+)*)|(".+"))@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\])|(([a-zA-Z\-0-9]+\.)+[a-zA-Z]{2,}))$/
            );
    };

    const handleSendVerification = async () => {
        if (!validateEmail(email)) {
            alert("Please enter a valid email address.");
            return;
        }

        const token = sessionStorage.getItem('access') || localStorage.getItem('access');
        const res = await fetch('http://localhost:8000/api/schedule/verify-email/', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${token}`
            },
            body: JSON.stringify({ email })
        });
        if (res.ok) {
            setStep('verify');
        } else {
            alert("Failed to send verification code.");
        }
    };

    const handleVerifyCode = async () => {
        const token = sessionStorage.getItem('access') || localStorage.getItem('access');
        const res = await fetch('http://localhost:8000/api/schedule/confirm-email/', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${token}`
            },
            body: JSON.stringify({ email, token: verificationCode })
        });

        if (res.ok) {
            setIsEmailVerified(true);
            setStep('schedule');
        } else {
            alert("Invalid code or expired.");
        }
    };

    const isIpAddress = (str) => {
        // Simple regex for IPv4
        return /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(str);
    };

    const handleSaveSchedule = async () => {
        // Validation: Restrict IP input for non-Network scanners
        const targetIsIp = isIpAddress(formData.target);

        // If target is IP, we must ensure ONLY Network scan is selected, or that it's allowed?
        // User request: "disable option of entering ip as input in any other scanner except network scanner"
        // Interpretation: If target is IP, and any scanner OTHER than Network is selected, throw error?
        // Or if ANY scanner other than Network is selected, the Target cannot be IP.

        const otherScansSelected = formData.scan_type_webapp || formData.scan_type_domain || formData.scan_type_api || formData.scan_type_ssl;

        if (targetIsIp && otherScansSelected) {
            alert("IP addresses are not allowed for WebApp, Domain, API, or SSL scans. Please use a valid Domain/URL, or deselect those scan types.");
            return;
        }

        const token = sessionStorage.getItem('access') || localStorage.getItem('access');
        const payload = { ...formData, email: email };

        let url = 'http://localhost:8000/api/schedule/scans/';
        let method = 'POST';

        if (editingId) {
            url += `${editingId}/`;
            method = 'PUT';
        }

        const res = await fetch(url, {
            method: method,
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${token}`
            },
            body: JSON.stringify(payload)
        });

        if (res.ok) {
            setShowModal(false);
            fetchScans();
            resetForm();
        } else {
            const err = await res.json();
            alert("Error saving schedule: " + JSON.stringify(err));
        }
    };

    const resetForm = () => {
        setEditingId(null);
        setFormData({
            target: '',
            frequency: 'weekly',
            scan_type_full: false,
            scan_type_webapp: false,
            scan_type_domain: false,
            scan_type_network: false,
            scan_type_api: false,
            scan_type_ssl: false,
            scheduled_time: '',
            timezone: 'UTC',
        });
        setEmail('');
        setIsEmailVerified(false);
        setStep('email');
    };

    return (
        <div className="scheduled-scans-container">
            <div className="header-flex">
                <h2>Scheduled Scans</h2>
                <button className="create-btn" onClick={() => { resetForm(); setShowModal(true); }}>
                    + New Schedule
                </button>
            </div>

            {loading ? <p>Loading...</p> : (
                <div className="scans-list">
                    {scans.length === 0 ? <p className="empty-state">No active schedules.</p> : (
                        <table className="scans-table">
                            <thead>
                                <tr>
                                    <th>Target</th>
                                    <th>Frequency</th>
                                    <th>Next Run</th>
                                    <th>Status</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                {scans.map(s => (
                                    <tr key={s.id}>
                                        <td>{s.target}</td>
                                        <td>{s.frequency}</td>
                                        <td>{new Date(s.next_run).toLocaleString()}</td>
                                        <td>
                                            {s.is_running ? (
                                                <span className="status-badge running" style={{ backgroundColor: '#ffc107', color: '#000' }}>Ongoing</span>
                                            ) : (
                                                <span className={`status-badge ${s.is_active ? 'active' : 'inactive'}`}>{s.is_active ? 'Active' : 'Paused'}</span>
                                            )}
                                        </td>
                                        <td className="actions-cell">
                                            <button
                                                className="run-now-btn"
                                                disabled={loadingRunId === s.id}
                                                onClick={async () => {
                                                    setLoadingRunId(s.id);
                                                    const token = sessionStorage.getItem('access') || localStorage.getItem('access');
                                                    try {
                                                        const res = await fetch(`http://localhost:8000/api/schedule/scans/${s.id}/run_now/`, {
                                                            method: 'POST',
                                                            headers: { 'Authorization': `Bearer ${token}` }
                                                        });
                                                        if (res.ok) alert("Scan triggered! Check your inbox.");
                                                        else alert("Failed to trigger scan.");
                                                    } catch (e) {
                                                        alert("Error: " + e.message);
                                                    } finally {
                                                        setLoadingRunId(null);
                                                    }
                                                }}
                                            >
                                                {loadingRunId === s.id ? (
                                                    <>
                                                        <Loader2 className="animate-spin" size={16} /> Starting...
                                                    </>
                                                ) : "Run Now"}
                                            </button>
                                            <button className="edit-btn" onClick={() => handleEdit(s)}>Edit</button>
                                            <button className="delete-btn" onClick={() => handleDelete(s.id)}>Delete</button>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    )}
                </div>
            )}

            {showModal && (
                <div className="modal-overlay">
                    <div className="modal-content">
                        <button className="close-btn" onClick={() => setShowModal(false)}>×</button>

                        {step === 'email' && (
                            <div className="step-content">
                                <h3>Step 1: Verify Email</h3>
                                <p>We need to verify your email defined for receiving reports.</p>
                                <input
                                    type="email"
                                    placeholder="Enter your email"
                                    value={email}
                                    onChange={e => setEmail(e.target.value)}
                                />
                                <button onClick={handleSendVerification}>Send Code</button>
                            </div>
                        )}

                        {step === 'verify' && (
                            <div className="step-content">
                                <h3>Step 2: Enter Code</h3>
                                <p>Check your email for the verification code.</p>
                                <input
                                    type="text"
                                    placeholder="e.g. 123456"
                                    value={verificationCode}
                                    onChange={e => setVerificationCode(e.target.value)}
                                />
                                <button onClick={handleVerifyCode}>Verify</button>
                            </div>
                        )}

                        {step === 'schedule' && (
                            <div className="step-content">
                                <h3>{editingId ? 'Edit Schedule' : 'Configure Schedule'}</h3>
                                <div className="form-group">
                                    <label>Target URL / IP</label>
                                    <input
                                        type="text"
                                        value={formData.target}
                                        onChange={e => setFormData({ ...formData, target: e.target.value })}
                                    />
                                </div>
                                <div className="form-group">
                                    <label>Frequency</label>
                                    <select
                                        value={formData.frequency}
                                        onChange={e => setFormData({ ...formData, frequency: e.target.value })}
                                    >
                                        <option value="daily">Daily</option>
                                        <option value="weekly">Weekly</option>
                                        <option value="monthly">Monthly</option>
                                    </select>
                                </div>

                                <div className="form-group">
                                    <label>Preferred Time & Zone</label>
                                    <div style={{ display: 'flex', gap: '10px' }}>
                                        <input
                                            type="time"
                                            style={{ flex: 1 }}
                                            value={formData.scheduled_time || ''}
                                            onChange={e => setFormData({ ...formData, scheduled_time: e.target.value })}
                                        />
                                        <select
                                            style={{ flex: 1 }}
                                            value={formData.timezone || 'UTC'}
                                            onChange={e => setFormData({ ...formData, timezone: e.target.value })}
                                        >
                                            <option value="UTC">UTC</option>
                                            <option value="Asia/Kolkata">IST (Asia/Kolkata)</option>
                                            <option value="America/New_York">EST (New York)</option>
                                            <option value="Europe/London">GMT (London)</option>
                                        </select>
                                    </div>
                                </div>
                                <div className="form-group">
                                    <label>Scan Types</label>
                                    <div className="checkbox-group">
                                        {/* Full Scan removed as per requirements */}
                                        <label><input type="checkbox" checked={formData.scan_type_webapp} onChange={e => setFormData({ ...formData, scan_type_webapp: e.target.checked })} /> WebApp</label>
                                        <label><input type="checkbox" checked={formData.scan_type_domain} onChange={e => setFormData({ ...formData, scan_type_domain: e.target.checked })} /> Domain</label>
                                        <label><input type="checkbox" checked={formData.scan_type_network} onChange={e => setFormData({ ...formData, scan_type_network: e.target.checked })} /> Network</label>
                                        <label><input type="checkbox" checked={formData.scan_type_api} onChange={e => setFormData({ ...formData, scan_type_api: e.target.checked })} /> API</label>
                                        <label><input type="checkbox" checked={formData.scan_type_ssl} onChange={e => setFormData({ ...formData, scan_type_ssl: e.target.checked })} /> SSL/TLS</label>
                                    </div>
                                </div>

                                {formData.scan_type_network && (
                                    <div className="network-scan-options" style={{ marginTop: '15px', padding: '10px', border: '1px solid #ccc', borderRadius: '5px' }}>
                                        <h4>Network Scan Options</h4>
                                        <div className="form-group">
                                            <label>Network Target (Optional override)</label>
                                            <input
                                                type="text"
                                                placeholder="Leave empty to use main Target URL/IP"
                                                value={formData.network_target || ''}
                                                onChange={e => setFormData({ ...formData, network_target: e.target.value })}
                                            />
                                        </div>
                                        <div className="form-group">
                                            <label>Ports</label>
                                            <select
                                                value={formData.network_ports || '1-1024'}
                                                onChange={e => setFormData({ ...formData, network_ports: e.target.value })}
                                            >
                                                <option value="1-1024">Top 1000 (1-1024)</option>
                                                <option value="1-65535">Full Range (1-65535)</option>
                                                <option value="80,443,8080,8443">Web Ports Only</option>
                                                <option value="custom">Custom Range</option>
                                            </select>
                                            {formData.network_ports === 'custom' && (
                                                <input
                                                    type="text"
                                                    placeholder="e.g. 21,22,80-100"
                                                    style={{ marginTop: '5px' }}
                                                    onChange={e => setFormData({ ...formData, network_ports: e.target.value })}
                                                />
                                            )}
                                        </div>
                                    </div>
                                )}

                                <button onClick={handleSaveSchedule} className="save-btn">{editingId ? 'Update Schedule' : 'Create Schedule'}</button>
                            </div>
                        )}
                    </div>
                </div>
            )}
        </div>
    );
};

export default ScheduledScans;
