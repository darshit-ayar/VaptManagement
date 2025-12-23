
import React, { useState, useEffect, useRef } from "react";

import { WarningBanner } from "@/components/WarningBanner";
import { ScanHistoryTable } from "@/components/Tables/ScanHistoryTable";
import { ScannerGraph } from "@/components/Graphs/ScanGraphs";
import { GraphModal } from "@/components/Modals/GraphModal";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Select, SelectTrigger, SelectValue, SelectContent, SelectItem } from "@/components/ui/select";
import {
    Table,
    TableBody,
    TableCell,
    TableHead,
    TableHeader,
    TableRow,
} from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Network, Play, Square, Download, FileJson, Server, Shield } from 'lucide-react';
import { toast } from '@/hooks/use-toast';
import { api } from "@/services/api";

const API_BASE = "http://localhost:8000/api/networkscanner";
const SCAN_URL = `${API_BASE}/scan/`;
const STATUS_URL = (id: string) => `${API_BASE}/scan-status/${id}/`;
const RESULT_URL = (id: string) => `${API_BASE}/scan-result/${id}/`;
const DOWNLOAD_JSON_BASE = `${API_BASE}/download-json/`;
// const DOWNLOAD_PDF_BASE = `${API_BASE}/download-pdf/`; // We use api.downloadReport for PDF generally, but can use direct if needed

function isIPv4(s: string) {
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split(".").every(p => +p >= 0 && +p <= 255);
}
function isCIDR(s: string) {
    try {
        const [ip, bits] = s.split("/");
        return isIPv4(ip) && Number(bits) >= 0 && Number(bits) <= 32;
    } catch { return false; }
}
function isDomain(s: string) {
    return /^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$/.test(s);
}

function stripHtml(s: string) {
    if (!s) return "";
    return s.replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim();
}

async function parseFetchResponse(res: Response) {
    const ct = (res.headers.get("content-type") || "").toLowerCase();
    if (ct.includes("application/json")) {
        return await res.json();
    }
    if (ct.includes("application/pdf") || ct.includes("application/octet-stream")) {
        const blob = await res.blob();
        return { __isBlob: true, blob };
    }
    const text = await res.text();
    const cleaned = stripHtml(text).slice(0, 2000) || `HTTP ${res.status}`;
    throw new Error(cleaned);
}

export default function NetworkScanner() {
    const [mode, setMode] = useState("ip"); // ip | domain
    const [target, setTarget] = useState("");
    const [ports, setPorts] = useState("1-1024");
    const [loading, setLoading] = useState(false);
    const [currentResult, setCurrentResult] = useState<any>(null);
    const [currentScanId, setCurrentScanId] = useState<string | null>(null);
    const [progress, setProgress] = useState({ completed: 0, total: 0, message: "", status: "" });
    const [modalOpen, setModalOpen] = useState(false);
    const [modalData, setModalData] = useState<any[]>([]);

    const mounted = useRef(true);
    const pollIntervalRef = useRef<NodeJS.Timeout | null>(null);
    const resultsRef = useRef<HTMLDivElement>(null);

    useEffect(() => {
        mounted.current = true;
        return () => {
            mounted.current = false;
            stopPolling();
        };
    }, []);

    function placeholderForMode() {
        if (mode === "ip") return "e.g. 192.168.1.12";
        if (mode === "domain") return "e.g. example.com";
        return "e.g. 192.168.1.0/24";
    }

    function validateBeforeScan() {
        const t = (target || "").trim();
        if (!t) {
            toast({ title: "Validation Error", description: "Target is required.", variant: "destructive" });
            return false;
        }
        if (mode === "ip" && !isIPv4(t) && !isCIDR(t)) {
            toast({ title: "Validation Error", description: "Enter a valid IPv4 address or CIDR.", variant: "destructive" });
            return false;
        }
        if (mode === "domain" && !isDomain(t)) {
            toast({ title: "Validation Error", description: "Enter a valid domain.", variant: "destructive" });
            return false;
        }
        if (!ports || ports.trim() === "") {
            toast({ title: "Validation Error", description: "Ports are required.", variant: "destructive" });
            return false;
        }
        if (!/^[0-9,\-\s]+$/.test(ports)) {
            toast({ title: "Validation Error", description: "Ports must be like '1-1024' or '22,80,443'.", variant: "destructive" });
            return false;
        }
        return true;
    }

    function startPolling(scanId: string) {
        stopPolling();
        pollIntervalRef.current = setInterval(async () => {
            try {
                const token = sessionStorage.getItem("access") || localStorage.getItem("access");
                const res = await fetch(STATUS_URL(scanId), {
                    headers: { "Authorization": `Bearer ${token}` }
                });
                if (!res.ok) {
                    const txt = await res.text();
                    stopPolling();
                    setLoading(false);
                    toast({ title: "Status Check Failed", description: stripHtml(txt).slice(0, 100), variant: "destructive" });
                    return;
                }
                const j = await parseFetchResponse(res);
                if (!mounted.current) return;

                setProgress({
                    completed: j.progress || 0,
                    total: j.progress_total || 0,
                    message: j.progress_message || "",
                    status: j.status || ""
                });

                if (j.status === "completed" || j.status === "failed" || j.status === "stopped") {
                    stopPolling();
                    // fetch full result
                    try {
                        const rres = await fetch(RESULT_URL(scanId), {
                            headers: { "Authorization": `Bearer ${token}` }
                        });
                        if (rres.ok) {
                            const rr = await parseFetchResponse(rres);
                            setCurrentResult(rr);
                            setCurrentScanId(scanId);
                            scrollToResults();
                            toast({ title: "Scan Finished", description: `Scan ${j.status}.` });
                        } else {
                            toast({ title: "Result Fetch Failed", description: "Could not load results.", variant: "destructive" });
                        }
                    } catch (e: any) {
                        toast({ title: "Error", description: e.message || "Failed to fetch scan result", variant: "destructive" });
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

    async function handleScan(ev: React.FormEvent) {
        ev.preventDefault();
        if (!validateBeforeScan()) return;

        setLoading(true);
        setCurrentResult(null);
        setCurrentScanId(null);
        setProgress({ completed: 0, total: 0, message: "Queued", status: "pending" });

        try {
            const payload = { target: target, ports };
            const token = sessionStorage.getItem("access") || localStorage.getItem("access");
            const res = await fetch(SCAN_URL, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "Authorization": `Bearer ${token}`
                },
                body: JSON.stringify(payload),
            });

            if (res.status === 202) {
                const j = await parseFetchResponse(res);
                const scanId = j.scan_id;
                setCurrentScanId(scanId);
                startPolling(scanId);
                toast({ title: "Scan Started", description: "Network scan initiated..." });
            } else {
                const text = await res.text();
                const msg = stripHtml(text).slice(0, 200) || `Scan request failed (status ${res.status})`;
                throw new Error(msg);
            }
        } catch (err: any) {
            console.error(err);
            toast({ title: "Scan Error", description: err.message, variant: "destructive" });
            setLoading(false);
            stopPolling();
        }
    }

    async function handleDownloadJSON(scanId: string) {
        if (!scanId) return;
        try {
            const token = sessionStorage.getItem("access") || localStorage.getItem("access");
            const res = await fetch(`${DOWNLOAD_JSON_BASE}${scanId}/`, {
                headers: { "Authorization": `Bearer ${token}` }
            });
            if (!res.ok) throw new Error("Failed to fetch JSON");
            const blob = await res.blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `scan_${scanId}.json`;
            a.click();
            URL.revokeObjectURL(url);
        } catch (e: any) {
            toast({ title: "Download Failed", description: e.message, variant: "destructive" });
        }
    }

    async function handleDownloadPDF(scanId: string) {
        if (!scanId) return;
        try {
            const blob = await api.downloadReport(scanId, 'network');
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `network_scan_${scanId}.pdf`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);
        } catch (e: any) {
            toast({ title: "Download Failed", description: e.message, variant: "destructive" });
        }
    }

    async function handleStop() {
        if (!currentScanId) return;
        try {
            const token = sessionStorage.getItem("access") || localStorage.getItem("access");
            await fetch(`${API_BASE}/stop/${currentScanId}/`, {
                method: "POST",
                headers: { "Authorization": `Bearer ${token}` }
            });
            // The polling loop will catch the 'stopped' status
            toast({ title: "Stopping", description: "Stop signal sent..." });
            setProgress(p => ({ ...p, message: "Stopping..." }));
        } catch (e) {
            console.error("Stop scan error:", e);
        }
    }

    const handleExpandGraph = async () => {
        try {
            const stats = await api.getScanStats('network', 'weekly');
            setModalData(stats);
            setModalOpen(true);
        } catch (error) {
            console.error('Failed to fetch data for modal:', error);
        }
    };

    return (
        <div className="min-h-screen bg-background text-foreground font-sans">
            <div className="fixed inset-0 bg-[linear-gradient(rgba(56,189,248,0.02)_1px,transparent_1px),linear-gradient(90deg,rgba(56,189,248,0.02)_1px,transparent_1px)] bg-[size:60px_60px] pointer-events-none" />

            <main className="relative container mx-auto px-4 py-6 space-y-8">
                <WarningBanner />

                {/* Header */}
                <section className="animate-fade-in">
                    <div className="flex items-center gap-4 mb-2">
                        <div className={`w-12 h-12 rounded-xl flex items-center justify-center border badge-network`}>
                            <Network className="w-6 h-6" />
                        </div>
                        <div>
                            <h1 className="text-2xl font-bold text-foreground">Network Scanner</h1>
                        </div>
                    </div>
                </section>

                <div className="border-t border-border" />

                {/* Scan Input */}
                <section className="animate-fade-in" style={{ animationDelay: '100ms' }}>
                    <Card className="p-6 bg-card border-border card-hover">
                        <h2 className="text-lg font-semibold text-foreground mb-4">Start New Scan</h2>
                        <form onSubmit={handleScan} className="grid grid-cols-1 md:grid-cols-12 gap-4">
                            <div className="md:col-span-3">
                                <Label className="mb-2 block">Scan Mode</Label>
                                <Select value={mode} onValueChange={(v) => { setMode(v); setTarget(""); }} disabled={loading}>
                                    <SelectTrigger>
                                        <SelectValue placeholder="Mode" />
                                    </SelectTrigger>
                                    <SelectContent>
                                        <SelectItem value="ip">IP Address</SelectItem>
                                        <SelectItem value="domain">Domain</SelectItem>
                                    </SelectContent>
                                </Select>
                            </div>
                            <div className="md:col-span-6">
                                <Label className="mb-2 block">Target</Label>
                                <Input
                                    value={target}
                                    onChange={(e) => setTarget(e.target.value)}
                                    placeholder={placeholderForMode()}
                                    disabled={loading}
                                />
                            </div>
                            <div className="md:col-span-3">
                                <Label className="mb-2 block">Ports</Label>
                                <Input
                                    value={ports}
                                    onChange={(e) => setPorts(e.target.value)}
                                    placeholder="e.g. 1-1024"
                                    disabled={loading}
                                />
                            </div>
                            <div className="md:col-span-12 flex justify-end mt-2">
                                {loading ? (
                                    <Button type="button" variant="destructive" onClick={handleStop}>
                                        <Square className="w-4 h-4 mr-2 fill-current" /> Stop Scan
                                    </Button>
                                ) : (
                                    <Button type="submit" className="bg-primary text-primary-foreground hover:bg-primary/90">
                                        <Play className="w-4 h-4 mr-2" /> Start Network Scan
                                    </Button>
                                )}
                            </div>
                        </form>
                    </Card>
                </section>

                {/* Progress Section */}
                {loading && (
                    <section className="animate-fade-in">
                        <Card className="p-6 bg-card border-border">
                            <div className="space-y-2">
                                <div className="flex justify-between text-sm">
                                    <span className="font-medium text-foreground">{progress.message || "Scanning..."}</span>
                                    <span className="text-muted-foreground">
                                        {progress.total ? Math.round((progress.completed / progress.total) * 100) : 0}%
                                    </span>
                                </div>
                                <Progress
                                    value={progress.total ? Math.round((progress.completed / progress.total) * 100) : (progress.status === 'completed' ? 100 : 0)}
                                    className="h-2"
                                />
                            </div>
                        </Card>
                    </section>
                )}

                {/* Results Section */}
                {currentResult && (
                    <section ref={resultsRef} className="animate-fade-in">
                        <div className="flex justify-between items-center mb-4">
                            <h2 className="text-xl font-semibold flex items-center gap-2">
                                <Shield className="w-5 h-5 text-primary" />
                                Scan Results
                            </h2>
                            <div className="flex gap-2">
                                {currentScanId && (
                                    <>
                                        <Button variant="outline" size="sm" onClick={() => handleDownloadJSON(currentScanId!)}>
                                            <FileJson className="w-4 h-4 mr-2" /> JSON
                                        </Button>
                                        <Button variant="outline" size="sm" onClick={() => handleDownloadPDF(currentScanId!)}>
                                            <Download className="w-4 h-4 mr-2" /> PDF
                                        </Button>
                                    </>
                                )}
                            </div>
                        </div>

                        {currentResult.error_message && (
                            <div className="bg-destructive/10 border border-destructive/20 rounded-md p-4 mb-6">
                                <h3 className="text-destructive font-semibold flex items-center gap-2 mb-1">
                                    Scan Failed or Encountered Errors
                                </h3>
                                <p className="text-sm text-destructive/90 font-mono whitespace-pre-wrap">
                                    {currentResult.error_message}
                                </p>
                            </div>
                        )}

                        {(!currentResult.hosts || currentResult.hosts.length === 0) ? (
                            <Card className="p-8 text-center text-muted-foreground bg-muted/20 border-dashed">
                                No hosts discovered.
                            </Card>
                        ) : (
                            <div className="grid gap-6">
                                {currentResult.hosts.map((h: any, idx: number) => (
                                    <Card key={idx} className="p-0 overflow-hidden bg-card border-border">
                                        <div className="p-4 bg-secondary/10 border-b border-border flex flex-wrap justify-between items-center gap-2">
                                            <div className="flex items-center gap-2">
                                                <Server className="w-4 h-4 text-muted-foreground" />
                                                <span className="font-mono font-medium">{h.host || h.ip || `host-${idx}`}</span>
                                                {h.ip && <Badge variant="outline" className="text-xs bg-background">{h.ip}</Badge>}
                                            </div>
                                            {h.http && h.http.status_code && (
                                                <Badge variant={h.http.status_code < 400 ? "success" : "destructive"}>
                                                    HTTP {h.http.status_code}
                                                </Badge>
                                            )}
                                        </div>
                                        <div className="p-4">
                                            <h4 className="text-sm font-medium mb-3 text-muted-foreground uppercase tracking-wider">Open Ports</h4>
                                            <div className="overflow-x-auto">
                                                <Table>
                                                    <TableHeader>
                                                        <TableRow className="hover:bg-transparent border-none">
                                                            <TableHead className="h-8">Port</TableHead>
                                                            <TableHead className="h-8">Protocol</TableHead>
                                                            <TableHead className="h-8">State</TableHead>
                                                            <TableHead className="h-8">Service</TableHead>
                                                        </TableRow>
                                                    </TableHeader>
                                                    <TableBody>
                                                        {(h.ports || h.open_ports || []).length === 0 ? (
                                                            <TableRow>
                                                                <TableCell colSpan={4} className="text-center text-muted-foreground py-4">No open ports found</TableCell>
                                                            </TableRow>
                                                        ) : (
                                                            (h.ports || h.open_ports).map((p: any, i: number) => (
                                                                <TableRow key={i} className="border-b-0 hover:bg-secondary/20">
                                                                    <TableCell className="py-2 font-mono text-primary">{p.port}</TableCell>
                                                                    <TableCell className="py-2">{p.protocol}</TableCell>
                                                                    <TableCell className="py-2">
                                                                        <Badge variant="outline" className="border-green-500/30 text-green-500 bg-green-500/10 hover:bg-green-500/20">{p.state}</Badge>
                                                                    </TableCell>
                                                                    <TableCell className="py-2 text-muted-foreground">{p.name || p.product || "-"}</TableCell>
                                                                </TableRow>
                                                            ))
                                                        )}
                                                    </TableBody>
                                                </Table>
                                            </div>
                                        </div>
                                    </Card>
                                ))}
                            </div>
                        )}
                    </section>
                )}

                {/* History and Trends */}
                <section className="animate-fade-in">
                    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                        <div className="lg:col-span-2">
                            <ScanHistoryTable type="network" />
                        </div>
                        <div className="lg:col-span-1">
                            <ScannerGraph type="network" onExpand={handleExpandGraph} />
                        </div>
                    </div>
                </section>

            </main>

            <GraphModal
                isOpen={modalOpen}
                onClose={() => setModalOpen(false)}
                title="Network Scan Trends"
                data={modalData}
                type="network"
                timeRange="weekly"
                onTimeRangeChange={(range) => console.log(range)}
            />
        </div>
    );
}
