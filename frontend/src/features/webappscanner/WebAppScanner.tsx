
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
import { Globe, Play, Square, Download, ShieldAlert } from 'lucide-react';
// @ts-ignore
import { useScan } from "../../context/ScanContext";
import { toast } from '@/hooks/use-toast';
import { api } from "@/services/api";

const API_BASE = "http://localhost:8000/api/webappscanner";

const prettyStageLabel: Record<string, string> = {
    open_url: "Open URL",
    spider: "Spider Scan",
    active_scan: "Active Scan",
};

export default function WebAppScanner() {
    const { setScanRunning, setScanId: contextSetScanId } = useScan();

    const [protocol, setProtocol] = useState("https://");
    const [targetUrl, setTargetUrl] = useState("");
    const [scanId, localSetScanId] = useState("");
    const [loading, setLoading] = useState(false);
    const [results, setResults] = useState<any[]>([]);
    const [message, setMessage] = useState("");
    const [progress, setProgress] = useState<Record<string, any>>({
        open_url: 0,
        spider: 0,
        active_scan: 0,
    });

    const pollRef = useRef<NodeJS.Timeout | null>(null);
    const [modalOpen, setModalOpen] = useState(false);
    const [modalData, setModalData] = useState<any[]>([]);

    // confirm leave state
    // const [showConfirmLeave, setShowConfirmLeave] = useState(false);
    // const leaveEventRef = useRef<any>(null);

    // ---------- Utilities ----------
    async function safeJsonResponse(res: Response) {
        const text = await res.text();
        const contentType = res.headers.get("content-type") || "";
        if (!res.ok) {
            try { return { ok: false, status: res.status, body: JSON.parse(text), raw: text }; }
            catch { return { ok: false, status: res.status, body: null, raw: text }; }
        }
        if (contentType.includes("application/json")) {
            try { return { ok: true, status: res.status, body: JSON.parse(text), raw: text }; }
            catch { return { ok: false, status: res.status, body: null, raw: text }; }
        }
        return { ok: false, status: res.status, body: null, raw: text };
    }

    const updateProgressSafely = (newProgressMap: any) => {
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
    const startPolling = (id: string) => {
        if (pollRef.current) {
            clearInterval(pollRef.current);
            pollRef.current = null;
        }

        pollRef.current = setInterval(async () => {
            try {
                const token = sessionStorage.getItem("access") || localStorage.getItem("access");
                const res = await fetch(`${API_BASE}/status/${id}/`, {
                    headers: {
                        Accept: "application/json",
                        "Authorization": `Bearer ${token}`
                    },
                });
                const safe = await safeJsonResponse(res);

                if (!safe.ok) {
                    console.error("[Polling] bad response:", safe.status, safe.raw);
                    toast({
                        title: "Scan Error",
                        description: `Server returned ${safe.status}`,
                        variant: "destructive",
                    });
                    stopScanClientSide();
                    return;
                }

                const d = safe.body || {};

                if (Array.isArray(d.progress)) {
                    updateProgressSafely(
                        d.progress.reduce((acc: any, p: any) => {
                            acc[p.stage] = p.status;
                            return acc;
                        }, {})
                    );
                }

                if (d.status === "finished") {
                    setResults(Array.isArray(d.results) ? d.results : []);
                    setMessage(`✅ Scan finished: ${Array.isArray(d.results) ? d.results.length : 0} alerts`);
                    toast({
                        title: "Scan Finished",
                        description: `Found ${Array.isArray(d.results) ? d.results.length : 0} alerts`,
                    });
                    stopScanClientSide();
                    // We don't need to manually refresh history table, as it fetches on mounts. 
                    // But ideally we might want to trigger a refresh.
                    // For now, let's assume user will refresh or we rely on swr/react-query if we had it.
                } else if (d.status === "error") {
                    const details = d.details || d.error_message || d.message || "Unknown error";
                    setMessage(`❌ Scan error: ${details}`);
                    toast({
                        title: "Scan Failed",
                        description: details,
                        variant: "destructive",
                    });
                    stopScanClientSide();
                } else if (d.status === "stopped") {
                    setMessage("⏹️ Scan stopped by user.");
                    stopScanClientSide();
                } else {
                    setMessage(`Scanning — status: ${d.status || "scanning"}`);
                }
            } catch (err) {
                console.error("Polling network error:", err);
            }
        }, 1500);
    };

    const stopScanClientSide = () => {
        setLoading(false);
        setScanRunning(false);
        if (pollRef.current) {
            clearInterval(pollRef.current);
            pollRef.current = null;
        }
    };

    // ---------- Handlers ----------
    const handleTargetChange = (e: React.ChangeEvent<HTMLInputElement>) => {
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

    const targetValidator = (candidate: string) => {
        if (!candidate) return false;
        const trimmed = candidate.trim();
        const hostRegex = /^(?:(?:localhost)|(?:\d{1,3}(?:\.\d{1,3}){3})|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::\d+)?(?:\/.*)?$/;
        return hostRegex.test(trimmed);
    };

    const handleSubmit = async (e: React.FormEvent) => {
        e.preventDefault();
        const raw = (targetUrl || "").trim();
        if (!raw) {
            toast({ title: "Validation Error", description: "Please enter a URL", variant: "destructive" });
            return;
        }

        // Strict restriction: No IPs allowed (Network Scanner only)
        if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(raw) || /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}(:\d+)?$/.test(raw)) {
            toast({ title: "Restriction", description: "IP addresses are only allowed in Network Scanner. Please use a Domain/URL.", variant: "destructive" });
            return;
        }

        if (!targetValidator(raw)) {
            toast({ title: "Validation Error", description: "Invalid URL or domain", variant: "destructive" });
            return;
        }

        const full = `${protocol}${raw}`;
        setLoading(true);
        setMessage("⚠️ Don’t switch tabs!");
        setResults([]);
        setProgress({ open_url: 0, spider: 0, active_scan: 0 });

        try {
            const token = sessionStorage.getItem("access") || localStorage.getItem("access");
            const res = await fetch(`${API_BASE}/scan/`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json",
                    "Authorization": `Bearer ${token}`
                },
                body: JSON.stringify({ target: full }),
            });

            const safe = await safeJsonResponse(res);
            if (!safe.ok) {
                const errMsg = (safe.body && (safe.body.error || safe.body.details)) || safe.raw || "Server error";
                throw new Error(errMsg);
            }

            const data = safe.body;
            if (!data || !data.scan_id) throw new Error("Invalid response (no scan_id)");

            localSetScanId(data.scan_id);
            if (typeof contextSetScanId === "function") contextSetScanId(data.scan_id);
            setScanRunning(true);
            startPolling(data.scan_id);

            toast({ title: "Scan Started", description: `Scanning ${full}...` });

        } catch (err: any) {
            console.error("Start scan error:", err);
            toast({ title: "Failed to start", description: err.message, variant: "destructive" });
            setLoading(false);
            setScanRunning(false);
        }
    };

    const handleStop = async () => {
        // Optimistic stop
        stopScanClientSide();
        setMessage("⏹️ Scan stopped by user.");
        toast({ title: "Scan Stopped", description: "Stopping scan process..." });

        if (scanId) {
            try {
                const token = sessionStorage.getItem("access") || localStorage.getItem("access");
                await fetch(`${API_BASE}/stop/${scanId}/`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "Authorization": `Bearer ${token}`
                    }
                });
            } catch (e) {
                console.error("Stop failed", e);
            }
        }
    };

    const handleDownload = async () => {
        if (!scanId) return;
        try {
            const blob = await api.downloadReport(scanId, 'webapp');
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `webapp_scan_${scanId}.pdf`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            window.URL.revokeObjectURL(url);
            toast({ title: "Download started" });
        } catch (err) {
            toast({ title: "Download Failed", description: "Could not download PDF", variant: "destructive" });
        }
    };

    const calcOverallProgress = () => {
        const values = Object.values(progress);
        if (values.length === 0) return 0;
        return Math.round(values.reduce((a: any, b: any) => a + b, 0) / values.length);
    };

    const handleExpandGraph = async () => {
        try {
            const stats = await api.getScanStats('webapp', 'weekly');
            setModalData(stats);
            setModalOpen(true);
        } catch (error) {
            console.error('Failed to fetch data for modal:', error);
        }
    };

    // Cleanup
    useEffect(() => {
        return () => {
            if (pollRef.current) clearInterval(pollRef.current);
        };
    }, []);

    // Confirm Leave logic (simplified)
    useEffect(() => {
        if (!loading) return;
        const onBeforeUnload = (e: BeforeUnloadEvent) => {
            e.preventDefault();
            e.returnValue = "Scan in progress";
        };
        window.addEventListener("beforeunload", onBeforeUnload);
        return () => window.removeEventListener("beforeunload", onBeforeUnload);
    }, [loading]);

    return (
        <div className="min-h-screen bg-background text-foreground font-sans">
            <div className="fixed inset-0 bg-[linear-gradient(rgba(56,189,248,0.02)_1px,transparent_1px),linear-gradient(90deg,rgba(56,189,248,0.02)_1px,transparent_1px)] bg-[size:60px_60px] pointer-events-none" />

            <main className="relative container mx-auto px-4 py-6 space-y-8">
                <WarningBanner />

                {/* Header */}
                <section className="animate-fade-in">
                    <div className="flex items-center gap-4 mb-2">
                        <div className={`w-12 h-12 rounded-xl flex items-center justify-center border badge-webapp`}>
                            <Globe className="w-6 h-6" />
                        </div>
                        <div>
                            <h1 className="text-2xl font-bold text-foreground">WebApp Scanner</h1>
                        </div>
                    </div>
                </section>

                <div className="border-t border-border" />

                {/* Scan Input */}
                <section className="animate-fade-in" style={{ animationDelay: '100ms' }}>
                    <Card className="p-6 bg-card border-border card-hover">
                        <h2 className="text-lg font-semibold text-foreground mb-4">Start New Scan</h2>
                        <form onSubmit={handleSubmit} className="grid grid-cols-1 md:grid-cols-12 gap-4">
                            <div className="md:col-span-2">
                                <Label className="mb-2 block">Protocol</Label>
                                <Select value={protocol} onValueChange={setProtocol} disabled={loading}>
                                    <SelectTrigger>
                                        <SelectValue placeholder="Protocol" />
                                    </SelectTrigger>
                                    <SelectContent>
                                        <SelectItem value="https://">https://</SelectItem>
                                        <SelectItem value="http://">http://</SelectItem>
                                    </SelectContent>
                                </Select>
                            </div>
                            <div className="md:col-span-8">
                                <Label className="mb-2 block">Target URL</Label>
                                <Input
                                    value={targetUrl}
                                    onChange={(e) => setTargetUrl(e.target.value.replace(/^(https?:\/\/)/, ""))}
                                    placeholder="example.com"
                                    disabled={loading}
                                />
                            </div>
                            <div className="md:col-span-2 flex items-end">
                                {loading ? (
                                    <Button type="button" variant="destructive" onClick={handleStop} className="w-full">
                                        <Square className="w-4 h-4 mr-2 fill-current" /> Stop
                                    </Button>
                                ) : (
                                    <Button type="submit" className="w-full bg-primary text-primary-foreground hover:bg-primary/90">
                                        <Play className="w-4 h-4 mr-2" /> Start Scan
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
                            <div className="space-y-4">
                                <div className="flex justify-between text-sm">
                                    <span className="text-muted-foreground">Overall Progress</span>
                                    <span className="font-mono">{calcOverallProgress()}%</span>
                                </div>
                                <Progress value={calcOverallProgress()} className="h-2" />

                                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-4">
                                    {Object.entries(prettyStageLabel).map(([key, label]) => (
                                        <div key={key} className="bg-secondary/30 p-3 rounded-lg border border-border/50">
                                            <div className="flex justify-between items-center mb-2">
                                                <span className="text-xs font-medium text-muted-foreground">{label}</span>
                                                <Badge variant="outline" className="text-xs">{progress[key] || 0}%</Badge>
                                            </div>
                                            <Progress value={typeof progress[key] === 'number' ? progress[key] : (progress[key] === 'done' ? 100 : 0)} className="h-1.5" />
                                        </div>
                                    ))}
                                </div>
                                <p className="text-center text-sm text-yellow-500 animate-pulse mt-2">{message}</p>
                            </div>
                        </Card>
                    </section>
                )}

                {/* Results Table */}
                {results.length > 0 && (
                    <section className="animate-fade-in">
                        <Card className="p-0 overflow-hidden bg-card border-border">
                            <div className="p-4 border-b border-border flex justify-between items-center bg-secondary/10">
                                <h3 className="font-semibold flex items-center gap-2">
                                    <ShieldAlert className="w-4 h-4 text-primary" />
                                    Scan Results
                                    <Badge variant="secondary">{results.length} Alerts</Badge>
                                </h3>
                                <Button variant="outline" size="sm" onClick={handleDownload}>
                                    <Download className="w-4 h-4 mr-2" /> Report
                                </Button>
                            </div>
                            <div className="overflow-x-auto max-h-[500px]">
                                <Table>
                                    <TableHeader>
                                        <TableRow>
                                            <TableHead className="w-[50px]">#</TableHead>
                                            <TableHead>Alert</TableHead>
                                            <TableHead className="w-[100px]">Risk</TableHead>
                                            <TableHead>URL</TableHead>
                                            <TableHead>Param</TableHead>
                                            <TableHead>Suggestion</TableHead>
                                        </TableRow>
                                    </TableHeader>
                                    <TableBody>
                                        {results.map((r, i) => (
                                            <TableRow key={i}>
                                                <TableCell>{i + 1}</TableCell>
                                                <TableCell className="font-medium text-foreground">{r.alert}</TableCell>
                                                <TableCell>
                                                    <Badge variant={
                                                        r.risk === 'High' ? 'destructive' :
                                                            r.risk === 'Medium' ? 'warning' :
                                                                r.risk === 'Low' ? 'default' : 'secondary'
                                                    }>
                                                        {r.risk}
                                                    </Badge>
                                                </TableCell>
                                                <TableCell className="max-w-[200px] truncate text-muted-foreground text-xs" title={r.url}>{r.url}</TableCell>
                                                <TableCell className="max-w-[100px] truncate text-muted-foreground text-xs">{r.param}</TableCell>
                                                <TableCell className="max-w-[250px] truncate text-muted-foreground text-xs" title={r.suggestion}>{r.suggestion}</TableCell>
                                            </TableRow>
                                        ))}
                                    </TableBody>
                                </Table>
                            </div>
                        </Card>
                    </section>
                )}

                {/* History and Trends */}
                <section className="animate-fade-in">
                    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                        <div className="lg:col-span-2">
                            <ScanHistoryTable type="webapp" />
                        </div>
                        <div className="lg:col-span-1">
                            <ScannerGraph type="webapp" onExpand={handleExpandGraph} />
                        </div>
                    </div>
                </section>

            </main>

            <GraphModal
                isOpen={modalOpen}
                onClose={() => setModalOpen(false)}
                title="WebApp Scan Trends"
                data={modalData}
                type="webapp"
                timeRange="weekly"
                onTimeRangeChange={(range) => console.log(range)}
            />
        </div>
    );
}
