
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
import {
    Table,
    TableBody,
    TableCell,
    TableHead,
    TableHeader,
    TableRow,
} from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Server, Play, Square, Download, ShieldAlert } from 'lucide-react';
import { toast } from '@/hooks/use-toast';
import { api } from "@/services/api";
import { useScan } from "../../context/ScanContext";

const API_BASE = "http://localhost:8000/api/apiscanner";

export default function ApiScanner() {
    // @ts-ignore
    const { setScanRunning, setScanId: contextSetScanId } = useScan();

    const [targetUrl, setTargetUrl] = useState("");
    const [scanId, localSetScanId] = useState("");
    const [loading, setLoading] = useState(false);
    const [progress, setProgress] = useState<any[]>([]);
    const [results, setResults] = useState<any[]>([]); // Alerts
    const [message, setMessage] = useState("");

    const [modalOpen, setModalOpen] = useState(false);
    const [modalData, setModalData] = useState<any[]>([]);

    const pollRef = useRef<NodeJS.Timeout | null>(null);

    useEffect(() => {
        return () => stopPolling();
    }, []);

    const stopPolling = () => {
        if (pollRef.current) {
            clearInterval(pollRef.current);
            pollRef.current = null;
        }
    };

    const startPolling = (id: string) => {
        stopPolling();
        pollRef.current = setInterval(async () => {
            try {
                const token = sessionStorage.getItem("access") || localStorage.getItem("access");
                const res = await fetch(`${API_BASE}/status/${id}/`, {
                    headers: { "Authorization": `Bearer ${token}` }
                });
                const d = await res.json();
                if (res.ok) {
                    setProgress(d.progress || []);

                    if (d.status === "finished") {
                        stopPolling();
                        setLoading(false);
                        setScanRunning(false);

                        // Fetch results
                        try {
                            const rr = await fetch(`${API_BASE}/results/${id}/`, {
                                headers: { "Authorization": `Bearer ${token}` }
                            });
                            const rd = await rr.json();
                            setResults(rd.results || []);
                            toast({ title: "Scan Finished", description: `Found ${(rd.results || []).length} alerts.` });
                        } catch (e) {
                            console.error("Failed to fetch results", e);
                        }

                    } else if (d.status === "error") {
                        stopPolling();
                        setLoading(false);
                        setScanRunning(false);
                        setMessage(`Error: ${d.error || "unknown"}`);
                        toast({ title: "Scan Failed", description: d.error || "Unknown error", variant: "destructive" });
                    } else if (d.status === "stopped") {
                        stopPolling();
                        setLoading(false);
                        setScanRunning(false);
                        setMessage("Stopped by user");
                        toast({ title: "Scan Stopped", description: "User interrupted scan." });
                    } else {
                        setMessage(d.status || "Scanning...");
                    }
                }
            } catch (err) {
                console.error("Polling error", err);
            }
        }, 2000);
    };

    const startScan = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!targetUrl.trim()) {
            toast({ title: "Validation Error", description: "Please enter an API base URL", variant: "destructive" });
            return;
        }

        // Strict restriction: No IPs allowed
        if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(targetUrl.trim()) || /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}(:\d+)?$/.test(targetUrl.trim())) {
            toast({ title: "Restriction", description: "IP addresses are only allowed in Network Scanner. Please use a Domain/URL.", variant: "destructive" });
            return;
        }
        setLoading(true);
        setResults([]);
        setProgress([]);
        setScanRunning(true);
        setMessage("Starting...");

        try {
            const token = sessionStorage.getItem("access") || localStorage.getItem("access");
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
                throw new Error(d.error || "Failed to start scan");
            }
            localSetScanId(d.scan_id);
            if (contextSetScanId) contextSetScanId(d.scan_id);
            startPolling(d.scan_id);
            toast({ title: "Scan Started", description: `Scanning ${targetUrl}...` });
        } catch (e: any) {
            toast({ title: "Start Failed", description: e.message, variant: "destructive" });
            setLoading(false);
            setScanRunning(false);
        }
    };

    const handleStop = async () => {
        if (!scanId) return;

        try {
            const token = sessionStorage.getItem("access") || localStorage.getItem("access");
            await fetch(`${API_BASE}/stop/${scanId}/`, {
                method: "POST",
                headers: { "Authorization": `Bearer ${token}` }
            });
            setMessage("Stopping...");
            toast({ title: "Stopping", description: "Sending stop signal..." });
        } catch (e) {
            console.error("Stop error", e);
        }
    };

    const downloadPdf = async () => {
        if (!scanId) return;
        try {
            const blob = await api.downloadReport(scanId, 'api');
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `api_scan_${scanId}.pdf`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            window.URL.revokeObjectURL(url);
        } catch (err: any) {
            toast({ title: "Download Failed", description: err.message, variant: "destructive" });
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

    const handleExpandGraph = async () => {
        try {
            const stats = await api.getScanStats('api', 'weekly');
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
                        <div className={`w-12 h-12 rounded-xl flex items-center justify-center border badge-api`}>
                            <Server className="w-6 h-6" />
                        </div>
                        <div>
                            <h1 className="text-2xl font-bold text-foreground">API Scanner</h1>
                        </div>
                    </div>
                </section>

                <div className="border-t border-border" />

                {/* Scan Input */}
                <section className="animate-fade-in" style={{ animationDelay: '100ms' }}>
                    <Card className="p-6 bg-card border-border card-hover">
                        <h2 className="text-lg font-semibold text-foreground mb-4">Start New Scan</h2>
                        <form onSubmit={startScan} className="flex gap-4 items-end">
                            <div className="flex-1">
                                <Label className="mb-2 block">API Base URL</Label>
                                <Input
                                    value={targetUrl}
                                    onChange={(e) => setTargetUrl(e.target.value)}
                                    placeholder="https://api.example.com/v1"
                                    disabled={loading}
                                />
                            </div>
                            {loading ? (
                                <Button type="button" variant="destructive" onClick={handleStop}>
                                    <Square className="w-4 h-4 mr-2 fill-current" /> Stop
                                </Button>
                            ) : (
                                <Button type="submit" className="bg-primary text-primary-foreground hover:bg-primary/90">
                                    <Play className="w-4 h-4 mr-2" /> Start Scan
                                </Button>
                            )}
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
                                    <span className="font-mono">{getPercent()}%</span>
                                </div>
                                <Progress value={getPercent()} className="h-2" />

                                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4">
                                    {progress.map((p, i) => (
                                        <div key={i} className="bg-secondary/30 p-3 rounded-lg border border-border/50 flex justify-between">
                                            <span className="text-sm font-medium text-muted-foreground capitalize">{p.stage.replace('_', ' ')}</span>
                                            <Badge variant="outline">{p.status}</Badge>
                                        </div>
                                    ))}
                                </div>
                                <p className="text-center text-sm text-yellow-500 animate-pulse mt-2">{message}</p>
                            </div>
                        </Card>
                    </section>
                )}

                {/* Results Table (Alerts) */}
                {results.length > 0 && (
                    <section className="animate-fade-in">
                        <Card className="p-0 overflow-hidden bg-card border-border">
                            <div className="p-4 border-b border-border flex justify-between items-center bg-secondary/10">
                                <h3 className="font-semibold flex items-center gap-2">
                                    <ShieldAlert className="w-4 h-4 text-primary" />
                                    Scan Results
                                    <Badge variant="secondary">{results.length} Alerts</Badge>
                                </h3>
                                <Button variant="outline" size="sm" onClick={downloadPdf}>
                                    <Download className="w-4 h-4 mr-2" /> Report
                                </Button>
                            </div>
                            <div className="overflow-x-auto max-h-[500px]">
                                <Table>
                                    <TableHeader>
                                        <TableRow>
                                            <TableHead>Alert</TableHead>
                                            <TableHead className="w-[100px]">Risk</TableHead>
                                            <TableHead>URL</TableHead>
                                            <TableHead>Desc</TableHead>
                                        </TableRow>
                                    </TableHeader>
                                    <TableBody>
                                        {results.map((r, i) => (
                                            <TableRow key={i}>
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
                                                <TableCell className="max-w-[250px] truncate text-muted-foreground text-xs" title={r.description}>{r.description}</TableCell>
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
                            <ScanHistoryTable type="api" />
                        </div>
                        <div className="lg:col-span-1">
                            <ScannerGraph type="api" onExpand={handleExpandGraph} />
                        </div>
                    </div>
                </section>

            </main>

            <GraphModal
                isOpen={modalOpen}
                onClose={() => setModalOpen(false)}
                title="API Scan Trends"
                data={modalData}
                type="api"
                timeRange="weekly"
                onTimeRangeChange={(range) => console.log(range)}
            />
        </div>
    );
}
