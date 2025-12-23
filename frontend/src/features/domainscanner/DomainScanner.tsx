
import React, { useState } from "react";

import { WarningBanner } from "@/components/WarningBanner";
import { ScanHistoryTable } from "@/components/Tables/ScanHistoryTable";
import { ScannerGraph } from "@/components/Graphs/ScanGraphs";
import { GraphModal } from "@/components/Modals/GraphModal";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
    Table,
    TableBody,
    TableCell,
    TableHead,
    TableHeader,
    TableRow,
} from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { FileSearch, Play, Download, Globe, Server, Hash } from 'lucide-react';
import { toast } from '@/hooks/use-toast';
import { api } from "@/services/api";

const API_BASE = "http://localhost:8000/api/domainscanner";

export default function DomainScanner() {
    const [domain, setDomain] = useState("");
    const [loading, setLoading] = useState(false);
    const [result, setResult] = useState<any>(null);
    const [scanId, setScanId] = useState<string | null>(null);

    const [modalOpen, setModalOpen] = useState(false);
    const [modalData, setModalData] = useState<any[]>([]);

    const handleScan = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!domain.trim()) {
            toast({ title: "Validation Error", description: "Domain is required", variant: "destructive" });
            return;
        }

        // Strict restriction: No IPs allowed
        if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(domain.trim())) {
            toast({ title: "Restriction", description: "IP addresses are only allowed in Network Scanner. Please use a Domain.", variant: "destructive" });
            return;
        }

        setLoading(true);
        setResult(null);
        setScanId(null);

        try {
            const token = sessionStorage.getItem("access") || localStorage.getItem("access");
            const res = await fetch(`${API_BASE}/scan/`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "Authorization": `Bearer ${token}`
                },
                body: JSON.stringify({ domain: domain }),
            });

            const data = await res.json();

            if (!res.ok) {
                throw new Error(data.error || "Scan failed");
            }

            setResult(data.result);
            setScanId(data.scan_id);
            toast({ title: "Scan Complete", description: "Domain info retrieved." });

        } catch (error: any) {
            console.error(error);
            toast({ title: "Scan Failed", description: error.message, variant: "destructive" });
        }
        setLoading(false);
    };

    const handleDownload = async () => {
        if (!scanId) return;
        try {
            const blob = await api.downloadReport(scanId, 'domain');
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `${domain}_report.pdf`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            window.URL.revokeObjectURL(url);
        } catch (err: any) {
            toast({ title: "Download Failed", description: err.message, variant: "destructive" });
        }
    };

    const handleExpandGraph = async () => {
        try {
            const stats = await api.getScanStats('domain', 'weekly');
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
                        <div className={`w-12 h-12 rounded-xl flex items-center justify-center border badge-domain`}>
                            <FileSearch className="w-6 h-6" />
                        </div>
                        <div>
                            <h1 className="text-2xl font-bold text-foreground">Domain Scanner</h1>
                        </div>
                    </div>
                </section>

                <div className="border-t border-border" />

                {/* Scan Input */}
                <section className="animate-fade-in" style={{ animationDelay: '100ms' }}>
                    <Card className="p-6 bg-card border-border card-hover">
                        <h2 className="text-lg font-semibold text-foreground mb-4">Start New Scan</h2>
                        <form onSubmit={handleScan} className="flex gap-4 items-end">
                            <div className="flex-1">
                                <Label className="mb-2 block">Target Domain</Label>
                                <Input
                                    value={domain}
                                    onChange={(e) => setDomain(e.target.value)}
                                    placeholder="example.com"
                                    disabled={loading}
                                />
                            </div>
                            <Button type="submit" disabled={loading} className="bg-primary text-primary-foreground hover:bg-primary/90">
                                {loading ? "Scanning..." : <><Play className="w-4 h-4 mr-2" /> Start Scan</>}
                            </Button>
                        </form>
                    </Card>
                </section>

                {/* Results Section */}
                {result && (
                    <section className="animate-fade-in">
                        <div className="flex justify-between items-center mb-4">
                            <h2 className="text-xl font-semibold flex items-center gap-2">
                                <Globe className="w-5 h-5 text-primary" />
                                Scan Results
                            </h2>
                            {scanId && (
                                <Button variant="outline" size="sm" onClick={handleDownload}>
                                    <Download className="w-4 h-4 mr-2" /> PDF Report
                                </Button>
                            )}
                        </div>

                        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mb-6">
                            <Card className="p-4 bg-card border-border flex items-center gap-4">
                                <div className="p-2 bg-primary/10 rounded-lg">
                                    <Server className="w-5 h-5 text-primary" />
                                </div>
                                <div>
                                    <p className="text-sm text-muted-foreground">IP Address</p>
                                    <p className="font-mono text-lg">{result.ip || "N/A"}</p>
                                </div>
                            </Card>
                            <Card className="p-4 bg-card border-border flex items-center gap-4">
                                <div className="p-2 bg-primary/10 rounded-lg">
                                    <Hash className="w-5 h-5 text-primary" />
                                </div>
                                <div>
                                    <p className="text-sm text-muted-foreground">HTTP Status</p>
                                    <Badge variant={result.status_code < 400 ? "success" : "destructive"}>
                                        {result.status_code || "N/A"}
                                    </Badge>
                                </div>
                            </Card>
                        </div>

                        {result.headers && Object.keys(result.headers).length > 0 && (
                            <Card className="p-0 overflow-hidden bg-card border-border">
                                <div className="p-4 bg-secondary/10 border-b border-border">
                                    <h4 className="font-medium">HTTP Headers</h4>
                                </div>
                                <div className="overflow-x-auto">
                                    <Table>
                                        <TableHeader>
                                            <TableRow>
                                                <TableHead className="w-1/3">Header</TableHead>
                                                <TableHead>Value</TableHead>
                                            </TableRow>
                                        </TableHeader>
                                        <TableBody>
                                            {Object.entries(result.headers).map(([k, v]: any, i) => (
                                                <TableRow key={i}>
                                                    <TableCell className="font-medium text-muted-foreground">{k}</TableCell>
                                                    <TableCell className="font-mono text-xs break-all">{v}</TableCell>
                                                </TableRow>
                                            ))}
                                        </TableBody>
                                    </Table>
                                </div>
                            </Card>
                        )}
                    </section>
                )}

                {/* History and Trends */}
                <section className="animate-fade-in">
                    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                        <div className="lg:col-span-2">
                            <ScanHistoryTable type="domain" />
                        </div>
                        <div className="lg:col-span-1">
                            <ScannerGraph type="domain" onExpand={handleExpandGraph} />
                        </div>
                    </div>
                </section>

            </main>

            <GraphModal
                isOpen={modalOpen}
                onClose={() => setModalOpen(false)}
                title="Domain Scan Trends"
                data={modalData}
                type="domain"
                timeRange="weekly"
                onTimeRangeChange={(range) => console.log(range)}
            />
        </div>
    );
}
