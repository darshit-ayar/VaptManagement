import React, { useState, useEffect } from 'react';
import { api } from '@/services/api';

const SessionHistoryTable = () => {
    const [sessions, setSessions] = useState([]);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        fetchSessions();
    }, []);

    const fetchSessions = async () => {
        try {
            const data = await api.getSessionHistory();
            setSessions(data);
        } catch (error) {
            console.error("Failed to fetch session history", error);
        } finally {
            setLoading(false);
        }
    };

    const formatDuration = (durationStr) => {
        if (!durationStr) return '-';
        // Django duration comes as "P0DT12H30M15S" or similar iso string in some settings, 
        // OR as "DD HH:MM:SS.uuuuuu" string if using default serializer
        // Let's assume standard string for now or just display it.
        // If it's pure seconds/string, we show it. 
        // A simple cleanup:
        return durationStr.split('.')[0];
    };

    return (
        <div className="bg-card border border-border rounded-xl p-6 mt-8">
            <div className="flex justify-between items-center mb-6">
                <h3 className="text-lg font-semibold text-foreground">Session History</h3>
                <button
                    onClick={fetchSessions}
                    className="text-sm text-primary hover:text-primary/80 transition-colors"
                >
                    Refresh
                </button>
            </div>

            <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                    <thead>
                        <tr className="border-b border-border">
                            <th className="pb-3 text-muted-foreground font-medium">Login Time</th>
                            <th className="pb-3 text-muted-foreground font-medium">Logout Time</th>
                            <th className="pb-3 text-muted-foreground font-medium">Duration</th>
                        </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                        {loading ? (
                            <tr>
                                <td colSpan="3" className="py-4 text-center text-muted-foreground">Loading...</td>
                            </tr>
                        ) : sessions.length === 0 ? (
                            <tr>
                                <td colSpan="3" className="py-4 text-center text-muted-foreground">No session history found.</td>
                            </tr>
                        ) : (
                            sessions.map((session) => (
                                <tr key={session.id} className="group hover:bg-muted/50 transition-colors">
                                    <td className="py-3 text-foreground">
                                        {new Date(session.login_time).toLocaleString()}
                                    </td>
                                    <td className="py-3 text-foreground">
                                        {session.logout_time ? new Date(session.logout_time).toLocaleString() : <span className="text-success font-medium">Active</span>}
                                    </td>
                                    <td className="py-3 text-foreground font-mono">
                                        {session.duration ? formatDuration(session.duration) : '-'}
                                    </td>
                                </tr>
                            ))
                        )}
                    </tbody>
                </table>
            </div>
        </div>
    );
};

export default SessionHistoryTable;
