import React from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Calendar, Clock } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { useNavigate } from 'react-router-dom';

export const ScheduledScansCard = () => {
    const navigate = useNavigate();

    // In a real app, verify status would be fetched here or passed as props.
    // For now, static representation or fetch logic.
    // Assuming we want a quick link to the manager.

    return (
        <Card className="hover:border-primary/50 transition-colors">
            <CardHeader className="flex flex-row items-center justify-between pb-2 space-y-0">
                <CardTitle className="text-sm font-medium">Scheduled Scans</CardTitle>
                <Calendar className="w-4 h-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
                <div className="text-2xl font-bold">Manage</div>
                <p className="text-xs text-muted-foreground mt-1">
                    Automate your security assessments
                </p>

                <div className="mt-4 flex items-center gap-2">
                    <Button
                        variant="outline"
                        size="sm"
                        className="w-full text-xs"
                        onClick={() => navigate('/schedule')}
                    >
                        <Clock className="w-3 h-3 mr-2" />
                        Configure Schedule
                    </Button>
                </div>
            </CardContent>
        </Card>
    );
};
