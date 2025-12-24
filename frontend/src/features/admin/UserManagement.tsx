import React, { useState, useEffect } from 'react';
import { api } from '@/services/api';
import { useToast } from '@/hooks/use-toast';
import { Card, CardHeader, CardTitle, CardDescription, CardContent, CardFooter } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { UserPlus, ShieldAlert, Trash2, Edit, History, MoreHorizontal } from 'lucide-react';
import {
    Table,
    TableBody,
    TableCell,
    TableHead,
    TableHeader,
    TableRow,
} from "@/components/ui/table";
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogHeader,
    DialogTitle,
    DialogFooter,
} from "@/components/ui/dialog";
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuLabel,
    DropdownMenuSeparator,
    DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
    AlertDialog,
    AlertDialogAction,
    AlertDialogCancel,
    AlertDialogContent,
    AlertDialogDescription,
    AlertDialogFooter,
    AlertDialogHeader,
    AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";

const UserManagement = () => {
    const { toast } = useToast();
    const [users, setUsers] = useState<any[]>([]);
    const [loadingUsers, setLoadingUsers] = useState(true);

    // Master Admin Detection
    const [isMasterAdmin, setIsMasterAdmin] = useState(false);
    const [groupedUsers, setGroupedUsers] = useState<{ [key: string]: any[] }>({});

    // Create Form State
    const [createFormData, setCreateFormData] = useState({
        username: '',
        email: '',
        password: '',
        role: 'user' // 'user' or 'superuser'
    });
    const [creating, setCreating] = useState(false);

    // Edit State
    const [editingUser, setEditingUser] = useState<any>(null);
    const [editFormData, setEditFormData] = useState({
        username: '',
        email: '',
        password: ''
    });
    const [updating, setUpdating] = useState(false);
    const [isEditOpen, setIsEditOpen] = useState(false);

    // History State
    const [historyUser, setHistoryUser] = useState<any>(null);
    const [sessionHistory, setSessionHistory] = useState<any[]>([]);
    const [loadingHistory, setLoadingHistory] = useState(false);
    const [isHistoryOpen, setIsHistoryOpen] = useState(false);

    // Delete State
    const [userToDelete, setUserToDelete] = useState<any>(null);

    useEffect(() => {
        fetchUsers();
    }, []);

    const fetchUsers = async () => {
        try {
            setLoadingUsers(true);
            const data = await api.getUsers();
            setUsers(data);

            // Detection Logic
            let masterAdminFound = false;
            // Check if we can see users from multiple creators
            const creators = new Set(data.map((u: any) => u.created_by_username));
            if (creators.size > 1) {
                masterAdminFound = true;
            }
            // Check if any visible user has is_master_admin flag (implies we are master or viewing master context)
            if (data.some((u: any) => u.is_master_admin)) {
                masterAdminFound = true;
            }
            setIsMasterAdmin(masterAdminFound);

            // Grouping Logic
            const groups: { [key: string]: any[] } = {};
            data.forEach((u: any) => {
                const creator = u.created_by_username || 'System / Unknown';
                if (!groups[creator]) {
                    groups[creator] = [];
                }
                groups[creator].push(u);
            });
            setGroupedUsers(groups);

        } catch (error) {
            console.error("Failed to fetch users", error);
        } finally {
            setLoadingUsers(false);
        }
    };

    const handleCreateChange = (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => {
        setCreateFormData({
            ...createFormData,
            [e.target.name]: e.target.value
        });
    };

    const handleCreateSubmit = async (e: React.FormEvent) => {
        e.preventDefault();
        setCreating(true);

        if (!createFormData.username || !createFormData.password) {
            toast({ title: "Validation Error", description: "Username and password are required", variant: 'destructive' });
            setCreating(false);
            return;
        }

        try {
            const payload = {
                ...createFormData,
                is_superuser: createFormData.role === 'superuser'
            };
            await api.createUser(payload);
            toast({ title: "Success", description: `User ${createFormData.username} created successfully` });
            setCreateFormData({ username: '', email: '', password: '', role: 'user' });
            fetchUsers();
        } catch (error: any) {
            const msg = error.message || "Failed to create user";
            toast({ title: "Error", description: msg, variant: 'destructive' });
        } finally {
            setCreating(false);
        }
    };

    const handleDeleteUser = async () => {
        if (!userToDelete) return;
        try {
            await api.deleteUser(userToDelete.id);
            toast({ title: "User Deleted", description: "The user has been permanently deleted." });
            // Optimistic update
            fetchUsers();
            setUserToDelete(null);
        } catch (error: any) {
            toast({ title: "Error", description: "Failed to delete user", variant: 'destructive' });
        }
    };

    const openEditModal = (user: any) => {
        setEditingUser(user);
        setEditFormData({
            username: user.username,
            email: user.email || '',
            password: ''
        });
        setIsEditOpen(true);
    };

    const handleEditChange = (e: React.ChangeEvent<HTMLInputElement>) => {
        setEditFormData({ ...editFormData, [e.target.name]: e.target.value });
    };

    const handleEditSubmit = async () => {
        if (!editingUser) return;
        setUpdating(true);
        try {
            const payload: any = {
                username: editFormData.username,
                email: editFormData.email,
            };
            if (editFormData.password) {
                payload.password = editFormData.password;
            }

            await api.updateUser(editingUser.id, payload);
            toast({ title: "User Updated", description: "User details have been updated." });
            setIsEditOpen(false);
            fetchUsers();
        } catch (error: any) {
            toast({ title: "Error", description: "Failed to update user", variant: 'destructive' });
        } finally {
            setUpdating(false);
        }
    };

    const openHistoryModal = async (user: any) => {
        setHistoryUser(user);
        setIsHistoryOpen(true);
        setLoadingHistory(true);
        try {
            const history = await api.getUserSessionHistory(user.id);
            setSessionHistory(history);
        } catch (error) {
            toast({ title: "Error", description: "Failed to fetch history" });
        } finally {
            setLoadingHistory(false);
        }
    };

    const formatDuration = (durationStr: string) => {
        if (!durationStr) return '-';
        return durationStr.split('.')[0];
    };

    // Render Helper
    const renderTable = (userList: any[]) => (
        <Table>
            <TableHeader>
                <TableRow>
                    <TableHead>Username</TableHead>
                    <TableHead>Email</TableHead>
                    <TableHead>Role</TableHead>
                    <TableHead>Created By</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                </TableRow>
            </TableHeader>
            <TableBody>
                {userList.map((user) => (
                    <TableRow key={user.id}>
                        <TableCell className="font-medium">
                            {user.username}
                            {user.is_master_admin && <Badge variant="outline" className="ml-2 border-yellow-500 text-yellow-600">Master</Badge>}
                        </TableCell>
                        <TableCell>{user.email || '-'}</TableCell>
                        <TableCell>
                            {user.is_superuser ? <Badge variant="default">Admin</Badge> : <Badge variant="secondary">User</Badge>}
                        </TableCell>
                        <TableCell className='text-muted-foreground text-xs'>{user.created_by_username || 'System'}</TableCell>
                        <TableCell className="text-right">
                            <DropdownMenu>
                                <DropdownMenuTrigger asChild>
                                    <Button variant="ghost" className="h-8 w-8 p-0">
                                        <span className="sr-only">Open menu</span>
                                        <MoreHorizontal className="h-4 w-4" />
                                    </Button>
                                </DropdownMenuTrigger>
                                <DropdownMenuContent align="end">
                                    <DropdownMenuLabel>Actions</DropdownMenuLabel>
                                    <DropdownMenuItem onClick={() => openEditModal(user)}>
                                        <Edit className="mr-2 h-4 w-4" /> Edit Details
                                    </DropdownMenuItem>
                                    <DropdownMenuItem onClick={() => openHistoryModal(user)}>
                                        <History className="mr-2 h-4 w-4" /> View History
                                    </DropdownMenuItem>
                                    <DropdownMenuSeparator />
                                    <DropdownMenuItem onClick={() => setUserToDelete(user)} className="text-red-600 focus:text-red-600">
                                        <Trash2 className="mr-2 h-4 w-4" /> Delete User
                                    </DropdownMenuItem>
                                </DropdownMenuContent>
                            </DropdownMenu>
                        </TableCell>
                    </TableRow>
                ))}
            </TableBody>
        </Table>
    );

    return (
        <div className="container mx-auto px-4 py-8 max-w-6xl">
            <div className="mb-8 flex items-center gap-3">
                <div className="p-2 bg-primary/10 rounded-lg">
                    <UserPlus className="w-6 h-6 text-primary" />
                </div>
                <div>
                    <h1 className="text-2xl font-bold tracking-tight">User Management</h1>
                    <p className="text-muted-foreground">Manage user accounts, permissions, and view activity logs.</p>
                </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
                {/* Create User Column */}
                <div className="lg:col-span-1">
                    <Card className="border-border/50 shadow-md">
                        <CardHeader className="bg-muted/30 pb-4 border-b border-border/50">
                            <CardTitle className="text-lg">Create New User</CardTitle>
                            <CardDescription>Add a new user to the system.</CardDescription>
                        </CardHeader>
                        <form onSubmit={handleCreateSubmit}>
                            <CardContent className="space-y-4 pt-4">
                                <div className="space-y-2">
                                    <Label htmlFor="create-username">Username</Label>
                                    <Input id="create-username" name="username" value={createFormData.username} onChange={handleCreateChange} required />
                                </div>
                                <div className="space-y-2">
                                    <Label htmlFor="create-email">Email (Optional)</Label>
                                    <Input id="create-email" name="email" type="email" value={createFormData.email} onChange={handleCreateChange} />
                                </div>
                                <div className="space-y-2">
                                    <Label htmlFor="create-password">Password</Label>
                                    <Input id="create-password" name="password" type="password" value={createFormData.password} onChange={handleCreateChange} required />
                                </div>
                                {isMasterAdmin && (
                                    <div className="space-y-2">
                                        <Label htmlFor="create-role">Role</Label>
                                        <select
                                            id="create-role"
                                            name="role"
                                            value={createFormData.role}
                                            onChange={handleCreateChange}
                                            className="flex h-10 w-full items-center justify-between rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50"
                                        >
                                            <option value="user">Regular User</option>
                                            <option value="superuser">Superuser (Admin)</option>
                                        </select>
                                    </div>
                                )}
                            </CardContent>
                            <CardFooter className="bg-muted/10 border-t border-border/50 pt-4">
                                <Button type="submit" disabled={creating} className="w-full">
                                    {creating ? "Creating..." : "Create User"}
                                </Button>
                            </CardFooter>
                        </form>
                    </Card>

                    <div className="mt-6 p-4 border border-blue-500/20 bg-blue-500/5 rounded-lg flex items-start gap-4">
                        <ShieldAlert className="w-5 h-5 text-blue-500 mt-0.5" />
                        <div>
                            <h4 className="font-medium text-sm text-blue-500 mb-1">Superuser Area</h4>
                            <p className="text-sm text-muted-foreground">Only superusers can access this page.</p>
                        </div>
                    </div>
                </div>

                {/* User List Column */}
                <div className="lg:col-span-2 space-y-6">
                    {loadingUsers ? (
                        <Card className="border-border/50 shadow-md p-8 text-center">Loading users...</Card>
                    ) : users.length === 0 ? (
                        <Card className="border-border/50 shadow-md p-8 text-center">No users found.</Card>
                    ) : (
                        Object.keys(groupedUsers).sort().map((creatorName) => (
                            <Card key={creatorName} className="border-border/50 shadow-md">
                                <CardHeader className="bg-muted/30 pb-4 border-b border-border/50">
                                    <CardTitle className="text-base flex items-center gap-2">
                                        Users created by: <span className="text-primary">{creatorName}</span>
                                        <Badge variant="outline" className="ml-auto">{groupedUsers[creatorName].length} Users</Badge>
                                    </CardTitle>
                                </CardHeader>
                                <CardContent className="p-0">
                                    {renderTable(groupedUsers[creatorName])}
                                </CardContent>
                            </Card>
                        ))
                    )}
                </div>
            </div>

            {/* Edit Dialog */}
            <Dialog open={isEditOpen} onOpenChange={setIsEditOpen}>
                <DialogContent>
                    <DialogHeader>
                        <DialogTitle>Edit User</DialogTitle>
                        <DialogDescription>Update user details. Leave password blank to keep it unchanged.</DialogDescription>
                    </DialogHeader>
                    <div className="space-y-4 py-4">
                        <div className="space-y-2">
                            <Label htmlFor="edit-username">Username</Label>
                            <Input id="edit-username" name="username" value={editFormData.username} onChange={handleEditChange} />
                        </div>
                        <div className="space-y-2">
                            <Label htmlFor="edit-email">Email (Optional)</Label>
                            <Input id="edit-email" name="email" value={editFormData.email} onChange={handleEditChange} />
                        </div>
                        <div className="space-y-2">
                            <Label htmlFor="edit-password">New Password</Label>
                            <Input id="edit-password" name="password" type="password" placeholder="Leave blank to keep current" value={editFormData.password} onChange={handleEditChange} />
                        </div>
                    </div>
                    <DialogFooter>
                        <Button variant="outline" onClick={() => setIsEditOpen(false)}>Cancel</Button>
                        <Button onClick={handleEditSubmit} disabled={updating}>
                            {updating ? "Updating..." : "Save Changes"}
                        </Button>
                    </DialogFooter>
                </DialogContent>
            </Dialog>

            {/* History Dialog */}
            <Dialog open={isHistoryOpen} onOpenChange={setIsHistoryOpen}>
                <DialogContent className="max-w-3xl">
                    <DialogHeader>
                        <DialogTitle>Session History</DialogTitle>
                        <DialogDescription>
                            Login activity for {historyUser?.username}.
                        </DialogDescription>
                    </DialogHeader>
                    <div className="border rounded-md max-h-[60vh] overflow-y-auto">
                        <Table>
                            <TableHeader>
                                <TableRow>
                                    <TableHead>Login Time</TableHead>
                                    <TableHead>Logout Time</TableHead>
                                    <TableHead>Duration</TableHead>
                                </TableRow>
                            </TableHeader>
                            <TableBody>
                                {loadingHistory ? (
                                    <TableRow>
                                        <TableCell colSpan={3} className="text-center">Loading history...</TableCell>
                                    </TableRow>
                                ) : sessionHistory.length === 0 ? (
                                    <TableRow>
                                        <TableCell colSpan={3} className="text-center">No session history found.</TableCell>
                                    </TableRow>
                                ) : (
                                    sessionHistory.map((log) => (
                                        <TableRow key={log.id}>
                                            <TableCell>{new Date(log.login_time).toLocaleString()}</TableCell>
                                            <TableCell>{log.logout_time ? new Date(log.logout_time).toLocaleString() : <Badge variant="outline" className="text-green-600 border-green-600">Active</Badge>}</TableCell>
                                            <TableCell>{formatDuration(log.duration)}</TableCell>
                                        </TableRow>
                                    ))
                                )}
                            </TableBody>
                        </Table>
                    </div>
                    <DialogFooter>
                        <Button onClick={() => setIsHistoryOpen(false)}>Close</Button>
                    </DialogFooter>
                </DialogContent>
            </Dialog>

            {/* Delete Alert */}
            <AlertDialog open={!!userToDelete} onOpenChange={(open) => !open && setUserToDelete(null)}>
                <AlertDialogContent>
                    <AlertDialogHeader>
                        <AlertDialogTitle>Are you absolutely sure?</AlertDialogTitle>
                        <AlertDialogDescription>
                            This action cannot be undone. This will permanently delete the user account
                            <strong> {userToDelete?.username}</strong> and remove their data from our servers.
                        </AlertDialogDescription>
                    </AlertDialogHeader>
                    <AlertDialogFooter>
                        <AlertDialogCancel>Cancel</AlertDialogCancel>
                        <AlertDialogAction onClick={handleDeleteUser} className="bg-red-600 hover:bg-red-700">
                            Delete User
                        </AlertDialogAction>
                    </AlertDialogFooter>
                </AlertDialogContent>
            </AlertDialog>
        </div>
    );
};

export default UserManagement;
