'use client';

// Credential vault: write-only secrets for authenticated assessment, and the scopes each may be used against.
import { KeyRound } from 'lucide-react';
import { PageHeader } from '@/components/features/vms/kit';
import { Bindings } from '../_vlm/Bindings';
import { VaultPanel } from '../scans/VaultPanel';

export default function VaultPage() {
    return (
        <>
            <PageHeader title="Credential vault" icon={KeyRound}
                description="Least-privilege scan accounts. Secrets are sealed with a per-credential key, shown once, never returned by any endpoint, and handed only to the worker that claims a job which uses them. SNMPv3 takes its secret as a JSON object." />
            <VaultPanel />
            <Bindings />
        </>
    );
}
