'use client';

// A Endpoint Intelligence agent is an asset. This route resolves an agent id to its asset and opens the asset page (kept so existing links work).
import Link from 'next/link';
import { useCallback, useEffect } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { Monitor } from 'lucide-react';
import { PageHeader, btn } from '@/components/features/vms/kit';
import { Card } from '@/components/features/vms/ui';
import { assetsApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { useResource } from '@/foundation/ui/useResource';

export default function EndpointToAssetRedirect() {
    const { agentId } = useParams<{ agentId: string }>();
    const { orgId } = useSession();
    const router = useRouter();
    const found = useResource(useCallback(() => assetsApi.list(orgId, { q: agentId, limit: 50 }), [orgId, agentId]));
    const asset = found.data?.items.find((a) => a.monitoring.wazuh_agent_id === agentId);
    useEffect(() => { if (asset) router.replace(`/app/assets/${asset.id}`); }, [asset, router]);
    return (
        <>
            <PageHeader title="Endpoint" icon={Monitor} />
            {found.error ? <ApiErrorState error={found.error} onRetry={found.reload} />
                : found.data === undefined || asset ? <LoadingState label="Opening the asset" />
                    : <Card><p className="text-sm">Endpoint Intelligence agent #{agentId} is not in this organization&apos;s asset inventory yet. Run a Endpoint Intelligence sync from the asset inventory, then open it there.</p>
                        <Link href="/app/assets" className={`${btn('secondary')} mt-3 inline-flex`}>Open the asset inventory</Link></Card>}
        </>
    );
}
