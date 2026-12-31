import { redirect } from 'next/navigation';

export default function SourcesRoot() {
    redirect('/app/settings/cti/sources/feed-health');
}
