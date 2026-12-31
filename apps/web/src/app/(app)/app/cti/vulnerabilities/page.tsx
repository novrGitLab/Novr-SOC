import { redirect } from 'next/navigation';

export default function VulnerabilityRoot() {
    redirect('/app/cti/vulnerabilities/all-cves');
}
