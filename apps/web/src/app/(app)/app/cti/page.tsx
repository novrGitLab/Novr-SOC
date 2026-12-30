import { redirect } from 'next/navigation';

export default function CtiRoot() {
    redirect('/app/cti/vulnerabilities/all-cves');
}
