import { redirect } from 'next/navigation';

export default function Index() {
    redirect('/app/cti/threat-library/known-threats');
}
