// Endpoints are part of Assets: every Wazuh agent is an asset with its own monitoring facts. This route is kept so existing links work.
import { redirect } from 'next/navigation';

export default function EndpointsRedirect() {
    redirect('/app/assets');
}
