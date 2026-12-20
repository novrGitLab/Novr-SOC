(() => {
    const ticket = location.hash.slice(1);
    history.replaceState(null, '', location.pathname);
    const choice = document.querySelector('#os');
    const button = document.querySelector('#download');
    const status = document.querySelector('#status');
    const instructions = document.querySelector('#how');
    if (!/^[A-Za-z0-9_-]{30,80}$/.test(ticket)) {
        status.textContent = 'Open the full private link supplied by your administrator.';
        return;
    }
    const platform = navigator.userAgentData?.platform || navigator.platform || '';
    if (/mac/i.test(platform)) choice.value = 'macos';
    else if (/linux/i.test(platform)) choice.value = 'linux';
    button.disabled = false;
    button.addEventListener('click', async () => {
        button.disabled = true;
        choice.disabled = true;
        status.textContent = 'Preparing your installer…';
        instructions.textContent = '';
        try {
            const response = await fetch('./device/download', {
                method: 'POST', credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store',
                headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ticket, os: choice.value}),
            });
            if (!response.ok) {
                status.textContent = response.status === 404
                    ? 'This link has expired, was revoked, or has already enrolled a device. Ask for a new link.'
                    : 'The installer is unavailable. Please try again.';
                return;
            }
            const url = URL.createObjectURL(await response.blob());
            const file = document.createElement('a');
            file.href = url;
            file.download = choice.value === 'windows' ? 'novragent.ps1' : 'novragent.sh';
            document.body.append(file);
            file.click();
            file.remove();
            setTimeout(() => URL.revokeObjectURL(url), 30000);
            status.textContent = 'Installer downloaded.';
            instructions.textContent = choice.value === 'windows'
                ? 'Open PowerShell as Administrator in the download folder and run: powershell -NoProfile -ExecutionPolicy Bypass -File .\\novragent.ps1'
                : 'Open Terminal in the download folder and run: sudo sh novragent.sh';
        } catch {
            status.textContent = 'The download failed. Check your connection and try again.';
        } finally {
            button.disabled = false;
            choice.disabled = false;
        }
    });
})();
