// Turns notifications on for this browser. The browser hands over an address to
// send to, which goes in the form's hidden fields.
(async () => {
	if (!('serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window)) return;
	document.getElementById('push-none').hidden = true;
	const form = document.getElementById('push-on');
	const button = form.querySelector('button');
	const status = form.querySelector('[role=status]');

	const bytes = (text) => Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));
	const hex = (buffer) => Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');

	// Whether this browser is one of those listed, and if so which.
	const here = async () => {
		const registration = await navigator.serviceWorker.getRegistration();
		const subscription = await registration?.pushManager.getSubscription();
		const devices = document.getElementById('push-devices');
		if (!subscription || !devices) return false;
		const mark = hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(subscription.endpoint)));
		const attribute = Array.from(devices.attributes).find((a) => a.value === mark);
		if (!attribute) return false;
		const id = attribute.name.slice('data-'.length);
		const title = devices.querySelector(`input[value="${id}"]`)?.closest('li').querySelector('strong');
		title?.append(' (this device)');
		return true;
	};
	form.hidden = await here().catch(() => false);

	form.addEventListener('submit', async (event) => {
		event.preventDefault();
		button.disabled = true;
		status.textContent = '';
		try {
			if (await Notification.requestPermission() !== 'granted') {
				status.textContent = "Notifications are blocked for this site. You can allow them in your browser's settings.";
				return;
			}
			await navigator.serviceWorker.register('/sw.js');
			const { pushManager } = await navigator.serviceWorker.ready;
			// One left from before may be for a key that has since changed.
			await (await pushManager.getSubscription())?.unsubscribe();
			const made = await pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: bytes(form.dataset.key) });
			const { endpoint, keys } = made.toJSON();
			for (const [name, value] of Object.entries({ endpoint, ...keys })) {
				if (form.elements[name]) form.elements[name].value = value;
			}
			form.submit();
		} catch (err) {
			status.textContent = `This browser couldn't turn them on. (${err?.name || 'Unknown error'})`;
		} finally {
			button.disabled = false;
		}
	});
})();
