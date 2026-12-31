// Turns a new link into buttons that share or copy it. Without this, or if the
// browser refuses, the link itself is there to copy by hand.
(() => {
	const link = document.getElementById('link');
	const copy = document.getElementById('copy');
	const share = document.getElementById('share');
	link.hidden = true;
	copy.hidden = false;
	copy.addEventListener('click', async () => {
		try {
			await navigator.clipboard.writeText(link.value);
			copy.textContent = 'Copied';
		} catch {
			link.hidden = false;
			link.select();
			copy.hidden = true;
		}
	});
	const message = { text: share.dataset.text, url: link.value };
	if (navigator.canShare?.(message)) {
		share.hidden = false;
		copy.classList.add('quiet');
		// Rejected when they change their mind, which is nothing to report.
		share.addEventListener('click', () => navigator.share(message).catch(() => {}));
	}
})();
