// Turns a new link into a button that copies it. Without this, or if the
// browser refuses, the link itself is there to copy by hand.
(() => {
	const link = document.getElementById('link');
	const button = document.getElementById('copy');
	link.hidden = true;
	button.hidden = false;
	button.addEventListener('click', async () => {
		try {
			await navigator.clipboard.writeText(link.value);
			button.textContent = 'Copied';
		} catch {
			link.hidden = false;
			link.select();
			button.hidden = true;
		}
	});
})();
