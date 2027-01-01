// Shows each time in the reader's own timezone, and shows a new choice of whom
// without the button. Without this, times are in UTC.
(() => {
	const format = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
	for (const time of document.querySelectorAll('time')) time.textContent = format.format(new Date(time.dateTime));
	const choice = document.getElementById('with');
	if (!choice) return;
	choice.form.querySelector('button').hidden = true;
	choice.addEventListener('change', () => choice.form.submit());
})();
