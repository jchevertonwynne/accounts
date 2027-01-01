// Makes and uses passkeys. Each form with one of these buttons starts hidden,
// since without this, or in a browser that has no passkeys, it can do nothing.
// The browser asks for a finger, face or PIN; what it answers goes in the
// form's hidden fields, and the form is sent like any other.
(() => {
	if (!window.PublicKeyCredential) return;

	const bytes = (text) => Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));
	const text = (buffer) => {
		const chars = Array.from(new Uint8Array(buffer), (b) => String.fromCharCode(b)).join('');
		return btoa(chars).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
	};

	const make = async (d) => {
		const made = await navigator.credentials.create({
			publicKey: {
				challenge: bytes(d.challenge),
				rp: { id: d.rp, name: 'Accounts' },
				user: { id: bytes(d.handle), name: d.user, displayName: d.user },
				pubKeyCredParams: d.algorithms.split(',').map((alg) => ({ type: 'public-key', alg: Number(alg) })),
				authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
				excludeCredentials: d.exclude.split(',').filter(Boolean).map((id) => ({ type: 'public-key', id: bytes(id) })),
			},
		});
		return {
			credential: text(made.rawId),
			client_data: text(made.response.clientDataJSON),
			auth_data: text(made.response.getAuthenticatorData()),
			public_key: text(made.response.getPublicKey()),
			algorithm: made.response.getPublicKeyAlgorithm(),
		};
	};

	const use = async (d) => {
		const used = await navigator.credentials.get({
			publicKey: { challenge: bytes(d.challenge), rpId: d.rp, userVerification: 'required' },
		});
		return {
			credential: text(used.rawId),
			client_data: text(used.response.clientDataJSON),
			auth_data: text(used.response.authenticatorData),
			signature: text(used.response.signature),
		};
	};

	const why = (err) => {
		// The browser does not say whether they changed their mind, it took too
		// long, or there was no passkey to use.
		if (err.name === 'NotAllowedError' || err.name === 'AbortError') return 'No passkey was used. You can try again.';
		if (err.name === 'InvalidStateError') return 'This device already has a passkey for your account. Sign in with it.';
		return "This browser couldn't do that. Try Chrome or Safari.";
	};

	for (const form of document.querySelectorAll('form.passkey')) {
		const button = form.querySelector('button');
		const status = form.querySelector('[role=status]');
		form.hidden = false;
		form.addEventListener('submit', async (event) => {
			event.preventDefault();
			button.disabled = true;
			status.textContent = '';
			try {
				const fields = await (form.dataset.exclude === undefined ? use : make)(form.dataset);
				for (const [name, value] of Object.entries(fields)) form.elements[name].value = value;
				form.submit();
			} catch (err) {
				status.textContent = why(err);
			}
			button.disabled = false;
		});
	}
	for (const el of document.querySelectorAll('.no-passkeys')) el.hidden = true;
})();
