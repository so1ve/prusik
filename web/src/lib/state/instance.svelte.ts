import type { InstanceInfo } from '#lib/knot/types.ts';
import {
	KNOT_BASE_URL,
	decodeDidWeb,
	fetchJson,
	getFallbackHost,
	safeHttpUrl
} from '#lib/knot/xrpc.ts';

interface WireDescribeKnot {
	did: string;
	version: string;
	links?: {
		privacyPolicy?: string;
		termsOfService?: string;
	};
	contact?: {
		email?: string;
	};
}

class InstanceState {
	info = $state<InstanceInfo>({
		host: getFallbackHost(),
		version: '',
		footerLinks: []
	});

	private pending?: Promise<void>;

	load() {
		this.pending ??= fetchJson<WireDescribeKnot>('org.tangled.knot.describeKnot')
			.then((data) => {
				const footerLinks: InstanceInfo['footerLinks'] = [];
				const privacy = safeHttpUrl(data.links?.privacyPolicy);
				const terms = safeHttpUrl(data.links?.termsOfService);
				if (privacy) footerLinks.push({ label: 'Privacy', href: privacy, external: true });
				if (terms) footerLinks.push({ label: 'Terms', href: terms, external: true });
				if (data.contact?.email) {
					footerLinks.push({ label: 'Contact', href: `mailto:${data.contact.email}` });
				}
				footerLinks.push(
					{ label: 'DID Document', href: `${KNOT_BASE_URL}/.well-known/did.json`, external: true },
					{ label: 'Tangled', href: 'https://tangled.org', external: true }
				);

				this.info = {
					host: decodeDidWeb(data.did) ?? getFallbackHost(),
					version: data.version,
					footerLinks
				};
			})
			.catch(() => {
				this.pending = undefined;
			});
	}
}

export const instanceState = new InstanceState();
