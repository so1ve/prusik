import { formatRelativeTime, parseTimestampMs } from '#lib/utils/time.ts';
import { resolveOwnerByDid } from './identity.svelte.ts';
import type { Comment, Issue, OwnerProfile, PullRequest } from './types.ts';
import { CONCURRENCY, HttpError, cached, mapConcurrent, paginateXrpc } from './xrpc.ts';

type TextField = string | { text?: string };
type OidField = string | { sha1?: string; sha256?: string };

interface WireRecord<V> {
	uri: string;
	value: V;
}

interface WireTicketValue {
	title?: TextField;
	body?: TextField;
	state?: string;
	createdAt?: string;
	targetBranch?: string;
	'x-tngl-editor'?: string;
}

interface WirePatchValue {
	ticket?: string;
	createdAt?: string;
	base?: OidField;
	head?: OidField;
	source?: { branch?: string };
	'x-tngl-editor'?: string;
}

interface WireCommentValue {
	subject?: { uri?: string };
	createdAt?: string;
	body?: TextField;
	'x-tngl-editor'?: string;
}

interface WireListRecords<V> {
	records: WireRecord<V>[];
	cursor?: string;
}

interface RepoSocialBundle {
	issues: Issue[];
	pulls: PullRequest[];
}

const socialCache = new Map<string, Promise<RepoSocialBundle>>();

function extractText(val?: TextField): string {
	if (typeof val === 'string') return val;
	return typeof val?.text === 'string' ? val.text : '';
}

function extractOid(val?: OidField): string {
	if (typeof val === 'string') return val;
	return val?.sha1 ?? val?.sha256 ?? '';
}

function rkeyFromAtUri(uri: string): string {
	const idx = uri.lastIndexOf('/');
	return idx === -1 ? uri : uri.slice(idx + 1);
}

function pushGrouped<K, V>(map: Map<K, V[]>, key: K, item: V) {
	const list = map.get(key);
	if (list) list.push(item);
	else map.set(key, [item]);
}

async function listAllRecords<V>(repoId: string, collection: string): Promise<WireRecord<V>[]> {
	try {
		return await paginateXrpc<WireRecord<V>, WireListRecords<V>>(
			'com.atproto.repo.listRecords',
			{ repo: repoId, collection, limit: 100 },
			(res) => res.records,
			3
		);
	} catch (err) {
		if (err instanceof HttpError && (err.status === 400 || err.status === 404)) return [];
		throw err;
	}
}

function loadSocial(repoId: string, defaultBranch = 'main'): Promise<RepoSocialBundle> {
	return cached(socialCache, repoId, async () => {
		const [tickets, patches, comments] = await Promise.all([
			listAllRecords<WireTicketValue>(repoId, 'org.tangled.track.ticket'),
			listAllRecords<WirePatchValue>(repoId, 'org.tangled.review.patch'),
			listAllRecords<WireCommentValue>(repoId, 'org.tangled.feed.comment')
		]);

		const dids = new Set<string>();
		for (const rec of [...tickets, ...patches, ...comments]) {
			const editor = rec.value['x-tngl-editor'];
			if (editor?.startsWith('did:')) dids.add(editor);
		}

		const profiles = new Map<string, OwnerProfile>();
		await mapConcurrent([...dids], CONCURRENCY, async (did) => {
			profiles.set(did, await resolveOwnerByDid(did));
		});
		const resolveAuthor = (editor?: string): string =>
			editor ? (profiles.get(editor)?.handle ?? editor) : 'unknown';

		const patchesByTicket = new Map<string, WireRecord<WirePatchValue>[]>();
		for (const patch of patches) {
			if (patch.value.ticket) pushGrouped(patchesByTicket, patch.value.ticket, patch);
		}

		const commentsBySubject = new Map<string, Comment[]>();
		for (const cm of comments) {
			const uri = cm.value.subject?.uri;
			if (!uri) continue;
			pushGrouped(commentsBySubject, uri, {
				id: rkeyFromAtUri(cm.uri),
				author: resolveAuthor(cm.value['x-tngl-editor']),
				date: formatRelativeTime(cm.value.createdAt),
				body: extractText(cm.value.body)
			});
		}

		const issues: Issue[] = [];
		const pulls: PullRequest[] = [];

		for (const ticket of tickets) {
			const id = rkeyFromAtUri(ticket.uri);
			const rawState = (ticket.value.state ?? 'open').toLowerCase();
			const ticketComments = [...(commentsBySubject.get(ticket.uri) ?? [])];
			const base = {
				id,
				title: extractText(ticket.value.title) || '(untitled)',
				author: resolveAuthor(ticket.value['x-tngl-editor']),
				date: formatRelativeTime(ticket.value.createdAt),
				body: extractText(ticket.value.body),
				comments: ticketComments
			};

			const attachedPatches = patchesByTicket.get(id);
			if (attachedPatches && attachedPatches.length > 0) {
				attachedPatches.sort(
					(a, b) => parseTimestampMs(a.value.createdAt) - parseTimestampMs(b.value.createdAt)
				);
				for (const p of attachedPatches) {
					ticketComments.push(...(commentsBySubject.get(p.uri) ?? []));
				}
				const latest = attachedPatches[attachedPatches.length - 1];
				const baseOid = extractOid(latest.value.base);
				const headOid = extractOid(latest.value.head);
				const headRef = latest.value.source?.branch || headOid.slice(0, 7) || 'patch';

				pulls.push({
					...base,
					state: rawState === 'completed' ? 'merged' : rawState === 'closed' ? 'closed' : 'open',
					baseRef: ticket.value.targetBranch || defaultBranch,
					headRef,
					baseOid,
					headOid
				});
			} else {
				issues.push({
					...base,
					state: rawState === 'open' ? 'open' : 'closed'
				});
			}
		}

		return { issues, pulls };
	});
}

export async function listIssues(repoId: string, defaultBranch?: string): Promise<Issue[]> {
	return (await loadSocial(repoId, defaultBranch)).issues;
}

export async function getIssue(
	repoId: string,
	id: string,
	defaultBranch?: string
): Promise<Issue | undefined> {
	return (await loadSocial(repoId, defaultBranch)).issues.find((item) => item.id === id);
}

export async function listPulls(repoId: string, defaultBranch?: string): Promise<PullRequest[]> {
	return (await loadSocial(repoId, defaultBranch)).pulls;
}

export async function getPull(
	repoId: string,
	id: string,
	defaultBranch?: string
): Promise<PullRequest | undefined> {
	return (await loadSocial(repoId, defaultBranch)).pulls.find((item) => item.id === id);
}
