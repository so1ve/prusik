export interface InstanceInfo {
	host: string;
	version: string;
	footerLinks: { label: string; href: string; external?: boolean }[];
}

export interface OwnerProfile {
	handle: string;
	displayName: string;
	avatar?: string;
	bio?: string;
	links?: string[];
	externalUrl?: string;
}

export interface LanguageStat {
	name: string;
	pct: number;
	color: string;
}

export interface GitRef {
	name: string;
	sha: string;
	updatedAt?: string;
	isDefault?: boolean;
}

export interface ArchiveLink {
	format: 'tar.gz' | 'zip';
	url: string;
}

export interface CommitSignature {
	status: 'verified' | 'unverified' | 'invalid';
	format: 'ssh' | 'gpg';
	signerDid?: string;
	keyFingerprint?: string;
	reason?: string;
}

export interface CommitMeta {
	sha: string;
	fullSha: string;
	message: string;
	author: string;
	authorKey?: string;
	authorHandle?: string;
	authorAvatar?: string;
	date: string;
	signature?: CommitSignature;
}

export interface CommitSummary extends CommitMeta {
	group: string;
	body?: string;
	timestampMs: number;
}

export interface CommitPage {
	commits: CommitSummary[];
	cursor?: string;
}

export interface DiffLine {
	kind: 'hunk' | 'context' | 'add' | 'del';
	oldLine?: number;
	newLine?: number;
	text: string;
}

export interface DiffFile {
	path: string;
	oldPath?: string;
	change: 'added' | 'deleted' | 'renamed' | 'modified';
	added: number;
	removed: number;
	status?: 'binary' | 'submodule' | 'truncated';
	lines: DiffLine[];
	loadDiff?: () => Promise<DiffLine[]>;
}

export interface CommitDetail extends CommitSummary {
	added: number;
	removed: number;
	files: DiffFile[];
	isRootCommit?: boolean;
}

export interface TreeEntry {
	name: string;
	path: string;
	type: 'dir' | 'file' | 'submodule';
	size?: string;
	lastCommitMessage: string;
	lastCommitDate: string;
}

export interface TreeListing {
	entries: TreeEntry[];
	lastCommit?: CommitMeta;
}

interface BlobBase {
	path: string;
	size: string;
	rawUrl: string;
}

export type BlobContent =
	| (BlobBase & { kind: 'text'; content: string })
	| (BlobBase & { kind: 'image'; imageUrl: string })
	| (BlobBase & { kind: 'binary' });

export interface Comment {
	id: string;
	author: string;
	date: string;
	body: string;
}

export interface Issue {
	id: string;
	state: 'open' | 'closed';
	title: string;
	author: string;
	date: string;
	body: string;
	comments: Comment[];
}

export interface PullRequest {
	id: string;
	state: 'open' | 'merged' | 'closed';
	title: string;
	author: string;
	date: string;
	baseRef: string;
	headRef: string;
	baseOid: string;
	headOid: string;
	body: string;
	comments: Comment[];
}

export interface Repo {
	id: string;
	owner: string;
	ownerDid: string;
	name: string;
	description: string;
	defaultBranch: string;
	headOid?: string;
	isEmpty: boolean;
	updatedAt: string;
	createdAtMs: number;
	cloneUrl: string;
	didCloneUrl: string;
	externalUrl?: string;
}
