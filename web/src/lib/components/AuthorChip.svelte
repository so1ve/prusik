<script lang="ts">
	import AuthorAvatar from '#lib/components/AuthorAvatar.svelte';
	import { ensureProfile, getProfileByDid } from '#lib/state/profiles.svelte.ts';
	import { ownerHref } from '#lib/utils/format.ts';

	interface Props {
		author: string;
		did?: string;
		size?: number;
		class?: string;
	}

	let { author, did, size = 18, class: className = '' }: Props = $props();

	$effect(() => {
		ensureProfile(did);
	});

	let profile = $derived(getProfileByDid(did));
</script>

{#if profile}
	<a href={ownerHref(profile.handle)} class="author-chip hover-underline {className}">
		<AuthorAvatar name={profile.handle} avatar={profile.avatar} {size} />
		<span>{profile.handle}</span>
	</a>
{:else}
	<span class="author-chip {className}">
		<AuthorAvatar name={author} {size} />
		<span>{author}</span>
	</span>
{/if}
