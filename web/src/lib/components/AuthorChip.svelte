<script lang="ts">
	import AuthorAvatar from '#lib/components/AuthorAvatar.svelte';
	import { getAuthorProfile } from '#lib/knot/identity.svelte.ts';
	import { ownerHref } from '#lib/utils/format.ts';

	interface Props {
		author: string;
		authorKey?: string;
		handle?: string;
		avatar?: string;
		size?: number;
		class?: string;
	}

	let { author, authorKey, handle, avatar, size = 18, class: className = '' }: Props = $props();

	let resolved = $derived(getAuthorProfile(authorKey));
	let effectiveHandle = $derived(handle ?? resolved?.handle);
	let effectiveAvatar = $derived(avatar ?? resolved?.avatar);
</script>

{#if effectiveHandle}
	<a href={ownerHref(effectiveHandle)} class="author-chip hover-underline {className}">
		<AuthorAvatar name={effectiveHandle} avatar={effectiveAvatar} {size} />
		<span>{effectiveHandle}</span>
	</a>
{:else}
	<span class="author-chip {className}">
		<AuthorAvatar name={author} avatar={effectiveAvatar} {size} />
		<span>{author}</span>
	</span>
{/if}
