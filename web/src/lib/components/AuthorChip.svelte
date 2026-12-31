<script lang="ts">
	import AuthorAvatar from '#lib/components/AuthorAvatar.svelte';
	import { ownerHref } from '#lib/utils/format.ts';

	interface Props {
		author: string;
		handle?: string;
		avatar?: string;
		size?: number;
		class?: string;
	}

	let { author, handle, avatar, size = 18, class: className = '' }: Props = $props();
</script>

{#if handle}
	<a href={ownerHref(handle)} class="author-chip hover-underline {className}">
		<AuthorAvatar name={handle} {avatar} {size} />
		<span>{handle}</span>
	</a>
{:else}
	<span class="author-chip {className}">
		<AuthorAvatar name={author} {avatar} {size} />
		<span>{author}</span>
	</span>
{/if}
