<script lang="ts">
	import './layout.css';
	import { onMount } from 'svelte';
	import favicon from '$lib/assets/favicon.svg';
	import { initTheme } from '$lib/theme.svelte';

	let { children } = $props();

	onMount(() => {
		return initTheme();
	});
</script>

<svelte:head>
	<link rel="icon" href={favicon} />
	<title>Suar</title>
</svelte:head>

{@render children()}
