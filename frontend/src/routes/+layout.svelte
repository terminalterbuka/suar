<script lang="ts">
	import './layout.css';
	import { onMount } from 'svelte';
	import { initTheme } from '$lib/theme.svelte';

	let { children } = $props();

	onMount(() => {
		return initTheme();
	});
</script>

<svelte:head>
	<title>Suar</title>
</svelte:head>

{@render children()}
