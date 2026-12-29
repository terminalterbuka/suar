<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';

	onMount(() => {
		const search = page.url?.search ?? '';
		void goto(`/probes${search}`, { replaceState: true });
	});
</script>
