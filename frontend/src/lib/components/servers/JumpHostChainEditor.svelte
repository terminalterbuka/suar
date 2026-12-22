<script lang="ts">
	import { ArrowDown, ArrowUp, Plus, X } from '@lucide/svelte';
	import type { ServerResponse } from '$lib/api/client';
	import { Button } from '$lib/components/ui/button';
	import { Select } from '$lib/components/ui/select';
	import { compareNatural } from '$lib/utils/naturalSort';

	interface Props {
		value: string[];
		servers: ServerResponse[];
		excludeServerId?: number;
		disabled?: boolean;
		idPrefix?: string;
		maxHops?: number;
		disabledReason?: string | null;
	}

	let {
		value = $bindable(['']),
		servers,
		excludeServerId,
		disabled = false,
		idPrefix = 'server-jump-host',
		maxHops = 5,
		disabledReason = null
	}: Props = $props();

	function hopOptions(rowIndex: number) {
		const taken = new Set(value.filter((v, i) => i !== rowIndex && v));
		const emptyLabel =
			rowIndex === 0 ? 'Direct connection (no jump host)' : 'Select jump host...';
		return [
			{ value: '', label: emptyLabel },
			...servers
				.filter((s) => {
					if (excludeServerId !== undefined && s.id === excludeServerId) return false;
					if (taken.has(String(s.id))) return false;
					return true;
				})
				.sort((a, b) => compareNatural(a.name, b.name) || a.id - b.id)
				.map((s) => ({
					value: String(s.id),
					label: `${s.name} (${s.hostname}:${s.port})${s.hiddenFromFleet ? ' (Hidden)' : ''}`
				}))
		];
	}

	const canAddHop = $derived(value.length < maxHops && value.every((v) => v !== ''));
	const selectedChain = $derived(value.filter((v) => v !== ''));
	const jumpPreview = $derived(
		[
			'Suar',
			...selectedChain.map((id) => servers.find((s) => String(s.id) === id)?.name ?? `#${id}`),
			'Target'
		].join(' → ')
	);

	function addHop() {
		if (!canAddHop || disabled) return;
		value = [...value, ''];
	}

	function removeHop(index: number) {
		if (disabled) return;
		const next = value.filter((_, i) => i !== index);
		value = next.length > 0 ? next : [''];
	}

	function moveHop(index: number, delta: -1 | 1) {
		if (disabled) return;
		const target = index + delta;
		if (target < 0 || target >= value.length) return;
		const next = [...value];
		[next[index], next[target]] = [next[target], next[index]];
		value = next;
	}
</script>

<div class="space-y-2" data-testid="jump-host-chain-editor">
	<div class="flex items-center justify-between gap-2">
		<label for="{idPrefix}-0" class="text-sm font-medium leading-none">
			Jump Host (Bastion)
			<span class="text-xs font-normal text-muted-foreground">
				(optional, up to {maxHops} hops)
			</span>
		</label>
		<Button
			type="button"
			variant="outline"
			size="sm"
			onclick={addHop}
			disabled={!canAddHop || disabled}
			aria-label="Add jump hop"
			title={canAddHop
				? 'Add another jump hop'
				: `Pick the last hop first (max ${maxHops})`}
			data-testid="add-jump-hop"
		>
			<Plus class="size-3.5" aria-hidden="true" />
			Add hop
		</Button>
	</div>

	{#each value as _, index (index)}
		<div class="space-y-1">
			{#if value.length > 1}
				<div class="flex items-center justify-between gap-2">
					<span class="text-xs font-medium text-muted-foreground">Hop {index + 1}</span>
					<div class="flex items-center gap-1">
						<Button
							type="button"
							variant="ghost"
							size="sm"
							onclick={() => moveHop(index, -1)}
							disabled={index === 0 || disabled}
							aria-label="Move hop up"
						>
							<ArrowUp class="size-3.5" aria-hidden="true" />
						</Button>
						<Button
							type="button"
							variant="ghost"
							size="sm"
							onclick={() => moveHop(index, 1)}
							disabled={index === value.length - 1 || disabled}
							aria-label="Move hop down"
						>
							<ArrowDown class="size-3.5" aria-hidden="true" />
						</Button>
						<Button
							type="button"
							variant="ghost"
							size="sm"
							onclick={() => removeHop(index)}
							disabled={disabled}
							aria-label="Remove hop"
						>
							<X class="size-3.5" aria-hidden="true" />
						</Button>
					</div>
				</div>
			{/if}
			<Select
				id="{idPrefix}-{index}"
				size="md"
				wrapperClass="w-full"
				options={hopOptions(index)}
				value={value[index]}
				onchange={(v: string) => {
					const next = [...value];
					next[index] = v;
					value = next;
				}}
				{disabled}
			/>
		</div>
	{/each}

	{#if selectedChain.length > 1}
		<p class="text-xs text-muted-foreground" data-testid="jump-chain-preview">
			{jumpPreview}
		</p>
	{/if}

	{#if disabledReason}
		<p class="text-xs text-muted-foreground">{disabledReason}</p>
	{:else}
		<p class="text-xs text-muted-foreground">
			Route SSH, SFTP, and monitoring through up to {maxHops} existing trusted servers, in order.
		</p>
	{/if}
</div>
