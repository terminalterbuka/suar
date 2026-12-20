<script lang="ts">
	import { Select, type SelectOption } from '$lib/components/ui/select';
	import { Loader2 } from '@lucide/svelte';

	interface Props {
		scopeTypeId: string;
		scopeTargetId: string;
		scopeTypeLabel?: string;
		scopeTypeAriaLabel?: string;
		scopeTypeOptions: SelectOption[];
		scopeType: string;
		targetLabel?: string;
		targetOptions: SelectOption[];
		targetValue: string;
		loading?: boolean;
		error?: string | null;
		disabled?: boolean;
		showTarget?: boolean;
		onScopeTypeChange: (next: string) => void;
		onTargetChange: (next: string) => void;
		onRetry?: () => void;
	}

	const {
		scopeTypeId,
		scopeTargetId,
		scopeTypeLabel = 'Scope',
		scopeTypeAriaLabel = scopeTypeLabel,
		scopeTypeOptions,
		scopeType,
		targetLabel = 'Target',
		targetOptions,
		targetValue,
		loading = false,
		error = null,
		disabled = false,
		showTarget = scopeType !== 'all',
		onScopeTypeChange,
		onTargetChange,
		onRetry
	}: Props = $props();
</script>

<div class="grid grid-cols-1 gap-3 sm:grid-cols-2" data-testid="target-scope-picker">
	<div class="space-y-1.5">
		<label for={scopeTypeId} class="block text-xs font-medium text-foreground">
			{scopeTypeLabel}
		</label>
		<Select
			id={scopeTypeId}
			aria-label={scopeTypeAriaLabel}
			class="w-full"
			options={scopeTypeOptions}
			value={scopeType}
			{disabled}
			onchange={onScopeTypeChange}
		/>
	</div>

	{#if showTarget}
		<div class="space-y-1.5">
			<label for={scopeTargetId} class="block text-xs font-medium text-foreground">
				{targetLabel}
			</label>
			{#if loading}
				<div class="flex h-8 items-center gap-2 rounded-md border border-input bg-muted/30 px-2.5 text-xs text-muted-foreground">
					<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
					<span>Loading options…</span>
				</div>
			{:else if error}
				<div class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-2.5 py-1.5 text-xs text-destructive">
					<span class="truncate">{error}</span>
					{#if onRetry}
						<button type="button" class="shrink-0 underline" onclick={onRetry}>
							Retry
						</button>
					{/if}
				</div>
			{:else}
				<Select
					id={scopeTargetId}
					aria-label={targetLabel}
					class="w-full"
					placeholder={targetOptions.length === 0
						? `No ${targetLabel.toLowerCase()}s available`
						: `Select ${targetLabel.toLowerCase()}…`}
					options={targetOptions}
					value={targetValue}
					disabled={disabled || targetOptions.length === 0}
					onchange={onTargetChange}
				/>
			{/if}
		</div>
	{/if}
</div>
