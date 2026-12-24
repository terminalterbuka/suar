<script lang="ts">
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { Button } from '$lib/components/ui/button';
	import type { AlertSnoozeScope } from '$lib/api/snooze';

	interface Props {
		open: boolean;
		scopeType: AlertSnoozeScope;
		targetId: number;
		targetName: string;
		descriptionOverride?: string;
		busy?: boolean;
		onClose: () => void;
		onSubmit: (payload: {
			scopeType: AlertSnoozeScope;
			targetId: number;
			durationMinutes: number | null;
			reason: string;
		}) => void;
	}

	const PRESETS: { label: string; minutes: number | null }[] = [
		{ label: '30m', minutes: 30 },
		{ label: '1h', minutes: 60 },
		{ label: '4h', minutes: 240 },
		{ label: '24h', minutes: 1440 },
		{ label: 'Until cleared', minutes: null }
	];

	let {
		open,
		scopeType,
		targetId,
		targetName,
		descriptionOverride,
		busy = false,
		onClose,
		onSubmit
	}: Props = $props();

	let selectedMinutes = $state<number | null>(60);
	let reason = $state('');

	function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		onSubmit({
			scopeType,
			targetId,
			durationMinutes: selectedMinutes,
			reason: reason.trim()
		});
	}
</script>

<ModalShell
	{open}
	title="Snooze alerts"
	descriptionText={descriptionOverride ??
		`Suppress alert notifications for ${scopeType} ${targetName}. Monitoring continues in the background.`}
	size="sm"
	{busy}
	testId="alert-snooze-modal"
	{onClose}
>
	<form autocomplete="off" onsubmit={handleSubmit}>
		<Card.Content class="space-y-4 px-5 py-4">
			<div class="space-y-2">
				<span class="block text-sm font-medium text-foreground">Duration</span>
				<div class="flex flex-wrap gap-2">
					{#each PRESETS as preset (preset.label)}
						<button
							type="button"
							disabled={busy}
							aria-pressed={selectedMinutes === preset.minutes}
							data-testid={`snooze-preset-${preset.minutes === null ? 'until-cleared' : preset.minutes}`}
							onclick={() => (selectedMinutes = preset.minutes)}
							class="rounded-md border px-3 py-1.5 text-xs font-medium transition-colors {selectedMinutes === preset.minutes
								? 'border-primary bg-primary text-primary-foreground'
								: 'border-border bg-background text-foreground hover:bg-muted'}"
						>
							{preset.label}
						</button>
					{/each}
				</div>
			</div>

			<div class="space-y-1.5">
				<label for="snooze-reason" class="text-sm font-medium text-foreground">
					Reason <span class="text-xs font-normal text-muted-foreground">(optional)</span>
				</label>
				<input
					id="snooze-reason"
					type="text"
					maxlength={240}
					bind:value={reason}
					disabled={busy}
					placeholder="OS patching / reboot"
					data-testid="snooze-reason-input"
					class="h-9 w-full rounded-md border border-input bg-background px-3 text-sm text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
				/>
			</div>
		</Card.Content>

		<Card.Footer class="justify-end gap-2 border-t border-border px-5 py-3.5">
			<Button type="button" variant="outline" size="sm" onclick={onClose} disabled={busy}>
				Cancel
			</Button>
			<Button type="submit" size="sm" disabled={busy} data-testid="snooze-submit-button">
				{busy ? 'Snoozing…' : 'Snooze alerts'}
			</Button>
		</Card.Footer>
	</form>
</ModalShell>
