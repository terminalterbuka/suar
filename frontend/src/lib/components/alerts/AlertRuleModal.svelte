<script lang="ts" module>
	import type { AlertRule } from '$lib/alerts/types';

	export type AlertRuleModalState =
		| { kind: 'create' }
		| { kind: 'edit'; rule: AlertRule };
</script>

<script lang="ts">
	import { AlertCircle, Loader2 } from '@lucide/svelte';
	import {
		conditionIsAuthFailedSpike,
		conditionIsNetwork,
		conditionIsTemperature,
		conditionIsTlsDays,
		conditionUsesThreshold,
		createAlertRule,
		formatAlertApiError,
		formatChannelKind,
		updateAlertRule
	} from '$lib/alerts/client';
	import type {
		AlertChannel,
		AlertCondition,
		AlertRuleInput,
		AlertScopeType,
		AlertSeverity
	} from '$lib/alerts/types';
	import { listGroups, listServers, listTags } from '$lib/api/client';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import TargetScopePicker from '$lib/components/shared/TargetScopePicker.svelte';
	import { Select, type SelectOption } from '$lib/components/ui/select';

	let {
		modal,
		channels,
		onClose,
		onSuccess
	}: {
		modal: AlertRuleModalState | null;
		channels: AlertChannel[];
		onClose: () => void;
		onSuccess: (notice: string) => Promise<void> | void;
	} = $props();

	const CONDITION_OPTIONS: SelectOption[] = [
		{ value: 'server_offline', label: 'Server offline' },
		{ value: 'server_degraded', label: 'Server degraded' },
		{ value: 'service_down', label: 'Service / container down' },
		{ value: 'probe_down', label: 'Endpoint probe down' },
		{ value: 'tls_expiring', label: 'TLS certificate expiring (days)' },
		{ value: 'probe_security_drift', label: 'Probe Security Drift' },
		{ value: 'probe_tls_weak', label: 'Probe Weak TLS / Grade' },
		{ value: 'zfs_degraded', label: 'ZFS Pool Degraded' },
		{ value: 'raid_degraded', label: 'RAID (mdadm) Degraded' },
		{ value: 'smart_failing', label: 'SMART / NVMe Disk Failing' },
		{ value: 'public_port_drift', label: 'New Public Port Exposed' },
		{ value: 'firewall_inactive', label: 'Host Firewall Inactive' },
		{ value: 'server_security_posture_low', label: 'Server Security Posture Low' },
		{ value: 'server_security_patches_overdue', label: 'Security Patches / Reboot Overdue' },
		{ value: 'server_security_drift', label: 'Server Security Drift' },
		{ value: 'server_persistence_changed', label: 'Server Persistence Watch Changed' },
		{ value: 'server_auth_anomaly', label: 'Server Auth / Login Anomaly' },
		{ value: 'server_auth_failed_spike', label: 'Server SSH Failed Login Spike (failed/h)' },
		{ value: 'cpu_high', label: 'CPU usage high (%)' },
		{ value: 'memory_high', label: 'Memory usage high (%)' },
		{ value: 'disk_high', label: 'Disk usage high (%)' },
		{ value: 'disk_inode', label: 'Disk inode usage high (%)' },
		{ value: 'net_rx_high', label: 'Network RX high (MB/s)' },
		{ value: 'net_tx_high', label: 'Network TX high (MB/s)' },
		{ value: 'temp_high', label: 'Temperature high (°C)' }
	];

	const SEVERITY_OPTIONS: SelectOption[] = [
		{ value: 'info', label: 'Info' },
		{ value: 'warning', label: 'Warning' },
		{ value: 'critical', label: 'Critical' }
	];

	const SCOPE_TYPE_OPTIONS: SelectOption[] = [
		{ value: 'all', label: 'All servers' },
		{ value: 'group', label: 'Server group' },
		{ value: 'tag', label: 'Server tag' },
		{ value: 'server', label: 'Specific server' }
	];

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	let name = $state('');
	let enabled = $state(true);
	let severity = $state<AlertSeverity>('warning');
	let condition = $state<AlertCondition>('cpu_high');
	let thresholdValue = $state<string | number>('90');
	let consecutiveSamples = $state<string | number>('2');
	let cooldownMinutes = $state<string | number>('15');
	let notifyOnResolve = $state(true);
	let scopeType = $state<AlertScopeType>('all');
	let scopeIdValue = $state('');
	let selectedChannelIds = $state<number[]>([]);

	let scopeOptions = $state<SelectOption[]>([]);
	let scopeLoading = $state(false);
	let scopeError = $state<string | null>(null);
	let scopeLoadSeq = 0;

	async function loadScopeTargets(type: AlertScopeType): Promise<void> {
		if (type === 'all') {
			scopeOptions = [];
			scopeLoading = false;
			scopeError = null;
			return;
		}
		const seq = ++scopeLoadSeq;
		scopeLoading = true;
		scopeError = null;
		try {
			if (type === 'group') {
				const groups = await listGroups();
				if (seq !== scopeLoadSeq) return;
				scopeOptions = groups.map((g) => ({ value: String(g.id), label: g.name }));
			} else if (type === 'tag') {
				const tags = await listTags();
				if (seq !== scopeLoadSeq) return;
				scopeOptions = tags.map((t) => ({ value: String(t.id), label: t.name }));
			} else {
				const servers = await listServers();
				if (seq !== scopeLoadSeq) return;
				scopeOptions = servers.map((s) => ({
					value: String(s.id),
					label: `${s.name} (${s.hostname})`
				}));
			}
		} catch (err) {
			if (seq !== scopeLoadSeq) return;
			scopeOptions = [];
			scopeError = formatAlertApiError(err, 'Unable to load scope targets.');
		} finally {
			if (seq === scopeLoadSeq) {
				scopeLoading = false;
			}
		}
	}

	$effect(() => {
		if (!modal) return;
		errorMsg = null;
		busy = false;
		if (modal.kind === 'create') {
			name = '';
			enabled = true;
			severity = 'warning';
			condition = 'cpu_high';
			thresholdValue = '90';
			consecutiveSamples = '2';
			cooldownMinutes = '15';
			notifyOnResolve = true;
			scopeType = 'all';
			scopeIdValue = '';
			selectedChannelIds = [];
			scopeOptions = [];
			scopeLoading = false;
			scopeError = null;
		} else {
			const r = modal.rule;
			name = r.name;
			enabled = r.enabled;
			severity = r.severity;
			condition = r.condition;
			thresholdValue = r.threshold !== null && r.threshold !== undefined ? String(r.threshold) : '';
			consecutiveSamples = String(r.consecutiveSamples);
			cooldownMinutes = String(r.cooldownMinutes);
			notifyOnResolve = r.notifyOnResolve;
			scopeType = r.scopeType;
			scopeIdValue = r.scopeId !== null && r.scopeId !== undefined ? String(r.scopeId) : '';
			selectedChannelIds = [...(r.channelIds ?? [])];
			void loadScopeTargets(r.scopeType);
		}
	});

	const isEdit = $derived(modal?.kind === 'edit');
	const needsThreshold = $derived(conditionUsesThreshold(condition));
	const isNetworkThreshold = $derived(conditionIsNetwork(condition));
	const isTemperatureThreshold = $derived(conditionIsTemperature(condition));
	const isTlsDaysThreshold = $derived(conditionIsTlsDays(condition));
	const isAuthFailedSpikeThreshold = $derived(conditionIsAuthFailedSpike(condition));
	const title = $derived(isEdit ? 'Edit alert rule' : 'Create alert rule');

	const scopeTargetLabel = $derived(
		scopeType === 'group' ? 'Server group' : scopeType === 'tag' ? 'Server tag' : 'Server'
	);

	function toTrimmedString(value: unknown): string {
		if (value === null || value === undefined) return '';
		return String(value).trim();
	}

	function handleConditionChange(next: string) {
		const nextCond = next as AlertCondition;
		condition = nextCond;
		if (conditionUsesThreshold(nextCond)) {
			const cur = toTrimmedString(thresholdValue);
			if (conditionIsAuthFailedSpike(nextCond)) {
				if (cur === '' || cur === '90' || cur === '100' || cur === '80') {
					thresholdValue = '50';
				}
			} else if (cur === '' || cur === '50') {
				if (conditionIsTlsDays(nextCond)) {
					thresholdValue = '';
				} else if (conditionIsNetwork(nextCond)) {
					thresholdValue = '100';
				} else if (conditionIsTemperature(nextCond)) {
					thresholdValue = '80';
				} else {
					thresholdValue = '90';
				}
			}
		}
	}

	function handleScopeTypeChange(next: string) {
		const nextType = next as AlertScopeType;
		if (nextType === scopeType) return;
		scopeType = nextType;
		scopeIdValue = '';
		void loadScopeTargets(nextType);
	}

	function toggleChannel(channelId: number) {
		if (selectedChannelIds.includes(channelId)) {
			selectedChannelIds = selectedChannelIds.filter((id) => id !== channelId);
		} else {
			selectedChannelIds = [...selectedChannelIds, channelId];
		}
	}

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!modal || busy) return;
		errorMsg = null;

		const cleanName = name.trim();
		if (!cleanName) {
			errorMsg = 'Rule name is required.';
			return;
		}

		let parsedThreshold: number | null = null;
		if (needsThreshold) {
			const raw = toTrimmedString(thresholdValue);
			if (isTlsDaysThreshold) {
				if (raw !== '') {
					const num = Number(raw);
					if (!Number.isInteger(num) || num < 0 || num > 365) {
						errorMsg = 'Threshold must be an integer between 0 and 365 days, or leave blank to use each probe default.';
						return;
					}
					parsedThreshold = num;
				}
			} else {
				const num = Number(raw);
				if (isNetworkThreshold) {
					if (!raw || !Number.isFinite(num) || num <= 0 || num > 100000) {
						errorMsg = 'Threshold must be greater than 0 and at most 100000 MB/s.';
						return;
					}
				} else if (isTemperatureThreshold) {
					if (!raw || !Number.isFinite(num) || num <= 0 || num > 150) {
						errorMsg = 'Threshold must be greater than 0 and at most 150 °C.';
						return;
					}
				} else if (isAuthFailedSpikeThreshold) {
					if (!raw || !Number.isFinite(num) || num <= 0 || num > 1000000) {
						errorMsg = 'Threshold must be greater than 0 and at most 1000000 failed logins/hour.';
						return;
					}
				} else if (!raw || !Number.isFinite(num) || num < 0 || num > 100) {
					errorMsg = 'Threshold must be a number between 0 and 100.';
					return;
				}
				parsedThreshold = num;
			}
		}

		const rawSamples = toTrimmedString(consecutiveSamples);
		const samplesNum = rawSamples ? Number(rawSamples) : Number.NaN;
		if (!Number.isInteger(samplesNum) || samplesNum < 1 || samplesNum > 10) {
			errorMsg = 'Consecutive samples must be an integer between 1 and 10.';
			return;
		}

		const rawCooldown = toTrimmedString(cooldownMinutes);
		const cooldownNum = rawCooldown ? Number(rawCooldown) : Number.NaN;
		if (!Number.isInteger(cooldownNum) || cooldownNum < 1 || cooldownNum > 10080) {
			errorMsg = 'Cooldown minutes must be an integer between 1 and 10080.';
			return;
		}

		let parsedScopeId: number | null = null;
		if (scopeType !== 'all') {
			const num = Number(scopeIdValue);
			if (!scopeIdValue || !Number.isInteger(num) || num <= 0) {
				errorMsg = `Please select a ${scopeTargetLabel.toLowerCase()}.`;
				return;
			}
			parsedScopeId = num;
		}

		const payload: AlertRuleInput = {
			name: cleanName,
			enabled,
			severity,
			condition,
			threshold: parsedThreshold,
			consecutiveSamples: samplesNum,
			cooldownMinutes: cooldownNum,
			notifyOnResolve,
			scopeType,
			scopeId: parsedScopeId,
			channelIds: [...selectedChannelIds]
		};

		busy = true;
		try {
			if (modal.kind === 'create') {
				const created = await createAlertRule(payload);
				await onSuccess(`Created rule "${created.name}".`);
			} else {
				const updated = await updateAlertRule(modal.rule.id, payload);
				await onSuccess(`Updated rule "${updated.name}".`);
			}
		} catch (err) {
			errorMsg = formatAlertApiError(err, 'Unable to save alert rule.');
		} finally {
			busy = false;
		}
	}

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
</script>

<ModalShell
	open={Boolean(modal)}
	{title}
	titleId="alert-rule-modal-title"
	descriptionText="Define threshold conditions, target scope, and delivery channels."
	size="lg"
	{busy}
	{onClose}
>
			<form autocomplete="off" onsubmit={handleSubmit} novalidate>
				<Card.Content class="max-h-[75vh] space-y-3.5 overflow-y-auto px-5 py-4">
					{#if errorMsg}
						<div
							role="alert"
							data-testid="alert-rule-modal-error"
							class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
						>
							<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
							<span>{errorMsg}</span>
						</div>
					{/if}

					<div class="space-y-1.5">
						<label for="rule-name" class="block text-xs font-medium text-foreground">
							Rule name
						</label>
						<input
							id="rule-name"
							type="text"
							autocomplete="off"
							placeholder="High CPU on production"
							bind:value={name}
							disabled={busy}
							class={inputClass}
						/>
					</div>

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div class="space-y-1.5">
							<label for="rule-condition" class="block text-xs font-medium text-foreground">
								Condition
							</label>
							<Select
								id="rule-condition"
								aria-label="Condition"
								class="w-full"
								options={CONDITION_OPTIONS}
								value={condition}
								disabled={busy}
								onchange={handleConditionChange}
							/>
						</div>

						<div class="space-y-1.5">
							<label for="rule-severity" class="block text-xs font-medium text-foreground">
								Severity
							</label>
							<Select
								id="rule-severity"
								aria-label="Severity"
								class="w-full"
								options={SEVERITY_OPTIONS}
								value={severity}
								disabled={busy}
								onchange={(val) => (severity = val as AlertSeverity)}
							/>
						</div>
					</div>

					{#if needsThreshold}
						<div class="space-y-1.5">
							<label for="rule-threshold" class="block text-xs font-medium text-foreground">
								{isTlsDaysThreshold
									? 'Threshold (days, optional)'
									: isNetworkThreshold
										? 'Threshold (MB/s)'
										: isTemperatureThreshold
											? 'Threshold (°C)'
											: isAuthFailedSpikeThreshold
												? 'Threshold (failed/h)'
												: 'Threshold (%)'}
							</label>
							<input
								id="rule-threshold"
								type="number"
								min={isTlsDaysThreshold ? '0' : isNetworkThreshold ? '0.01' : isTemperatureThreshold ? '0.5' : isAuthFailedSpikeThreshold ? '1' : '0'}
								max={isTlsDaysThreshold ? '365' : isNetworkThreshold ? '100000' : isTemperatureThreshold ? '150' : isAuthFailedSpikeThreshold ? '1000000' : '100'}
								step={isTlsDaysThreshold || isAuthFailedSpikeThreshold ? '1' : isTemperatureThreshold ? '0.5' : 'any'}
								placeholder={isTlsDaysThreshold ? 'Default: probe TLS warn days' : isNetworkThreshold ? '100' : isTemperatureThreshold ? '80' : isAuthFailedSpikeThreshold ? '50' : '90'}
								bind:value={thresholdValue}
								disabled={busy}
								class={inputClass}
							/>
							<p class="text-[11px] text-muted-foreground" data-testid="alert-rule-condition-hint">
								{isTlsDaysThreshold
									? 'Optional override (0–365 days). Leave blank to use each probe’s configured TLS warning days.'
									: isNetworkThreshold
										? 'Triggers when primary-interface throughput reaches or exceeds this MB/s rate.'
										: isTemperatureThreshold
											? 'Triggers when max or CPU sensor temperature reaches or exceeds this °C threshold (0–150).'
											: isAuthFailedSpikeThreshold
												? 'Triggers when failed SSH logins in the last hour reach or exceed this count (default 50/h; skipped automatically when auth logs are restricted).'
												: 'Triggers when metric reaches or exceeds this percentage (0–100).'}
							</p>
						</div>
					{:else if condition === 'public_port_drift'}
						<p class="text-[11px] text-muted-foreground" data-testid="alert-rule-condition-hint">
							Fires when a new wildcard or public listening port is detected outside the server’s acknowledged baseline.
						</p>
					{:else if condition === 'firewall_inactive'}
						<p class="text-[11px] text-muted-foreground" data-testid="alert-rule-condition-hint">
							Fires when a detected host firewall (ufw, firewalld, nftables, or iptables) reports inactive status.
						</p>
					{:else if condition === 'probe_security_drift'}
						<p class="text-[11px] text-muted-foreground" data-testid="alert-rule-condition-hint">
							Fires when an audited probe experiences a TLS or security header regression compared to its accepted baseline.
						</p>
					{:else if condition === 'probe_tls_weak'}
						<p class="text-[11px] text-muted-foreground" data-testid="alert-rule-condition-hint">
							Fires when an audited probe receives security grade D or F, or accepts deprecated TLS 1.0/1.1 protocols.
						</p>
					{:else if condition === 'server_security_posture_low'}
						<p class="text-[11px] text-muted-foreground" data-testid="alert-rule-condition-hint">
							Fires when a Linux server receives security posture grade D or F, or has any open critical hardening finding.
						</p>
					{:else if condition === 'server_security_patches_overdue'}
						<p class="text-[11px] text-muted-foreground" data-testid="alert-rule-condition-hint">
							Fires when a server has pending OS security updates or a required kernel reboot pending for 7 or more days.
						</p>
					{:else if condition === 'server_security_drift'}
						<p class="text-[11px] text-muted-foreground" data-testid="alert-rule-condition-hint">
							Fires when a server’s security posture facts drift from its accepted baseline (SSH/sudoers config, firewall, login users, public ports, or root/revoked keys).
						</p>
					{:else if condition === 'server_persistence_changed'}
						<p class="text-[11px] text-muted-foreground" data-testid="alert-rule-condition-hint">
							Fires when a tracked Linux persistence entry (ld.so.preload, cron, systemd unit, or startup hook) is added, modified, or removed outside the accepted baseline.
						</p>
					{:else if condition === 'server_auth_anomaly'}
						<p class="text-[11px] text-muted-foreground" data-testid="alert-rule-condition-hint">
							Fires when a server records a login from a new untrusted IP, a newly created Linux user account, or a brute-force guard degradation.
						</p>
					{/if}

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div class="space-y-1.5">
							<label for="rule-samples" class="block text-xs font-medium text-foreground">
								Consecutive samples
							</label>
							<input
								id="rule-samples"
								type="number"
								min="1"
								max="10"
								step="1"
								bind:value={consecutiveSamples}
								disabled={busy}
								class={inputClass}
							/>
						</div>

						<div class="space-y-1.5">
							<label for="rule-cooldown" class="block text-xs font-medium text-foreground">
								Cooldown (minutes)
							</label>
							<input
								id="rule-cooldown"
								type="number"
								min="1"
								max="10080"
								step="1"
								bind:value={cooldownMinutes}
								disabled={busy}
								class={inputClass}
							/>
						</div>
					</div>

					<TargetScopePicker
						scopeTypeId="rule-scope-type"
						scopeTargetId="rule-scope-target"
						scopeTypeLabel="Scope"
						scopeTypeOptions={SCOPE_TYPE_OPTIONS}
						{scopeType}
						targetLabel={scopeTargetLabel}
						targetOptions={scopeOptions}
						targetValue={scopeIdValue}
						loading={scopeLoading}
						error={scopeError}
						disabled={busy}
						onScopeTypeChange={handleScopeTypeChange}
						onTargetChange={(val) => (scopeIdValue = val)}
						onRetry={() => loadScopeTargets(scopeType)}
					/>

					<div class="space-y-1.5">
						<span class="block text-xs font-medium text-foreground">Notification channels</span>
						{#if channels.length === 0}
							<p class="rounded-md border border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
								No notification channels configured yet. Create channels in the Notification Channels tab.
							</p>
						{:else}
							<div class="max-h-36 space-y-1.5 overflow-y-auto rounded-md border border-border bg-muted/20 p-2.5">
								{#each channels as channel (channel.id)}
									<label class="flex cursor-pointer items-center justify-between gap-2 rounded px-1.5 py-1 text-xs hover:bg-muted/50">
										<span class="flex items-center gap-2">
											<input
												type="checkbox"
												checked={selectedChannelIds.includes(channel.id)}
												onchange={() => toggleChannel(channel.id)}
												disabled={busy}
												class="size-3.5 rounded border border-input accent-primary"
											/>
											<span class="font-medium text-foreground">{channel.name}</span>
										</span>
										<span class="flex items-center gap-1.5 text-[11px] text-muted-foreground">
											<span>{formatChannelKind(channel.kind)}</span>
											{#if !channel.enabled}
												<span class="text-amber-700 dark:text-amber-300">(disabled)</span>
											{/if}
										</span>
									</label>
								{/each}
							</div>
						{/if}
					</div>

					<div class="flex flex-wrap items-center gap-x-6 gap-y-2 pt-1">
						<label class="flex items-center gap-2 text-xs text-foreground">
							<input
								type="checkbox"
								bind:checked={notifyOnResolve}
								disabled={busy}
								class="size-3.5 rounded border border-input accent-primary"
							/>
							<span>Notify on resolve</span>
						</label>

						<label class="flex items-center gap-2 text-xs text-foreground">
							<input
								type="checkbox"
								bind:checked={enabled}
								disabled={busy}
								class="size-3.5 rounded border border-input accent-primary"
							/>
							<span>Rule enabled</span>
						</label>
					</div>
				</Card.Content>

				<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
					<Button type="button" variant="outline" size="sm" onclick={onClose} disabled={busy}>
						Cancel
					</Button>
					<Button type="submit" size="sm" disabled={busy}>
						{#if busy}
							<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
						{/if}
						<span>{isEdit ? 'Save rule' : 'Create rule'}</span>
					</Button>
				</Card.Footer>
			</form>
</ModalShell>
