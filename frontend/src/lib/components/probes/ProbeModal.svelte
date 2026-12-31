<script lang="ts" module>
	import type { EndpointProbe } from '$lib/api/probes';

	export type ProbeModalState =
		| { kind: 'create'; defaultServerId?: number | null }
		| { kind: 'edit'; probe: EndpointProbe };
</script>

<script lang="ts">
	import { AlertCircle, Loader2 } from '@lucide/svelte';
	import type { Group, ServerResponse } from '$lib/api/client';
	import {
		createProbe,
		formatProbeApiError,
		isSecurityAuditModeValidForType,
		updateProbe,
		type ProbeHTTPMethod,
		type ProbeType,
		type ProbeWriteInput,
		type SecurityAuditMode
	} from '$lib/api/probes';
	import TargetScopePicker from '$lib/components/shared/TargetScopePicker.svelte';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { Select, type SelectOption } from '$lib/components/ui/select';

	let {
		modal,
		servers,
		groups,
		canUseGlobal = true,
		onClose,
		onSuccess
	}: {
		modal: ProbeModalState | null;
		servers: ServerResponse[];
		groups: Group[];
		canUseGlobal?: boolean;
		onClose: () => void;
		onSuccess: (probe: EndpointProbe, notice: string) => Promise<void> | void;
	} = $props();

	type ScopeKind = 'global' | 'server' | 'group';

	const PROBE_TYPE_OPTIONS: SelectOption[] = [
		{ value: 'https', label: 'HTTPS' },
		{ value: 'http', label: 'HTTP' },
		{ value: 'tls', label: 'TLS certificate' },
		{ value: 'tcp', label: 'TCP port' }
	];

	const METHOD_OPTIONS: SelectOption[] = [
		{ value: 'GET', label: 'GET' },
		{ value: 'HEAD', label: 'HEAD' }
	];

	const scopeTypeOptions = $derived<SelectOption[]>([
		...(canUseGlobal ? [{ value: 'global', label: 'Global (all admins)' }] : []),
		{ value: 'server', label: 'Specific server' },
		{ value: 'group', label: 'Server group' }
	]);

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	let name = $state('');
	let probeType = $state<ProbeType>('https');
	let target = $state('');
	let scopeKind = $state<ScopeKind>('global');
	let scopeTargetId = $state('');
	let intervalSec = $state<string | number>('300');
	let timeoutMs = $state<string | number>('5000');
	let httpMethod = $state<ProbeHTTPMethod>('GET');
	let expectedStatusMin = $state<string | number>('200');
	let expectedStatusMax = $state<string | number>('399');
	let followRedirects = $state(true);
	let tlsVerify = $state(true);
	let tlsWarnDays = $state<string | number>('30');
	let tlsCritDays = $state<string | number>('7');
	let sniServerName = $state('');
	let enabled = $state(true);
	let securityAuditMode = $state<SecurityAuditMode>('off');

	const isEdit = $derived(modal?.kind === 'edit');
	const isHttp = $derived(probeType === 'http' || probeType === 'https');
	const hasTls = $derived(probeType === 'https' || probeType === 'tls');
	const supportsSecurityAudit = $derived(probeType === 'http' || probeType === 'https' || probeType === 'tls');

	const securityAuditOptions = $derived.by<SelectOption[]>(() => {
		if (probeType === 'https' || probeType === 'tls') {
			return [
				{ value: 'off', label: 'Off' },
				{ value: 'passive', label: 'Passive — TLS & Headers' },
				{ value: 'full', label: 'Full — + Legacy TLS 1.0/1.1' }
			];
		}
		if (probeType === 'http') {
			return [
				{ value: 'off', label: 'Off' },
				{ value: 'passive', label: 'Passive — HTTPS Redirect & Headers' },
				{ value: 'full', label: 'Full — + Legacy TLS 1.0/1.1 (HTTPS/TLS only)', disabled: true }
			];
		}
		return [{ value: 'off', label: 'Off (HTTP/HTTPS/TLS only)' }];
	});

	const targetOptions = $derived<SelectOption[]>(
		scopeKind === 'server'
			? servers.map((s) => ({ value: String(s.id), label: `${s.name} (${s.hostname})` }))
			: scopeKind === 'group'
				? groups.map((g) => ({ value: String(g.id), label: g.name }))
				: []
	);

	const targetPlaceholder = $derived(
		probeType === 'https'
			? 'https://api.example.com/healthz'
			: probeType === 'http'
				? 'http://status.example.com/health'
				: probeType === 'tls'
					? 'mail.example.com:465'
					: 'db.example.com:5432'
	);

	$effect(() => {
		if (!modal) return;
		errorMsg = null;
		busy = false;
		if (modal.kind === 'create') {
			name = '';
			probeType = 'https';
			target = '';
			if (modal.defaultServerId) {
				scopeKind = 'server';
				scopeTargetId = String(modal.defaultServerId);
			} else {
				scopeKind = canUseGlobal ? 'global' : 'server';
				scopeTargetId = '';
			}
			intervalSec = '300';
			timeoutMs = '5000';
			httpMethod = 'GET';
			expectedStatusMin = '200';
			expectedStatusMax = '399';
			followRedirects = true;
			tlsVerify = true;
			tlsWarnDays = '30';
			tlsCritDays = '7';
			sniServerName = '';
			enabled = true;
			securityAuditMode = 'passive';
		} else {
			const p = modal.probe;
			name = p.name;
			probeType = p.probeType;
			target = p.target;
			if (p.serverId != null) {
				scopeKind = 'server';
				scopeTargetId = String(p.serverId);
			} else if (p.groupId != null) {
				scopeKind = 'group';
				scopeTargetId = String(p.groupId);
			} else {
				scopeKind = 'global';
				scopeTargetId = '';
			}
			intervalSec = String(p.intervalSec);
			timeoutMs = String(p.timeoutMs);
			httpMethod = p.httpMethod;
			expectedStatusMin = String(p.expectedStatusMin);
			expectedStatusMax = String(p.expectedStatusMax);
			followRedirects = p.followRedirects;
			tlsVerify = p.tlsVerify;
			tlsWarnDays = String(p.tlsWarnDays);
			tlsCritDays = String(p.tlsCritDays);
			sniServerName = p.sniServerName;
			enabled = p.enabled;
			securityAuditMode = p.security_audit_mode ?? 'off';
		}
	});

	function handleProbeTypeChange(next: string): void {
		const nextType = next as ProbeType;
		probeType = nextType;
		if (!isSecurityAuditModeValidForType(nextType, securityAuditMode)) {
			securityAuditMode = nextType === 'http' && securityAuditMode === 'full' ? 'passive' : 'off';
		}
	}

	function handleScopeKindChange(next: string): void {
		const kind = next as ScopeKind;
		if (kind === scopeKind) return;
		scopeKind = kind;
		scopeTargetId = '';
	}

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!modal || busy) return;
		errorMsg = null;

		const cleanName = name.trim();
		const cleanTarget = target.trim();
		if (!cleanName || cleanName.length > 200) {
			errorMsg = 'Probe name must be between 1 and 200 characters.';
			return;
		}
		if (!cleanTarget) {
			errorMsg = 'Target is required.';
			return;
		}
		if (isHttp) {
			const expectedScheme = `${probeType}://`;
			if (!cleanTarget.toLowerCase().startsWith(expectedScheme)) {
				errorMsg = `Target URL must start with ${expectedScheme}.`;
				return;
			}
		} else if (!cleanTarget.includes(':')) {
			errorMsg = 'Target must use host:port format.';
			return;
		}

		const interval = Number(String(intervalSec).trim());
		if (!Number.isInteger(interval) || interval < 60 || interval > 86400) {
			errorMsg = 'Interval must be an integer between 60 and 86400 seconds.';
			return;
		}
		const timeout = Number(String(timeoutMs).trim());
		if (!Number.isInteger(timeout) || timeout < 1000 || timeout > 30000) {
			errorMsg = 'Timeout must be an integer between 1000 and 30000 ms.';
			return;
		}

		const statusMin = isHttp ? Number(String(expectedStatusMin).trim()) : 200;
		const statusMax = isHttp ? Number(String(expectedStatusMax).trim()) : 399;
		if (isHttp) {
			if (
				!Number.isInteger(statusMin) ||
				!Number.isInteger(statusMax) ||
				statusMin < 100 ||
				statusMax > 599 ||
				statusMax < statusMin
			) {
				errorMsg = 'Expected status range must be 100–599 with max >= min.';
				return;
			}
		}

		const warnDays = hasTls ? Number(String(tlsWarnDays).trim()) : 30;
		const critDays = hasTls ? Number(String(tlsCritDays).trim()) : 7;
		if (hasTls) {
			if (
				!Number.isInteger(warnDays) ||
				warnDays < 1 ||
				warnDays > 365 ||
				!Number.isInteger(critDays) ||
				critDays < 0 ||
				critDays > 365 ||
				critDays > warnDays
			) {
				errorMsg = 'TLS thresholds must satisfy 0 <= critical <= warning <= 365.';
				return;
			}
		}

		let serverId: number | null = null;
		let groupId: number | null = null;
		if (scopeKind === 'server') {
			const parsed = Number(scopeTargetId);
			if (!scopeTargetId || !Number.isInteger(parsed) || parsed <= 0) {
				errorMsg = 'Please select a server for this probe.';
				return;
			}
			serverId = parsed;
		} else if (scopeKind === 'group') {
			const parsed = Number(scopeTargetId);
			if (!scopeTargetId || !Number.isInteger(parsed) || parsed <= 0) {
				errorMsg = 'Please select a server group for this probe.';
				return;
			}
			groupId = parsed;
		}

		const payload: ProbeWriteInput = {
			name: cleanName,
			probeType,
			target: cleanTarget,
			serverId,
			groupId,
			intervalSec: interval,
			timeoutMs: timeout,
			httpMethod,
			expectedStatusMin: statusMin,
			expectedStatusMax: statusMax,
			followRedirects,
			tlsVerify,
			tlsWarnDays: warnDays,
			tlsCritDays: critDays,
			sniServerName: hasTls ? sniServerName.trim() : '',
			enabled,
			security_audit_mode: supportsSecurityAudit ? securityAuditMode : 'off'
		};

		busy = true;
		try {
			if (modal.kind === 'create') {
				const created = await createProbe(payload);
				await onSuccess(created, `Created probe "${created.name}".`);
			} else {
				const updated = await updateProbe(modal.probe.id, payload);
				await onSuccess(updated, `Updated probe "${updated.name}".`);
			}
		} catch (err) {
			errorMsg = formatProbeApiError(err, 'Unable to save endpoint probe.');
		} finally {
			busy = false;
		}
	}

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
</script>

<ModalShell
	open={Boolean(modal)}
	title={isEdit ? 'Edit endpoint probe' : 'Add endpoint probe'}
	titleId="probe-modal-title"
	descriptionText="Configure active HTTP, HTTPS, TLS, or TCP checks and expiration thresholds."
	size="lg"
	{busy}
	{onClose}
>
	<form autocomplete="off" onsubmit={handleSubmit} novalidate>
		<Card.Content class="max-h-[75vh] space-y-3.5 overflow-y-auto px-5 py-4">
			{#if errorMsg}
				<div
					role="alert"
					data-testid="probe-modal-error"
					class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
				>
					<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
					<span>{errorMsg}</span>
				</div>
			{/if}

			<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<label for="probe-name" class="block text-xs font-medium text-foreground">Name</label>
					<input
						id="probe-name"
						type="text"
						bind:value={name}
						disabled={busy}
						placeholder="Public API Health"
						class={inputClass}
					/>
				</div>

				<div class="space-y-1.5">
					<label for="probe-type" class="block text-xs font-medium text-foreground">Type</label>
					<Select
						id="probe-type"
						aria-label="Probe type"
						class="w-full"
						options={PROBE_TYPE_OPTIONS}
						value={probeType}
						disabled={busy}
						onchange={handleProbeTypeChange}
					/>
				</div>
			</div>

			<div class="space-y-1.5">
				<label for="probe-target" class="block text-xs font-medium text-foreground">
					{isHttp ? 'Target URL' : 'Target (host:port)'}
				</label>
				<input
					id="probe-target"
					type="text"
					bind:value={target}
					disabled={busy}
					placeholder={targetPlaceholder}
					class="{inputClass} font-mono"
				/>
			</div>

			<TargetScopePicker
				scopeTypeId="probe-scope-type"
				scopeTargetId="probe-scope-target"
				scopeTypeLabel="Scope"
				{scopeTypeOptions}
				scopeType={scopeKind}
				targetLabel={scopeKind === 'group' ? 'Server group' : 'Server'}
				{targetOptions}
				targetValue={scopeTargetId}
				showTarget={scopeKind !== 'global'}
				disabled={busy}
				onScopeTypeChange={handleScopeKindChange}
				onTargetChange={(v) => (scopeTargetId = v)}
			/>

			<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
				<div class="space-y-1.5">
					<label for="probe-interval" class="block text-xs font-medium text-foreground">
						Interval (seconds)
					</label>
					<input
						id="probe-interval"
						type="number"
						min="60"
						max="86400"
						bind:value={intervalSec}
						disabled={busy}
						class={inputClass}
					/>
				</div>
				<div class="space-y-1.5">
					<label for="probe-timeout" class="block text-xs font-medium text-foreground">
						Timeout (ms)
					</label>
					<input
						id="probe-timeout"
						type="number"
						min="1000"
						max="30000"
						bind:value={timeoutMs}
						disabled={busy}
						class={inputClass}
					/>
				</div>
			</div>

			{#if isHttp}
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-3" data-testid="probe-http-fields">
					<div class="space-y-1.5">
						<label for="probe-method" class="block text-xs font-medium text-foreground">
							HTTP method
						</label>
						<Select
							id="probe-method"
							aria-label="HTTP method"
							class="w-full"
							options={METHOD_OPTIONS}
							value={httpMethod}
							disabled={busy}
							onchange={(v) => (httpMethod = v as ProbeHTTPMethod)}
						/>
					</div>
					<div class="space-y-1.5">
						<label for="probe-status-min" class="block text-xs font-medium text-foreground">
							Expected min status
						</label>
						<input
							id="probe-status-min"
							type="number"
							min="100"
							max="599"
							bind:value={expectedStatusMin}
							disabled={busy}
							class={inputClass}
						/>
					</div>
					<div class="space-y-1.5">
						<label for="probe-status-max" class="block text-xs font-medium text-foreground">
							Expected max status
						</label>
						<input
							id="probe-status-max"
							type="number"
							min="100"
							max="599"
							bind:value={expectedStatusMax}
							disabled={busy}
							class={inputClass}
						/>
					</div>
				</div>
				<label class="inline-flex cursor-pointer items-center gap-2 text-xs text-foreground">
					<input
						type="checkbox"
						bind:checked={followRedirects}
						disabled={busy}
						class="size-3.5 rounded border-input"
					/>
					<span>Follow HTTP redirects (SSRF-checked per hop)</span>
				</label>
			{/if}

			{#if hasTls}
				<div class="space-y-3 rounded-md border border-border bg-muted/20 p-3" data-testid="probe-tls-fields">
					<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
						<div class="space-y-1.5 sm:col-span-1">
							<label for="probe-sni" class="block text-xs font-medium text-foreground">
								SNI server name
							</label>
							<input
								id="probe-sni"
								type="text"
								bind:value={sniServerName}
								disabled={busy}
								placeholder="Optional"
								class="{inputClass} font-mono"
							/>
						</div>
						<div class="space-y-1.5">
							<label for="probe-tls-warn" class="block text-xs font-medium text-foreground">
								TLS warning (days)
							</label>
							<input
								id="probe-tls-warn"
								type="number"
								min="1"
								max="365"
								bind:value={tlsWarnDays}
								disabled={busy}
								class={inputClass}
							/>
						</div>
						<div class="space-y-1.5">
							<label for="probe-tls-crit" class="block text-xs font-medium text-foreground">
								TLS critical (days)
							</label>
							<input
								id="probe-tls-crit"
								type="number"
								min="0"
								max="365"
								bind:value={tlsCritDays}
								disabled={busy}
								class={inputClass}
							/>
						</div>
					</div>
					<label class="inline-flex cursor-pointer items-center gap-2 text-xs text-foreground">
						<input
							type="checkbox"
							bind:checked={tlsVerify}
							disabled={busy}
							class="size-3.5 rounded border-input"
						/>
						<span>Verify TLS certificate chain and hostname</span>
					</label>
				</div>
			{/if}

			<div class="space-y-1.5" data-testid="probe-security-audit-field">
				<label for="probe-security-audit-mode" class="block text-xs font-medium text-foreground">
					Security Audit
				</label>
				<Select
					id="probe-security-audit-mode"
					aria-label="Security Audit"
					class="w-full"
					options={securityAuditOptions}
					value={supportsSecurityAudit ? securityAuditMode : 'off'}
					disabled={busy || !supportsSecurityAudit}
					onchange={(v) => (securityAuditMode = v as SecurityAuditMode)}
				/>
				<p class="text-[11px] text-muted-foreground">
					{#if probeType === 'https' || probeType === 'tls'}
						Passive inspects TLS &amp; security headers with zero extra requests; Full adds cooldown-gated legacy TLS 1.0/1.1 probing.
					{:else if probeType === 'http'}
						Passive inspects HTTPS 301/308 redirects &amp; security headers. Full mode is only supported for HTTPS and TLS probes.
					{:else}
						Security audit is only supported for HTTP, HTTPS, and TLS probes.
					{/if}
				</p>
			</div>

			<label class="inline-flex cursor-pointer items-center gap-2 text-xs text-foreground">
				<input
					type="checkbox"
					bind:checked={enabled}
					disabled={busy}
					class="size-3.5 rounded border-input"
				/>
				<span>Enabled for scheduled checks</span>
			</label>
		</Card.Content>
		<Card.Footer class="justify-end gap-2 border-t border-border px-5 py-3.5">
			<Button type="button" variant="outline" size="sm" disabled={busy} onclick={onClose}>
				Cancel
			</Button>
			<Button type="submit" size="sm" disabled={busy} data-testid="probe-modal-submit">
				{#if busy}
					<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
				{/if}
				<span>{isEdit ? 'Save changes' : 'Create probe'}</span>
			</Button>
		</Card.Footer>
	</form>
</ModalShell>
