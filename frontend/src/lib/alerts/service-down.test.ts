import { describe, expect, it } from 'vitest';
import {
	conditionIsAuthFailedSpike,
	conditionIsTlsDays,
	conditionUsesThreshold,
	formatAlertCondition
} from './client';

describe('service_down alert condition helpers', () => {
	it('formats service_down, probe_down, and tls_expiring helpers', () => {
		expect(formatAlertCondition('service_down')).toBe('Service / container down');
		expect(conditionUsesThreshold('service_down')).toBe(false);
		expect(formatAlertCondition('probe_down')).toBe('Endpoint probe down');
		expect(conditionUsesThreshold('probe_down')).toBe(false);
		expect(conditionIsTlsDays('tls_expiring')).toBe(true);
		expect(conditionUsesThreshold('tls_expiring')).toBe(true);
		expect(formatAlertCondition('tls_expiring')).toBe('TLS certificate expiring');
		expect(formatAlertCondition('tls_expiring', 14)).toBe('TLS certificate expiring <= 14d');
		expect(formatAlertCondition('zfs_degraded')).toBe('ZFS Pool Degraded');
		expect(conditionUsesThreshold('zfs_degraded')).toBe(false);
		expect(formatAlertCondition('raid_degraded')).toBe('RAID (mdadm) Degraded');
		expect(conditionUsesThreshold('raid_degraded')).toBe(false);
		expect(formatAlertCondition('smart_failing')).toBe('SMART / NVMe Disk Failing');
		expect(conditionUsesThreshold('smart_failing')).toBe(false);
		expect(formatAlertCondition('public_port_drift')).toBe('New Public Port Exposed');
		expect(conditionUsesThreshold('public_port_drift')).toBe(false);
		expect(formatAlertCondition('firewall_inactive')).toBe('Host Firewall Inactive');
		expect(conditionUsesThreshold('firewall_inactive')).toBe(false);
		expect(formatAlertCondition('probe_security_drift')).toBe('Probe Security Drift');
		expect(conditionUsesThreshold('probe_security_drift')).toBe(false);
		expect(formatAlertCondition('probe_tls_weak')).toBe('Probe Weak TLS / Grade');
		expect(conditionUsesThreshold('probe_tls_weak')).toBe(false);
		expect(formatAlertCondition('server_security_posture_low')).toBe('Server Security Posture Low');
		expect(conditionUsesThreshold('server_security_posture_low')).toBe(false);
		expect(formatAlertCondition('server_security_patches_overdue')).toBe(
			'Security Patches / Reboot Overdue'
		);
		expect(conditionUsesThreshold('server_security_patches_overdue')).toBe(false);
		expect(formatAlertCondition('server_security_drift')).toBe('Server Security Drift');
		expect(conditionUsesThreshold('server_security_drift')).toBe(false);
		expect(formatAlertCondition('server_persistence_changed')).toBe(
			'Server Persistence Watch Changed'
		);
		expect(conditionUsesThreshold('server_persistence_changed')).toBe(false);
		expect(formatAlertCondition('server_auth_anomaly')).toBe('Server Auth / Login Anomaly');
		expect(conditionUsesThreshold('server_auth_anomaly')).toBe(false);
		expect(conditionIsAuthFailedSpike('server_auth_failed_spike')).toBe(true);
		expect(conditionUsesThreshold('server_auth_failed_spike')).toBe(true);
		expect(formatAlertCondition('server_auth_failed_spike')).toBe('Server SSH Failed Login Spike');
		expect(formatAlertCondition('server_auth_failed_spike', 50)).toBe(
			'Server SSH Failed Login Spike >= 50/h'
		);
	});
});
