import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '$lib/api/client';
import {
	createSSHKey,
	deleteSSHKey,
	formatSSHKeyApiError,
	formatSSHKeyType,
	generateSSHKey,
	getSSHKey,
	listSSHKeys,
	rotateSSHKey,
	shortSSHKeyFingerprint,
	updateSSHKey
} from './client';
import type { SSHKey, SSHKeyDetail } from './types';

function jsonResponse(status: number, body: unknown): Response {
	return new Response(body === undefined ? null : JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' }
	});
}

const sampleKey: SSHKey = {
	id: 7,
	name: 'prod-deploy',
	description: 'Production fleet deploy key',
	keyType: 'ssh-ed25519',
	fingerprintSha256: 'SHA256:abc123def456ghi789jkl012mno345pqr678stu901',
	publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePublicKey prod-deploy',
	hasPassphrase: true,
	attachedServerCount: 2,
	createdAt: '2026-12-01T00:00:00Z',
	updatedAt: '2026-12-10T00:00:00Z'
};

describe('ssh-keys API client', () => {
	it('listSSHKeys unwraps sshKeys array and passes AbortSignal', async () => {
		const controller = new AbortController();
		const fetchFn = vi.fn(async () => jsonResponse(200, { sshKeys: [sampleKey] }));
		await expect(
			listSSHKeys(fetchFn as unknown as typeof fetch, { signal: controller.signal })
		).resolves.toEqual([sampleKey]);
		expect(fetchFn).toHaveBeenCalledWith(
			'/api/v1/ssh-keys',
			expect.objectContaining({ signal: controller.signal })
		);
	});

	it('getSSHKey fetches /ssh-keys/:id with AbortSignal', async () => {
		const controller = new AbortController();
		const detail: SSHKeyDetail = {
			...sampleKey,
			attachedServers: [{ id: 42, name: 'web-01', host: '10.0.0.10' }]
		};
		const fetchFn = vi.fn(async () => jsonResponse(200, detail));
		await expect(
			getSSHKey(7, fetchFn as unknown as typeof fetch, { signal: controller.signal })
		).resolves.toEqual(detail);
		expect(fetchFn).toHaveBeenCalledWith(
			'/api/v1/ssh-keys/7',
			expect.objectContaining({ signal: controller.signal })
		);
	});

	it('createSSHKey posts to /ssh-keys', async () => {
		const fetchFn = vi.fn(async () => jsonResponse(201, sampleKey));
		await expect(
			createSSHKey(
				{ name: 'prod-deploy', privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----' },
				fetchFn as unknown as typeof fetch
			)
		).resolves.toEqual(sampleKey);
		expect(fetchFn).toHaveBeenCalledWith(
			'/api/v1/ssh-keys',
			expect.objectContaining({ method: 'POST' })
		);
	});

	it('generateSSHKey posts to /ssh-keys/generate', async () => {
		const fetchFn = vi.fn(async () => jsonResponse(201, sampleKey));
		await expect(
			generateSSHKey({ name: 'prod-deploy' }, fetchFn as unknown as typeof fetch)
		).resolves.toEqual(sampleKey);
		expect(fetchFn).toHaveBeenCalledWith(
			'/api/v1/ssh-keys/generate',
			expect.objectContaining({ method: 'POST' })
		);
	});

	it('updateSSHKey patches /ssh-keys/:id', async () => {
		const fetchFn = vi.fn(async () => jsonResponse(200, sampleKey));
		await expect(
			updateSSHKey(7, { name: 'prod-deploy-v2' }, fetchFn as unknown as typeof fetch)
		).resolves.toEqual(sampleKey);
		expect(fetchFn).toHaveBeenCalledWith(
			'/api/v1/ssh-keys/7',
			expect.objectContaining({ method: 'PATCH' })
		);
	});

	it('rotateSSHKey posts to /ssh-keys/:id/rotate', async () => {
		const fetchFn = vi.fn(async () => jsonResponse(200, sampleKey));
		await expect(
			rotateSSHKey(7, { mode: 'generate' }, fetchFn as unknown as typeof fetch)
		).resolves.toEqual(sampleKey);
		expect(fetchFn).toHaveBeenCalledWith(
			'/api/v1/ssh-keys/7/rotate',
			expect.objectContaining({ method: 'POST' })
		);
	});

	it('deleteSSHKey issues DELETE to /ssh-keys/:id', async () => {
		const fetchFn = vi.fn(async () => new Response(null, { status: 204 }));
		await expect(deleteSSHKey(7, fetchFn as unknown as typeof fetch)).resolves.toBeUndefined();
		expect(fetchFn).toHaveBeenCalledWith(
			'/api/v1/ssh-keys/7',
			expect.objectContaining({ method: 'DELETE' })
		);
	});

	it('formats key types, short fingerprints, and key_in_use errors', () => {
		expect(formatSSHKeyType('ssh-ed25519')).toBe('ED25519');
		expect(formatSSHKeyType('ssh-rsa')).toBe('RSA');
		expect(formatSSHKeyType('ecdsa-sha2-nistp256')).toBe('ECDSA');
		expect(shortSSHKeyFingerprint('SHA256:12345678901234567890', 14)).toBe('SHA256:123456…');
		expect(
			formatSSHKeyApiError(new ApiError(409, 'key_in_use', 'SSH key is attached to 2 servers'), 'fallback')
		).toBe('SSH key is attached to 2 servers');
	});
});
