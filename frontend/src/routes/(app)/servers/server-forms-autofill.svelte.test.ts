import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';

vi.mock('$app/navigation', () => ({
	goto: vi.fn()
}));

vi.mock('$app/state', () => ({
	page: {
		params: { id: '1' },
		url: new URL('http://suar.test/servers/new')
	}
}));

vi.mock('$lib/api/client', async () => {
	const actual = await vi.importActual<typeof import('$lib/api/client')>('$lib/api/client');
	return {
		...actual,
		getServer: vi.fn(),
		listServers: vi.fn().mockResolvedValue([]),
		listGroups: vi.fn().mockResolvedValue([{ id: 1, name: 'production' }]),
		listTags: vi.fn().mockResolvedValue([{ id: 2, name: 'linux' }]),
		createServer: vi.fn(),
		updateServer: vi.fn()
	};
});

vi.mock('$lib/ssh-keys/client', () => ({
	listSSHKeys: vi.fn().mockResolvedValue([])
}));

vi.mock('$lib/auth/permissions', () => ({
	hasPermission: vi.fn(() => true)
}));

import { getServer } from '$lib/api/client';
import NewServerPage from './new/+page.svelte';
import EditServerPage from './[id]/edit/+page.svelte';

describe('server forms anti-autofill attributes', () => {
	beforeEach(() => {
		vi.mocked(getServer).mockReset();
	});

	it('Register Server form disables login autofill on SSH username, password, and passphrase', async () => {
		const { container } = render(NewServerPage, {
			props: { data: { user: { id: 1, username: 'admin', role: 'admin', permissions: ['servers.create', 'ssh_keys.read'] } } as never }
		});

		const form = container.querySelector('form');
		expect(form).not.toBeNull();
		expect(form?.getAttribute('autocomplete')).toBe('off');

		const sshUser = screen.getByLabelText(/SSH Username/i) as HTMLInputElement;
		expect(sshUser.getAttribute('autocomplete')).toBe('off');
		expect(sshUser.getAttribute('name')).toBe('suar_ssh_user');
		expect(sshUser.value).toBe('');

		// Switch to Password auth method
		await fireEvent.click(screen.getByLabelText(/Authentication Method/i));
		await fireEvent.click(screen.getByRole('option', { name: 'Password' }));
		const sshPass = screen.getByLabelText(/^Password/i) as HTMLInputElement;
		expect(sshPass.getAttribute('autocomplete')).toBe('new-password');
		expect(sshPass.getAttribute('name')).toBe('suar_ssh_secret');

		// Switch to SSH Private Key auth method
		await fireEvent.click(screen.getByLabelText(/Authentication Method/i));
		await fireEvent.click(screen.getByRole('option', { name: 'SSH Private Key' }));
		const sshPhrase = screen.getByLabelText(/Key Passphrase/i) as HTMLInputElement;
		expect(sshPhrase.getAttribute('autocomplete')).toBe('new-password');
		expect(sshPhrase.getAttribute('name')).toBe('suar_ssh_key_passphrase');
	});

	it('Edit Server form disables login autofill on SSH username, password, and passphrase', async () => {
		vi.mocked(getServer).mockResolvedValue({
			id: 1,
			name: 'prod-web-01',
			hostname: '10.0.0.10',
			port: 22,
			username: 'deploy',
			authMethod: 'password',
			status: 'reachable',
			hostKeyStatus: 'trusted',
			credentialStatus: 'ok',
			powerMode: 'auto',
			createdAt: '2026-12-01T00:00:00Z',
			updatedAt: '2026-12-01T00:00:00Z'
		} as never);

		const { container } = render(EditServerPage, {
			props: { data: { user: { id: 1, username: 'admin', role: 'admin', permissions: ['servers.update', 'ssh_keys.read'] } } as never }
		});

		await waitFor(() => expect(screen.getByLabelText(/SSH Username/i)).toBeTruthy());

		const form = container.querySelector('form');
		expect(form?.getAttribute('autocomplete')).toBe('off');

		const sshUser = screen.getByLabelText(/SSH Username/i) as HTMLInputElement;
		expect(sshUser.getAttribute('autocomplete')).toBe('off');
		expect(sshUser.getAttribute('name')).toBe('suar_ssh_user');
		expect(sshUser.value).toBe('deploy');

		const sshPass = screen.getByLabelText(/New Password/i) as HTMLInputElement;
		expect(sshPass.getAttribute('autocomplete')).toBe('new-password');
		expect(sshPass.getAttribute('name')).toBe('suar_ssh_secret');
	});

	it('Register Server places Groups & Tags inside Server Information card body, not inside footer', async () => {
		const { container } = render(NewServerPage, {
			props: {
				data: {
					user: {
						id: 1,
						username: 'admin',
						role: 'admin',
						permissions: ['servers.create', 'servers.organize', 'ssh_keys.read']
					}
				} as never
			}
		});

		await waitFor(() => expect(screen.getByTestId('server-create-groups-tags')).toBeTruthy());
		const groupsTagsEl = screen.getByTestId('server-create-groups-tags');
		const footer = container.querySelector('[data-slot="card-footer"]');
		expect(footer).not.toBeNull();
		expect(footer?.contains(groupsTagsEl)).toBe(false);
		expect(footer?.textContent).toContain('Cancel');
		expect(footer?.textContent).toContain('Register Server');
		expect(footer?.querySelectorAll('button').length).toBe(2);
	});
});
