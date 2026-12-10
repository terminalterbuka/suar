// Reactive `$app/state` stand-in for tests that must simulate a route-param
// change without remounting the component. Only used by test mocks.

interface MockUser {
	id: number;
	username: string;
	role: string;
	createdAt: string;
	permissions: string[];
}

export const reactivePage = $state({
	params: { id: '42' } as Record<string, string>,
	url: new URL('http://suar.test/servers/42'),
	data: {
		user: {
			id: 1,
			username: 'admin',
			role: 'admin',
			createdAt: '2026-01-01T00:00:00Z',
			permissions: [
				'servers.read',
				'servers.update',
				'monitoring.refresh',
				'servers.connect',
				'logs.read',
				'files.read',
				'files.write'
			]
		} satisfies MockUser
	}
});

export function setServerId(id: string): void {
	reactivePage.params = { id };
	reactivePage.url = new URL(`http://suar.test/servers/${id}`);
}
