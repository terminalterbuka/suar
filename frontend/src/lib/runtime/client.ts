import { fetchApi, type RequestOptions } from '$lib/api/client';
import type {
	ContainerActionRequest,
	ContainerActionResponse,
	ContainerLogsResponse,
	ContainerRuntime,
	RuntimeOverview,
	ServiceActionRequest,
	ServiceActionResponse
} from './types';

type Fetch = typeof fetch;

/** Fetches the systemd services and container runtime overview for a server. */
export function getRuntimeOverview(
	serverId: number,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<RuntimeOverview> {
	return fetchApi<RuntimeOverview>(
		`/servers/${encodeURIComponent(serverId)}/runtime/overview`,
		fetchFn,
		{ init: options?.signal ? { signal: options.signal } : undefined }
	);
}

/** Executes a systemd service control action on the target server. */
export function runServiceAction(
	serverId: number,
	body: ServiceActionRequest,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<ServiceActionResponse> {
	return fetchApi<ServiceActionResponse>(
		`/servers/${encodeURIComponent(serverId)}/runtime/services/action`,
		fetchFn,
		{
			init: {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify(body),
				...(options?.signal ? { signal: options.signal } : {})
			}
		}
	);
}

/** Executes a container lifecycle action (start/stop/restart) on the target server. */
export function runContainerAction(
	serverId: number,
	body: ContainerActionRequest,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<ContainerActionResponse> {
	return fetchApi<ContainerActionResponse>(
		`/servers/${encodeURIComponent(serverId)}/runtime/containers/action`,
		fetchFn,
		{
			init: {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify(body),
				...(options?.signal ? { signal: options.signal } : {})
			}
		}
	);
}

/** Fetches bounded container logs for the specified runtime and container. */
export function getContainerLogs(
	serverId: number,
	runtime: ContainerRuntime,
	container: string,
	tail = 200,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<ContainerLogsResponse> {
	const query = new URLSearchParams({ tail: String(tail) }).toString();
	return fetchApi<ContainerLogsResponse>(
		`/servers/${encodeURIComponent(serverId)}/runtime/containers/${encodeURIComponent(runtime)}/${encodeURIComponent(container)}/logs?${query}`,
		fetchFn,
		{ init: options?.signal ? { signal: options.signal } : undefined }
	);
}
