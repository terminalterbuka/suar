export type ContainerRuntime = 'docker' | 'podman';

export type ServiceAction = 'start' | 'stop' | 'restart' | 'reload' | 'enable' | 'disable';

export type ContainerAction = 'start' | 'stop' | 'restart';

export interface SystemdService {
	unit: string;
	loadState: string;
	activeState: string;
	subState: string;
	description: string;
}

export interface SystemdOverview {
	available: boolean;
	services: SystemdService[];
	truncated: boolean;
	error?: string;
}

export interface ContainerItem {
	id: string;
	shortId: string;
	name: string;
	image: string;
	runtime: ContainerRuntime;
	state: string;
	status: string;
	ports: string;
	createdAt: string;
}

export interface ContainersOverview {
	runtimes: ContainerRuntime[];
	items: ContainerItem[];
	truncated: boolean;
	error?: string;
}

export interface RuntimeOverview {
	serverId: number;
	collectedAt: string;
	systemd: SystemdOverview;
	containers: ContainersOverview;
}

export interface ServiceActionRequest {
	unit: string;
	action: ServiceAction;
}

export interface ServiceActionResponse {
	unit: string;
	action: string;
	ok: boolean;
	output: string;
}

export interface ContainerActionRequest {
	runtime: ContainerRuntime;
	container: string;
	action: ContainerAction;
}

export interface ContainerActionResponse {
	runtime: ContainerRuntime;
	container: string;
	action: string;
	ok: boolean;
	output: string;
}

export interface ContainerLogsResponse {
	runtime: ContainerRuntime;
	container: string;
	tail: number;
	lines: string[];
	truncated: boolean;
}
