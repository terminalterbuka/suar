// Transport DTOs for the Phase 5 read APIs. Field names and nullability mirror
// the Go DTOs exactly; no derived or invented fields belong here.

export type Health = 'online' | 'degraded' | 'offline' | 'unknown';
export type Freshness = 'fresh' | 'stale' | 'unknown';
export type FleetSort = 'name' | 'id' | 'health' | 'checkedAt';
export type SortDirection = 'asc' | 'desc';
export type HealthFilter = Health | 'all';
export type FreshnessFilter = Freshness | 'all';
export type PowerMode = 'auto' | 'manual_estimate' | 'disabled';
export type PowerSource = 'ipmi' | 'ups' | 'hwmon' | 'rapl' | 'estimated';

export interface FleetQueryParams {
	q?: string;
	groupId?: number;
	tagId?: number;
	health?: HealthFilter;
	freshness?: FreshnessFilter;
	sort?: FleetSort;
	dir?: SortDirection;
	page?: number;
	pageSize?: number;
}

export interface OrgRef {
	id: number;
	name: string;
}

export interface FleetSummary {
	total: number;
	online: number;
	degraded: number;
	offline: number;
	unknown: number;
	stale: number;
	totalPowerWatts?: number | null;
	totalEnergyKwh24h?: number | null;
	totalEnergyKwh7d?: number | null;
	totalEnergyKwh30d?: number | null;
}

export interface FleetHeartbeat {
	recordedAt: string;
	status: Health;
}

export interface FleetRow {
	id: number;
	name: string;
	hostname: string;
	port: number;
	username: string;
	authMethod: string;
	status: 'unknown' | 'reachable' | 'unreachable';
	hostKeyStatus: 'untrusted' | 'trusted' | 'changed';
	jumpHostId?: number | null;
	jumpHostName?: string | null;
	hiddenFromFleet?: boolean;
	in_maintenance?: boolean;
	watchlistSummary?: { total: number; active: number; down: number };
	os: string | null;
	architecture: string | null;
	remoteHostname: string | null;
	groups: OrgRef[];
	tags: OrgRef[];
	health: Health;
	freshness: Freshness;
	checkedAt: string | null;
	lastSuccessAt: string | null;
	latencyMs: number | null;
	cpuPercent: number | null;
	memoryUsedPercent: number | null;
	load1: number | null;
	diskUsedPercent: number | null;
	pendingUpdates?: number | null;
	securityUpdates?: number | null;
	rebootRequired?: boolean | null;
	packageManager?: string | null;
	powerMode?: PowerMode;
	idleWatts?: number | null;
	maxWatts?: number | null;
	powerWatts?: number | null;
	powerSource?: PowerSource | null;
	energyKwh24h?: number | null;
	energyKwh7d?: number | null;
	energyKwh30d?: number | null;
	tempCpuC?: number | null;
	tempMaxC?: number | null;
	errorCode: string | null;
	uptimePercent?: number | null;
	heartbeats?: FleetHeartbeat[];
	metricValidity?: MetricValidity;
}

export interface FleetPagination {
	page: number;
	pageSize: number;
	total: number;
	totalPages: number;
}

export interface FleetFilters {
	q: string;
	groupId: number | null;
	tagId: number | null;
	health: HealthFilter;
	freshness: FreshnessFilter;
	sort: FleetSort;
	dir: SortDirection;
	page: number;
	pageSize: number;
}

export interface FleetOverviewResponse {
	summary: FleetSummary;
	servers: FleetRow[];
	pagination: FleetPagination;
	filters: FleetFilters;
}

export interface ServerOverviewResponse {
	id: number;
	name: string;
	hostname: string;
	port: number;
	username: string;
	authMethod: string;
	credentialStatus: 'unset' | 'ok' | 'unavailable';
	hostKeyStatus: 'untrusted' | 'trusted' | 'changed';
	status: 'unknown' | 'reachable' | 'unreachable';
	os: string | null;
	kernel: string | null;
	architecture: string | null;
	remoteHostname: string | null;
	lastTestedAt: string | null;
	createdAt: string;
	updatedAt: string;
	groups: OrgRef[];
	tags: OrgRef[];
	health: Health;
	freshness: Freshness;
	checkedAt: string | null;
	lastSuccessAt: string | null;
	latencyMs: number | null;
	cpuPercent: number | null;
	memoryUsedPercent: number | null;
	pendingUpdates?: number | null;
	securityUpdates?: number | null;
	rebootRequired?: boolean | null;
	packageManager?: string | null;
	powerMode?: PowerMode;
	idleWatts?: number | null;
	maxWatts?: number | null;
	powerWatts?: number | null;
	powerSource?: PowerSource | null;
	energyKwh24h?: number | null;
	energyKwh7d?: number | null;
	energyKwh30d?: number | null;
	tempCpuC?: number | null;
	tempMaxC?: number | null;
	errorCode: string | null;
	staleAfterSeconds: number;
	staleAfterMs: number;
	in_maintenance?: boolean;
}

export interface DiskRoot {
	filesystem: string;
	type?: string;
	mountPoint: string;
	totalBytes: number;
	usedBytes: number;
	availableBytes: number;
	usedPercent: number;
}

export interface DiskEntry extends DiskRoot {
	inodesTotal?: number | null;
	inodesUsed?: number | null;
	inodesPercent?: number | null;
}

export interface MonitoringDisk {
	root: DiskRoot | null;
	primary?: DiskRoot | null;
	filesystems?: DiskEntry[];
	maxInodePercent?: number | null;
}

export interface MonitoringCapabilityEntry {
	capability: string;
	available: boolean;
	version: string | null;
}

export interface MonitoringCapabilityError {
	capability: string;
	code: string;
}

export interface MonitoringCapabilityData {
	collectedAt: string;
	capabilities: MonitoringCapabilityEntry[];
	errors: MonitoringCapabilityError[];
}

export type CollectorState = 'not_run' | 'ok' | 'unavailable' | 'unsupported' | 'failed' | 'timeout';

export interface CollectorResult {
	state: CollectorState;
	durationMs?: number;
	code?: string;
}

export type CollectorStatus = Record<string, CollectorResult>;

export interface MetricCheck {
	available: boolean;
	valid: boolean;
	critical?: boolean;
	reason?: string;
}

export interface MetricValidity {
	valid: boolean;
	criticalInvalid: boolean;
	metrics: Record<string, MetricCheck>;
	issues?: string[];
}

export interface MonitoringSystem {
	logicalCpus?: number | null;
	detectedHostname: string | null;
	osId: string | null;
	osName: string | null;
	osVersion: string | null;
	kernelVersion: string | null;
	architecture: string | null;
}

export interface MonitoringLoad {
	load1: number | null;
	load5: number | null;
	load15: number | null;
	runqSize?: number | null;
	procsTotal?: number | null;
	procsBlocked?: number | null;
}

export interface MonitoringCpuBreakdown {
	userPct: number | null;
	systemPct: number | null;
	iowaitPct: number | null;
	irqPct: number | null;
	otherPct: number | null;
	idlePct: number | null;
}

export interface MonitoringNetwork {
	interface: string | null;
	rxBps: number | null;
	txBps: number | null;
	rxErrors: number | null;
	txErrors: number | null;
	sampledAt: string | null;
}

export interface MonitoringMemory {
	totalBytes: number | null;
	availableBytes: number | null;
	usedPercent: number | null;
}

export interface TempSensor {
	id: string;
	name: string;
	label: string;
	source: 'hwmon' | 'thermal_zone' | string;
	tempC: number;
	maxC?: number | null;
	critC?: number | null;
}

export interface MonitoringTemperature {
	cpuC?: number | null;
	maxC?: number | null;
	sensors?: TempSensor[];
}

export interface MonitoringSnapshot {
	operationalStatus: Health;
	metricValidity: MetricValidity;
	checkedAt: string | null;
	lastSuccessAt: string | null;
	latencyMs: number | null;
	system: MonitoringSystem;
	uptimeSeconds: number | null;
	load: MonitoringLoad;
	cpuPercent: number | null;
	cpuBreakdown?: MonitoringCpuBreakdown | null;
	memory: MonitoringMemory;
	disk: MonitoringDisk | null;
	network?: MonitoringNetwork | null;
	capabilityData: MonitoringCapabilityData | null;
	collectors: CollectorStatus | null;
	pendingUpdates?: number | null;
	securityUpdates?: number | null;
	rebootRequired?: boolean | null;
	packageManager?: string | null;
	powerWatts?: number | null;
	powerSource?: PowerSource | null;
	temperature?: MonitoringTemperature | null;
	errorCode: string | null;
}

export interface ServerMonitoringResponse {
	serverId: number;
	freshness: Freshness;
	staleAfterSeconds: number;
	staleAfterMs: number;
	snapshot: MonitoringSnapshot | null;
}

export interface Group {
	id: number;
	name: string;
	description: string | null;
	createdAt: string;
	updatedAt: string;
}

export interface Tag {
	id: number;
	name: string;
	createdAt: string;
}

export interface RefreshAccepted {
	jobId: string;
	serverId: number;
	state: 'accepted';
	joinedExisting: boolean;
}
