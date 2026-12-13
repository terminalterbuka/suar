export interface AttachedServer {
	id: number;
	name: string;
	host: string;
}

export interface SSHKey {
	id: number;
	name: string;
	description: string;
	keyType: string;
	fingerprintSha256: string;
	publicKey: string;
	hasPassphrase: boolean;
	attachedServerCount: number;
	createdAt: string;
	updatedAt: string;
}

export type SSHKeyDetail = SSHKey & {
	attachedServers: AttachedServer[];
};

export interface CreateSSHKeyInput {
	name: string;
	description?: string;
	privateKey: string;
	passphrase?: string;
}

export interface GenerateSSHKeyInput {
	name: string;
	description?: string;
	passphrase?: string;
}

export interface UpdateSSHKeyInput {
	name?: string;
	description?: string;
}

export interface RotateSSHKeyInput {
	mode: 'generate' | 'import';
	privateKey?: string;
	passphrase?: string;
}
